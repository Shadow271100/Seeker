namespace Seeker.Core;

[Flags]
public enum CheckSites { None = 0, Google = 1, Yandex = 2, Moscow = 4 }


public sealed record ServerMeasurement(string ServerId, DateTimeOffset MeasuredAt, bool Reachable,
    double LatencyMs, double Stability, double Mbps, double IpStability, double ErrorRatio,
    bool Complete = true, double? DownloadMbps = null, double? UploadMbps = null, bool? UdpReachable = null,
    double? TlsHandshakeMs = null, int TlsAttempts = 0, int TlsSuccesses = 0,
    long DownloadPayloadBytes = 0, long UploadSubmittedBytes = 0,
    IReadOnlyList<double?>? DownloadDirectionsMbps = null, IReadOnlyList<double?>? UploadDirectionsMbps = null,
    bool LatencyAvailable = true, bool IpStabilityAvailable = true, bool SpeedMeasured = false,
    LoadedLatency? DownloadLoaded = null, LoadedLatency? UploadLoaded = null,
    double? LatencySpreadMs = null, double? PreliminaryScore = null, string? RejectionReason = null,
    double? SecondaryLatencyMs = null, string? ExternalIp = null, SustainedSpeedProgress? LiveSpeed = null, SpeedSite? MeasuredSite = null, Uri? PingTarget = null, CheckSites TestedSites = CheckSites.None, CheckSites FailedSites = CheckSites.None, double? PairedDirectMs=null)
{
    public SpeedSite? UploadSite { get; init; }
    public string? IpIssue { get; init; }
    public string? UdpIssue { get; init; }
    public string? SpeedIssue { get; init; }
    public ProbeStep Running { get; init; }
}

public sealed record SelectionDecision(string? ServerId, string Reason, bool Fallback,
    IReadOnlyDictionary<string, double> Scores, IReadOnlyDictionary<string, double>? MeasuredScores = null);
public sealed record ScoreBreakdown(double Latency, double Stability, double Speed, double IpStability, double Errors, double Udp = 0)
{
    public double Total => Latency + Stability + Speed + IpStability + Errors + Udp;
}

public sealed class ServerSelectionPolicy
{
    public double MaxLatencyMs { get; init; } = ProfileQuality.UnlimitedLatency;
    public double LatencyScaleMs { get; init; } = 500;
    public double SpeedScaleMbps { get; init; } = 100;
    public TimeSpan Freshness { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan Cooldown { get; init; } = TimeSpan.FromMinutes(2);
    public bool RequireUdp { get; init; }
    public bool Adaptive { get; init; }
    public bool SoftQuality { get; init; }
    public const double SwitchImprovementPoints = 5;

    private static Dictionary<string, double> Adjust(IReadOnlyDictionary<string, double> scores,
        IReadOnlyDictionary<string, int>? priorities) => scores.ToDictionary(p => p.Key,
            p => p.Value + ServerPriority.Bonus(p.Key, priorities), StringComparer.Ordinal);

    // The cache stores measured scores, so changing a priority never adds the bonus twice.
    public SelectionDecision SelectCachedScores(IReadOnlyDictionary<string, double> measuredScores, string? currentId,
        DateTimeOffset now, DateTimeOffset? lastSwitch, IReadOnlyDictionary<string, int>? priorities = null)
    {
        var scores = Adjust(measuredScores.Where(p => double.IsFinite(p.Value) && p.Value >= 0)
            .ToDictionary(p => p.Key, p => p.Value), priorities);
        var best = scores.Where(p => double.IsFinite(p.Value) && p.Value >= 0)
            .OrderByDescending(p => p.Value).ThenByDescending(p => priorities?.GetValueOrDefault(p.Key) ?? 0)
            .ThenBy(p => p.Key, StringComparer.Ordinal).FirstOrDefault();
        SelectionDecision Result(string? id, string reason) => new(id, reason, false, scores, measuredScores);
        if (best.Key is null) return Result(null, "NoFreshReachableServer");
        if (currentId is null) return Result(best.Key, "InitialSelection");
        if (!scores.TryGetValue(currentId, out double current)) return Result(best.Key, "CurrentNotEligible");
        if (best.Key == currentId) return Result(currentId, "CurrentBest");
        if (lastSwitch is { } time && now - time < Cooldown) return Result(currentId, "Cooldown");
        return best.Value - current >= SwitchImprovementPoints ? Result(best.Key, "Improvement") :
            Result(currentId, "InsufficientImprovement");
    }

    public SelectionDecision Select(IEnumerable<ServerMeasurement> measurements, string? currentId,
        DateTimeOffset now, DateTimeOffset? lastSwitch, int confirmedDegradationCycles = 0,
        IReadOnlyDictionary<string, int>? priorities = null, DirectNetworkBaseline? baseline = null)
    {
        if (!double.IsFinite(MaxLatencyMs) || MaxLatencyMs <= 0 || !double.IsFinite(LatencyScaleMs) ||
            LatencyScaleMs <= 0 || !double.IsFinite(SpeedScaleMbps) || SpeedScaleMbps <= 0)
            throw new InvalidOperationException("Invalid selection scales.");
        var fresh = measurements.Where(m => m.MeasuredAt <= now && now - m.MeasuredAt <= Freshness)
            .GroupBy(m => m.ServerId, StringComparer.Ordinal)
            .Select(g => g.OrderByDescending(m => m.MeasuredAt).First()).ToArray();
        bool Protected(ServerMeasurement m) => ServerPriority.IsProtected(m.ServerId, priorities) && ServerPriority.Reachable(m);
        var valid = fresh.Where(m => Protected(m) || m.Reachable && Valid(m) && m.RejectionReason is null &&
            (baseline is null ? m.LatencyMs <= MaxLatencyMs : m.SpeedMeasured && ProfileQuality.RejectReason(m, Adaptive?null:baseline, MaxLatencyMs, SoftQuality) is null) &&
            (!RequireUdp || m.UdpReachable == true)).ToArray();
        double MeasuredScore(ServerMeasurement m)
        {
            // Protected profiles can have incomplete quality measurements. Score only the
            // available observations, keeping missing speed and IP data at zero.
            if (baseline is not null)
            {
                var safe = m with { IpStability = m.IpStabilityAvailable && double.IsFinite(m.IpStability)
                    ? Math.Clamp(m.IpStability, 0, 1) : 0 };
                return ProfileQuality.Explain(safe, baseline, m.SpeedMeasured || Protected(m)).Total;
            }
            if (Valid(m)) return Explain(m, LatencyScaleMs, SpeedScaleMbps).Total;
            double latency = 35 * Math.Clamp(1 - m.LatencyMs / LatencyScaleMs, 0, 1);
            double speed = m.SpeedMeasured && double.IsFinite(m.Mbps) ? 20 * Math.Clamp(m.Mbps / SpeedScaleMbps, 0, 1) : 0;
            double ip = m.IpStabilityAvailable && double.IsFinite(m.IpStability) ? 10 * Math.Clamp(m.IpStability, 0, 1) : 0;
            return latency + speed + ip + (m.UdpReachable == true ? 5 : 0);
        }
        var measuredScores = valid.ToDictionary(m => m.ServerId, MeasuredScore, StringComparer.Ordinal);
        var scores = Adjust(measuredScores, priorities);
        var eligible = valid.Where(m => Protected(m) || m.LatencyMs <= MaxLatencyMs).ToArray();
        int Priority(string id) => priorities?.GetValueOrDefault(id) ?? 0;
        bool fallback = false;
        var best = eligible.OrderByDescending(m => scores[m.ServerId])
            .ThenByDescending(m => Priority(m.ServerId))
            .ThenBy(m => m.ServerId, StringComparer.Ordinal).FirstOrDefault();
        SelectionDecision Result(string? id, string reason) => new(id, reason, fallback, scores, measuredScores);
        if (best is null)
        {
            var slow=fresh.Where(m=>m.Reachable && m.LatencyAvailable).ToArray();
            if(Adaptive && !RequireUdp && slow.Length>0 && slow.All(m=>m.RejectionReason==TransferWindow.Skipped))
                return new(slow.MinBy(m=>m.LatencyMs)!.ServerId,"IncompleteFallback",true,scores,measuredScores);
            var currentSample = fresh.FirstOrDefault(m => m.ServerId == currentId);
            if (currentSample?.RejectionReason is not null) return Result(null, "NoEligibleServer");
            bool confirmedFailure = currentSample is { Reachable: false } || (RequireUdp && currentSample?.UdpReachable == false);
            if (currentId is not null && !confirmedFailure) return Result(currentId, "CurrentUnmeasured");
            // Startup or confirmed failure can use a reachable, latency-tested fallback.
            // The core health check still runs before adoption.
            var emergency = fresh.Where(m => baseline is null && m.Reachable && m.LatencyAvailable && double.IsFinite(m.LatencyMs) &&
                    m.LatencyMs >= 0 && m.LatencyMs <= ProfileQuality.LatencyLimit(baseline, MaxLatencyMs) && m.RejectionReason is null &&
                    (baseline is null || baseline.ComparableLatencyMs is > 0) &&
                    (!RequireUdp || m.UdpReachable == true))
                .OrderBy(m => m.LatencyMs).ThenByDescending(m => Priority(m.ServerId))
                .ThenBy(m => m.ServerId, StringComparer.Ordinal).FirstOrDefault();
            if (emergency is not null) return new(emergency.ServerId, "IncompleteFallback", true, scores, measuredScores);
            return Result(null, RequireUdp && fresh.Any(m => m.Reachable)
                ? "NoUdpCapableServer" : "NoFreshReachableServer");
        }
        if (currentId is null) return Result(best.ServerId, "InitialSelection");
        var current = fresh.FirstOrDefault(m => m.ServerId == currentId);
        if (current is null) return Result(currentId, "CurrentUnmeasured");
        if (!current.Reachable) return Result(best.ServerId, "CurrentFailed");
        if (!Protected(current) && !SoftQuality && current.LatencyAvailable && current.LatencyMs > ProfileQuality.LatencyLimit(baseline, MaxLatencyMs)) return Result(best.ServerId, "CurrentLatencyRejected");
        if (!scores.ContainsKey(currentId))
            return current.RejectionReason is not null and not "Неполная проверка"
                ? Result(best.ServerId, "CurrentNotEligible") : Result(currentId, "CurrentUnmeasured");
        if (!Protected(current) && RequireUdp && current.UdpReachable == false) return Result(best.ServerId, "CurrentUdpFailed");
        if (best.ServerId == currentId) return Result(currentId, "CurrentBest");
        if (confirmedDegradationCycles >= 2 && current.LatencyMs > MaxLatencyMs && !fallback)
            return Result(best.ServerId, "ConfirmedDegradation");
        if (confirmedDegradationCycles >= 2 && scores[best.ServerId] > scores[currentId])
            return Result(best.ServerId, "ConfirmedDegradation");
        if (lastSwitch is { } time && now - time < Cooldown) return Result(currentId, "Cooldown");
        if (scores[best.ServerId] - scores[currentId] >= SwitchImprovementPoints)
            return Result(best.ServerId, "Improvement");
        return Result(currentId, "InsufficientImprovement");
    }

    private static bool Valid(ServerMeasurement m) =>
        m.Complete && m.LatencyAvailable && double.IsFinite(m.LatencyMs) && m.LatencyMs >= 0 &&
        double.IsFinite(m.Mbps) && m.Mbps >= 0 &&
        InUnit(m.Stability) && InUnit(m.IpStability) && InUnit(m.ErrorRatio);

    private static bool InUnit(double value) => double.IsFinite(value) && value is >= 0 and <= 1;

    public static double Score(ServerMeasurement m) => Explain(m).Total;

    public static ScoreBreakdown Explain(ServerMeasurement m, double latencyScaleMs = 500, double speedScaleMbps = 100)
    {
        if (!Valid(m)) throw new ArgumentOutOfRangeException(nameof(m));
        if (!double.IsFinite(latencyScaleMs) || latencyScaleMs <= 0 || !double.IsFinite(speedScaleMbps) || speedScaleMbps <= 0)
            throw new ArgumentOutOfRangeException(nameof(latencyScaleMs));
        return new(35 * Math.Clamp(1 - m.LatencyMs / latencyScaleMs, 0, 1), 30 * m.Stability,
            20 * Math.Clamp(m.Mbps / speedScaleMbps, 0, 1), 10 * m.IpStability, 5 * (1 - m.ErrorRatio));
    }
}
