namespace Seeker.Core;

public static class ProfileQuality
{
    public const double Tolerance = 0.35;
    public const double MinimumDownloadRatio = 0.40;
    public const double MinimumUploadRatio = 0.25;
    public const double UnlimitedLatency = double.MaxValue;
    public static double SevereLatencyLimit(DirectNetworkBaseline? baseline) =>
        Positive(baseline?.ComparableLatencyMs)
            ? 2.5 * baseline!.ComparableLatencyMs!.Value
            : double.PositiveInfinity;
    public static string? ConfirmedSpeedRejection(ServerMeasurement first, ServerMeasurement second,
        DirectNetworkBaseline? baseline)
    {
        if (!first.SpeedMeasured || !second.SpeedMeasured || baseline is null) return null;
        if (first.MeasuredSite != second.MeasuredSite || first.UploadSite!=second.UploadSite) return null;
        static bool BothBelow(double? a, double? b, double? reference, double ratio) =>
            Nonnegative(a) && Nonnegative(b) && Positive(reference) &&
            a!.Value < reference!.Value * ratio && b!.Value < reference.Value * ratio;
        if (BothBelow(first.DownloadMbps, second.DownloadMbps, baseline.DownloadMbps, MinimumDownloadRatio))
            return "Скорость загрузки ниже порога";
        if (BothBelow(first.UploadMbps, second.UploadMbps, baseline.UploadMbps, MinimumUploadRatio))
            return "Скорость отдачи ниже порога";
        return null;
    }

    public static bool NeedsSpeedConfirmation(ServerMeasurement m, DirectNetworkBaseline? baseline)
    {
        return m.SpeedMeasured && baseline is not null &&
        ((Nonnegative(m.DownloadMbps) && Positive(baseline.DownloadMbps) && m.DownloadMbps < baseline.DownloadMbps * MinimumDownloadRatio) ||
         (Nonnegative(m.UploadMbps) && Positive(baseline.UploadMbps) && m.UploadMbps < baseline.UploadMbps * MinimumUploadRatio));
    }

    public static bool TlsFailed(int attempts, int successes) => attempts > 0 && successes * 3 < attempts * 2;
    private static bool Positive(double? value) => value is > 0 && double.IsFinite(value.Value);
    private static bool Nonnegative(double? value) => value is >= 0 && double.IsFinite(value.Value);
    private static bool Above(double? value, double? reference, double minimumExtraMs) =>
        Nonnegative(reference) && Nonnegative(value) && value!.Value > reference!.Value +
            Math.Max(minimumExtraMs, reference.Value * Tolerance);
    private static double ErrorLimit(int attempts, int successes, int sampleCount) =>
        Math.Max(attempts > 0 ? (1 - (double)successes / attempts) * (1 + Tolerance) : .25,
            sampleCount > 0 ? 1.0 / sampleCount : 0);

    public static double LatencyLimit(DirectNetworkBaseline? baseline, double configured = UnlimitedLatency) =>
        Positive(baseline?.ComparableLatencyMs) ? Math.Min(configured, baseline!.ComparableLatencyMs!.Value +
            Math.Max(30, baseline.ComparableLatencyMs.Value * Tolerance)) : configured;

    public static string? RejectLatency(LatencySample sample, DirectNetworkBaseline? baseline, double maxLatencyMs,
        bool checkSecondary = false, bool softQuality = false)
    {
        baseline = baseline?.ForLatency(sample.PingTarget,sample.PairedDirectMs);
        if (!sample.Reliable) return sample.Failure ?? "Нет надёжного HTTPS-ответа";
        if (softQuality)
            return baseline is not null && !Positive(baseline.ComparableLatencyMs) ? "Нет прямого эталона задержки" :
                !Nonnegative(sample.MedianMs) || sample.Successes < 1 ? "Нет надёжного HTTPS-ответа" :
                sample.MedianMs > Math.Min(maxLatencyMs, SevereLatencyLimit(baseline))
                    ? "Задержка выше порога" :
                TlsFailed(sample.TlsAttempts, sample.TlsSuccesses) ? "Ошибки TLS" : null;
        if (baseline is not null && !Positive(baseline.ComparableLatencyMs)) return "Нет прямого эталона задержки";
        if (!Nonnegative(sample.MedianMs) || sample.Successes < 1) return "Нет надёжного HTTPS-ответа";
        if (sample.MedianMs > LatencyLimit(baseline, maxLatencyMs)) return "Задержка выше порога";
        if (Above(sample.SpreadMs, baseline?.LatencySpreadMs, 20)) return "Разброс задержки выше порога";
        if (TlsFailed(sample.TlsAttempts, sample.TlsSuccesses)) return "Ошибки TLS";
        // TLS may not have been measured yet in the first phase.
        if (sample.TlsAttempts > 0 && Above(sample.TlsHandshakeMs, baseline?.TlsHandshakeMs, 50))
            return "Время TLS выше порога";
        if (baseline is not null && baseline.HttpsAttempts > 0)
        {
            int attempts = sample.Attempts + sample.TlsAttempts;
            int successes = sample.Successes + sample.TlsSuccesses;
            int referenceAttempts = baseline.HttpsAttempts + (sample.TlsAttempts > 0 ? baseline.TlsAttempts : 0);
            int referenceSuccesses = baseline.HttpsSuccesses + (sample.TlsAttempts > 0 ? baseline.TlsSuccesses : 0);
            if (attempts > 0 && 1 - (double)successes / attempts > ErrorLimit(referenceAttempts, referenceSuccesses, attempts) + 1e-12)
                return "Слишком много ошибок";
        }
        if (checkSecondary && Above(sample.SecondaryLatencyMs, baseline?.RussianSiteLatencyMs, 30))
            return "Дополнительная задержка выше порога";
        return null;
    }

    private static string? LoadedReason(LoadedLatency? sample, LoadedLatency? reference)
    {
        if (reference is null) return null;
        if (Above(sample?.MedianMs, reference.MedianMs, 50) || Above(sample?.P95Ms, reference.P95Ms, 50))
            return "Задержка под нагрузкой выше порога";
        return null;
    }

    public static string? RejectReason(ServerMeasurement m, DirectNetworkBaseline? baseline, double maxLatencyMs,
        bool softQuality = false)
    {
        baseline = baseline?.ForLatency(m.PingTarget,m.PairedDirectMs);
        if (m.RejectionReason is not null) return m.RejectionReason;
        if (!m.Reachable || !m.LatencyAvailable || !Nonnegative(m.LatencyMs)) return "Нет надёжного HTTPS-ответа";
        if (softQuality)
        {
            if (m.LatencyMs > Math.Min(maxLatencyMs, SevereLatencyLimit(baseline))) return "Задержка выше порога";
            if (TlsFailed(m.TlsAttempts, m.TlsSuccesses)) return "Ошибки TLS";
            if (!m.Complete && !m.SpeedMeasured) return "Неполная проверка";
            return m.SpeedMeasured && (m.DownloadMbps is not > 0 || m.UploadMbps is not > 0)
                ? "Нет результата скорости" : null;
        }
        if (baseline is not null && !Positive(baseline.ComparableLatencyMs)) return "Нет прямого эталона задержки";
        if (m.LatencyMs > LatencyLimit(baseline, maxLatencyMs)) return "Задержка выше порога";
        if (Above(m.LatencySpreadMs, baseline?.LatencySpreadMs, 20)) return "Разброс задержки выше порога";
        if (Above(m.SecondaryLatencyMs, baseline?.RussianSiteLatencyMs, 30)) return "Дополнительная задержка выше порога";
        if (TlsFailed(m.TlsAttempts, m.TlsSuccesses) || Above(m.TlsHandshakeMs, baseline?.TlsHandshakeMs, 50))
            return "Ошибки или превышение времени TLS";
        if (m.IpStabilityAvailable && m.IpStability < 1) return "Внешний IP меняется";
        if (!m.Complete && !m.SpeedMeasured) return "Неполная проверка";
        int attempts = (baseline?.HttpsAttempts ?? 0) + (baseline?.TlsAttempts ?? 0);
        int successes = (baseline?.HttpsSuccesses ?? 0) + (baseline?.TlsSuccesses ?? 0);
        double errorLimit = ErrorLimit(attempts, successes, 5 + m.TlsAttempts);
        if (!Nonnegative(m.ErrorRatio) || m.ErrorRatio > errorLimit + 1e-12) return "Слишком много ошибок";
        if (m.SpeedMeasured && baseline is not null)
        {
            if (!Positive(baseline.DownloadMbps) || !Positive(baseline.UploadMbps)) return "Нет прямого эталона скорости";
            if (!Nonnegative(m.DownloadMbps) || m.DownloadMbps < baseline.DownloadMbps * MinimumDownloadRatio)
                return "Скорость загрузки ниже порога";
            if (!Nonnegative(m.UploadMbps) || m.UploadMbps < baseline.UploadMbps * MinimumUploadRatio)
                return "Скорость отдачи ниже порога";
            return LoadedReason(m.DownloadLoaded, baseline.DownloadLoaded) ?? LoadedReason(m.UploadLoaded, baseline.UploadLoaded);
        }
        return null;
    }

    public static ScoreBreakdown Explain(ServerMeasurement m, DirectNetworkBaseline? baseline, bool includeSpeed)
    {
        baseline = baseline?.ForLatency(m.PingTarget,m.PairedDirectMs);
        double latencyBase = Positive(baseline?.ComparableLatencyMs) ? baseline!.ComparableLatencyMs!.Value : 0;
        double latency = latencyBase > 0 ? Math.Clamp((2.5 * latencyBase - m.LatencyMs) / (1.5 * latencyBase), 0, 1) : 0;
        static double Ratio(double? value, double? reference) =>
            value is >= 0 && double.IsFinite(value.Value)
                ? Positive(reference) ? Math.Clamp(value.Value / reference!.Value, 0, 1) : 0 : 0;
        double speed = includeSpeed ? 30 * (Ratio(m.DownloadMbps, baseline?.DownloadMbps) +
            Ratio(m.UploadMbps, baseline?.UploadMbps)) : 0;
        return new(25 * Math.Clamp(latency, 0, 1), 0, speed,
            10 * Math.Clamp(m.IpStability, 0, 1), 0, m.UdpReachable == true ? 5 : 0);
    }
}
