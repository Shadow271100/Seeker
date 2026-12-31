namespace Seeker.Core;

public sealed record ProxyObservation(string Host, DateTimeOffset At, bool DirectReachable,
    bool ProxyReachable, bool ControlReachable, ProbeEvidence? DirectEvidence = null,
    ProbeEvidence? ProxyEvidence = null, ProbeEvidence? ControlEvidence = null);
public enum ProbeFailure { None, Dns, Connection, Tls, Http, Timeout, Other }
public sealed record ProbeEvidence(bool Reachable, ProbeFailure Failure, int? HttpStatus = null);
public sealed record ProxyNeedDecision(bool UseProxy, string Reason);

// In-memory evidence only. Applying a decision to routing is a separate operation.
public sealed class ProxyNeedDetector
{
    private sealed record State(DateTimeOffset At, int Failures, int Recoveries, DateTimeOffset? EvidenceAt);
    private readonly Dictionary<string, State> states = new(StringComparer.OrdinalIgnoreCase);
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(10);

    public ProxyNeedDecision Observe(ProxyObservation observation)
    {
        var host = Normalize(observation.Host);
        states.TryGetValue(host, out var state);
        if (state is not null && observation.At <= state.At)
            return new(IsActive(host, observation.At), "OutOfOrder");
        if (state is not null && observation.At - state.At > Lifetime) state = null;
        int failures = state?.Failures ?? 0, recoveries = state?.Recoveries ?? 0;
        DateTimeOffset? evidence = state?.EvidenceAt;
        if (evidence is { } time && observation.At - time > Lifetime) evidence = null;
        if (!observation.ControlReachable || !observation.ProxyReachable)
        {
            failures = recoveries = 0;
        }
        else if (!observation.DirectReachable)
        {
            failures++;
            recoveries = 0;
            if (failures >= 2) evidence = observation.At;
        }
        else
        {
            recoveries++;
            failures = 0;
            if (recoveries >= 2) evidence = null;
        }
        if (!states.ContainsKey(host) && states.Count >= 4096)
            states.Remove(states.MinBy(p => p.Value.At).Key);
        states[host] = new(observation.At, failures, recoveries, evidence);
        return new(evidence.HasValue, evidence.HasValue ? "RepeatedDifferentialEvidence" : "DirectOrUnconfirmed");
    }

    public bool IsActive(string host, DateTimeOffset now) =>
        states.TryGetValue(Normalize(host), out var state) && state.EvidenceAt is { } evidence &&
        now >= evidence && now - evidence <= Lifetime;

    private static string Normalize(string host)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new ArgumentException("A host name is required.");
        return host;
    }
}
