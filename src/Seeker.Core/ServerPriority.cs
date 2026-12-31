namespace Seeker.Core;

public static class ServerPriority
{
    public const int Maximum = 10;
    public const int QualityExemption = 3;
    public const int PointsPerLevel = 5;
    public static int Level(string id, IReadOnlyDictionary<string, int>? priorities) =>
        Math.Clamp(priorities?.GetValueOrDefault(id) ?? 0, 0, Maximum);
    public static int Bonus(string id, IReadOnlyDictionary<string, int>? priorities) => Level(id, priorities) * PointsPerLevel;
    public static bool IsProtected(string id, IReadOnlyDictionary<string, int>? priorities) => Level(id, priorities) >= QualityExemption;
    public static bool Reachable(ServerMeasurement m) =>
        m.Reachable && m.LatencyAvailable && double.IsFinite(m.LatencyMs) && m.LatencyMs >= 0;
}
