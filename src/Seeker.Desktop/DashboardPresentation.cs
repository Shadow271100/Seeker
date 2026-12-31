namespace Seeker.Desktop;

internal enum ServerDisplayState { Disabled, Untested, Rejected, Working, Active }

internal static class DashboardPresentation
{
    internal static ServerDisplayState State(bool enabled, bool active, bool hasCurrentTest, bool rejected) =>
        !enabled ? ServerDisplayState.Disabled :
        active ? ServerDisplayState.Active :
        !hasCurrentTest ? ServerDisplayState.Untested :
        rejected ? ServerDisplayState.Rejected : ServerDisplayState.Working;

    internal static bool TryPriority(string? text, out bool enabled, out int priority)
    {
        enabled = false;
        priority = 0;
        string value = text?.Trim() ?? "";
        if (value is "–" or "—" or "-") return true;
        if (!int.TryParse(value, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out int parsed) || parsed is < 0 or > 10) return false;
        enabled = true;
        priority = parsed;
        return true;
    }
}
