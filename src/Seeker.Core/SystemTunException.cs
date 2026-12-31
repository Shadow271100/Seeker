namespace Seeker.Core;

public sealed class SystemTunException(string message, Exception? inner = null) : IOException(message, inner)
{
    public static string ExplainStartup(TunStartupStage stage) => stage switch
    {
        TunStartupStage.Adapter => "Windows не показала адаптер Wintun с ожидаемым идентификатором.",
        TunStartupStage.Route => "На адаптере нет маршрута IPv4 или включённого IPv6.",
        TunStartupStage.Listener => "Маршрут появился, но локальный SOCKS-порт движка недоступен.",
        TunStartupStage.Ownership => "Не удалось подтвердить, что локальный SOCKS-порт принадлежит движку.",
        TunStartupStage.Proxy => "Адаптер и маршрут готовы, но проверка HTTPS через выбранный профиль не прошла.",
        TunStartupStage.TrafficRoute => "Обычные сокеты Windows не используют адаптер TUN для проверяемого адреса.",
        TunStartupStage.TrafficDns => "DNS-запрос через адаптер TUN не получил корректного ответа.",
        TunStartupStage.TrafficHttps => "Обычный HTTPS-трафик Windows через TUN не получил ответ.",
        TunStartupStage.TrafficHelper => "Не удалось запустить доверенный помощник проверки TUN.",
        _ => "Проверка готовности не завершилась."
    };

    internal static string ExplainCoreExit(int exitCode, string diagnostic)
    {
        string text = diagnostic.ToLowerInvariant();
        if (text.Contains("access denied") || text.Contains("access is denied") || text.Contains("0x80070005"))
            return "Windows отказала в доступе к TUN или фильтрам сети. Проверьте запуск от администратора.";
        if (text.Contains("wintun") || text.Contains("adapter"))
            return "Движок не смог открыть или создать адаптер Wintun.";
        if (text.Contains("route") || text.Contains("interface"))
            return "Движок не смог настроить сетевой интерфейс или маршруты.";
        if (text.Contains("wfp") || text.Contains("filter"))
            return "Движок не смог настроить фильтры Windows.";
        return $"Движок завершился при запуске TUN (код {exitCode}).";
    }

    public static string ExplainBlocker(string blocker) => blocker switch
    {
        "ConflictingTunnelRoutes" => "другой VPN использует системные маршруты",
        "OutboundInterfaceMissing" or "OutboundInterfaceAmbiguous" => "исходящий интерфейс не найден или неоднозначен",
        "OutboundIpv4Unavailable" => "на интерфейсе недоступен IPv4",
        "OutboundIpv6Unavailable" => "на интерфейсе недоступен IPv6. Проверьте настройку IPv6 в режиме TUN",
        "OutboundWeakHostSendWouldChange" or "OutboundForwardingMayLoop" or "OutboundInterfaceStateUnknown" =>
            "состояние интерфейса не позволяет безопасно настроить маршруты",
        "TunnelIdentityAlreadyExists" => "имя адаптера уже занято",
        _ => blocker
    };
}

public enum TunStartupStage { Adapter, Route, Listener, Ownership, Proxy, TrafficRoute, TrafficDns, TrafficHttps, TrafficHelper, Ready }

public static class TunStartupReadiness
{
    public static TunStartupStage Evaluate(NetworkStateSnapshot state, Guid adapterId, bool requireIpv6 = false)
    {
        var adapters = state.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var id) && id == adapterId).ToArray();
        if (adapters.Length == 0) return TunStartupStage.Adapter;
        bool HasRoute(string family, string prefix) => adapters.Any(i => i.Family == family &&
            state.Routes.Any(r => r.InterfaceIndex == i.Index && r.Prefix == prefix));
        bool v4 = HasRoute("IPv4", "0.0.0.0/0") || HasRoute("IPv4","0.0.0.0/1") && HasRoute("IPv4","128.0.0.0/1");
        bool v6 = HasRoute("IPv6", "::/0") || HasRoute("IPv6","::/1") && HasRoute("IPv6","8000::/1");
        return v4 && (!requireIpv6 || v6)
            ? TunStartupStage.Proxy : TunStartupStage.Route;
    }
}
