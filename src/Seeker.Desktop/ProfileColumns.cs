using System.Security;
using System.Text.Json;
using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;
using Seeker.Core;

namespace Seeker.Desktop;

internal static class ProfileColumns
{
    internal sealed record Definition(string Key, string Title, string Sample);
    internal static readonly Definition[] Definitions =
    [
        new("name", "Название", "Название"),
        new("state", "Состояние", "Выключен"),
        new("priority", "Приоритет", "Приоритет"),
        new("availability", "Доступность", "Нет ответа"),
        new("latency", "Задержка, мс", "9999,9"),
        new("download", "Загрузка, Мбит/с", "9999,9"),
        new("upload", "Отдача, Мбит/с", "9999,9"),
        new("ip", "Стабильность IP", "Изменился"),
        new("udp", "UDP", "Нет"),
        new("score", "Баллы", "100"),
        new("rejection", "Причина отбраковки", "Нет надёжного HTTPS-ответа"),
        new("engines", "Формат движков", "Xray, sing-box, Mihomo")
    ];

    internal static string[] Values(ImportedServer server, ServerPreferences preferences,
        LatencySample? latency, ServerMeasurement? measurement, double? score, DateTimeOffset? testedAt,
        DirectNetworkBaseline? baseline = null)
    {
        static string Number(double? value) => value is double n && double.IsFinite(n) ? n.ToString("0.0") : "—";
        return
        [
            server.Name, preferences.Enabled ? "Включён" : "Выключен", preferences.Priority.ToString(),
            latency is null ? "—" : latency.Successes > 0 ? "Да" : latency.Attempts > 0 ? "Нет ответа" : "Ошибка",
            Number(latency?.MedianMs), Number(measurement?.DownloadMbps),
            Number(measurement?.UploadMbps),
            measurement is { IpStabilityAvailable: true } ? measurement.IpStability == 1 ? "Да" : "Нет" : "—",
            measurement?.UdpReachable is bool udp ? udp ? "Да" : "Нет" : "—",
            Score(score ?? (measurement?.RejectionReason is null && measurement?.PreliminaryScore is double preliminary
                ? preliminary + Math.Clamp(preferences.Priority, 0, ServerPriority.Maximum) * ServerPriority.PointsPerLevel : null)),
            measurement?.RejectionReason ?? "—", string.Join(", ", server.CompatibleEngines.Select(EngineSettings.Name))
        ];
    }

    internal static string Score(double? value) => value is double n && double.IsFinite(n) ? n.ToString("0") : "—";

    internal static string[] DirectValues(DirectNetworkBaseline? b)
    {
        static string Number(double? n) => n is double value && double.IsFinite(value) ? value.ToString("0.0") : "—";
        return ["Прямое соединение", "Эталон", "—", b?.ComparableLatencyMs is null ? "—" : "Да",
            Number(b?.ComparableLatencyMs), Number(b?.DownloadMbps), Number(b?.UploadMbps),
            b?.IpStable is bool stable ? stable ? "Да" : "Нет" : "—",
            b?.UdpReachable is bool udp ? udp ? "Да" : "Нет" : "—", "—", "—", "—"];
    }

    internal static IComparable? SortValue(int column, ImportedServer server, ServerPreferences pref,
        LatencySample? latency, ServerMeasurement? m, double? score, DateTimeOffset? testedAt) => column switch
    {
        0 => server.Name, 1 => pref.Enabled, 2 => pref.Priority, 3 => latency?.Successes,
        4 => latency?.MedianMs, 5 => m is { SpeedMeasured: true } ? m.DownloadMbps : null,
        6 => m is { SpeedMeasured: true } ? m.UploadMbps : null,
        7 => m is { IpStabilityAvailable: true } ? m.IpStability : null,
        8 => m?.UdpReachable, 9 => score, 10 => m?.RejectionReason,
        11 => string.Join(", ", server.CompatibleEngines.Select(EngineSettings.Name)), _ => null
    };

    internal static readonly string[] Descriptions =
    [
        "Название сервера. Прямое соединение показывает исходную сеть без HTTP-прокси Seeker.",
        "Включённые профили участвуют в проверке и автовыборе.",
        "Приоритет 0–10 добавляет по 5 баллов за уровень. С уровня 3 профиль исключается только при недоступности.",
        "Удалось ли получить ответ от контрольного сайта через сервер.",
        "Время доставки HTTPS-запроса до контрольного сайта и ответа обратно. Чем меньше, тем быстрее отклик. Единица — мс.",
        "Сколько данных сервер передаёт вам за секунду. Больше лучше для скачивания и видео. Единица — Мбит/с.",
        "Сколько данных вы отправляете через сервер за секунду. Больше лучше для отправки файлов и звонков. Единица — Мбит/с.",
        "Сохраняется ли внешний IP при повторных запросах к одному сервису. Смена адреса может прервать сеансы.",
        "Проходит ли DNS-запрос через UDP. Полезно для игр и звонков, но проверяет только один сценарий.",
        "Итоговая оценка теста плюс 5 баллов за каждый уровень приоритета. Может превышать 100.",
        "Почему профиль исключён из отбора. Прочерк означает, что причина не записана.",
        "Движки, для которых конфигурацию удалось преобразовать. Работоспособность подтверждается тестом."
    ];
    private sealed record Layout(int Width, int Index, bool Visible = true);
    private const string RegistryPath = @"Software\Seeker\Desktop";

    internal static bool Restore(ListView list, Dictionary<int, int> hidden, out bool hasVisibility)
    {
        hasVisibility = false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryPath);
            if (key?.GetValue("ProfileColumns") is not string json) return false;
            hasVisibility = json.Contains("\"Visible\"", StringComparison.Ordinal);
            var layout = JsonSerializer.Deserialize<Dictionary<string, Layout>>(json);
            if (layout is not null && !layout.ContainsKey("engines") &&
                Definitions.Where(d => d.Key != "engines").All(d => layout.ContainsKey(d.Key)))
                layout["engines"] = new Layout(175, Definitions.Length - 1);
            if (layout is null || Definitions.Any(d => !layout.ContainsKey(d.Key))) return false;
            var entries = Definitions.Select(d => layout[d.Key]).ToArray();
            bool migrating = layout.Count > Definitions.Length;
            var order = Enumerable.Range(0, entries.Length).OrderBy(i => entries[i].Index).ToArray();
            for (int position = 0; position < order.Length; position++)
                entries[order[position]] = entries[order[position]] with
                { Index = position, Visible = migrating || entries[order[position]].Visible };
            if (entries.Any(e => e is null || e.Width is < 16 or > 1200 || e.Index < 0 || e.Index >= entries.Length) ||
                entries.Select(e => e.Index).Distinct().Count() != entries.Length) return false;
            for (int i = 0; i < entries.Length; i++) list.Columns[i].Width = entries[i].Width;
            foreach (int i in Enumerable.Range(0, entries.Length).OrderBy(i => entries[i].Index))
                list.Columns[i].DisplayIndex = entries[i].Index;
            for (int i = 0; i < entries.Length; i++)
                if (!entries[i].Visible) { hidden[i] = entries[i].Width; list.Columns[i].Width = 0; }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or JsonException) { return false; }
    }

    internal static void Save(ListView list, Dictionary<int, int> hidden)
    {
        try
        {
            var layout = Definitions.Select((d, i) => (d.Key, Value: new Layout(
                hidden.GetValueOrDefault(i, list.Columns[i].Width), list.Columns[i].DisplayIndex, !hidden.ContainsKey(i))))
                .ToDictionary(x => x.Key, x => x.Value);
            using var key = Registry.CurrentUser.CreateSubKey(RegistryPath);
            key.SetValue("ProfileColumns", JsonSerializer.Serialize(layout), RegistryValueKind.String);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException) { }
    }
}
