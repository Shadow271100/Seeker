using Microsoft.Win32;
using Seeker.Core;
using System.Diagnostics;
using System.Text.Json;
using System.Net;
using static Seeker.Desktop.DashboardTheme;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private sealed class PolicyEditor
    {
        private readonly MainForm form;
        private readonly List<TrafficRule> rules;
        private readonly ListBox list;
        private readonly CheckBox lan, enabled;
        private readonly ComboBox kind, via, net;
        private readonly TextBox value, ports, group;
        private string[] GeoNames(string type)
        {
            var dir = form.corePath == null ? Path.GetFullPath("../../../../vendor/xray", AppContext.BaseDirectory)
                : Path.GetDirectoryName(form.corePath)!;
            var path = Path.Combine(dir, type + ".dat");
            if (!File.Exists(path)) throw new FormatException("Рядом с Xray отсутствует база " + type + ".dat.");
            using var reader = new BinaryReader(File.OpenRead(path));
            var names = new List<string>();
            // Top-level protobuf list, each embedded record starts with country_code.
            while (reader.BaseStream.Position < reader.BaseStream.Length)
            {
                if (reader.ReadByte() != 10) throw new FormatException("Неизвестный формат базы Geo.");
                int length = reader.Read7BitEncodedInt();
                long end = reader.BaseStream.Position + length;
                if (length < 2 || end > reader.BaseStream.Length || reader.ReadByte() != 10) throw new FormatException("Повреждённая база Geo.");
                int size = reader.Read7BitEncodedInt();
                if (size is < 1 or > 255 || reader.BaseStream.Position + size > end) throw new FormatException("Некорректная запись Geo.");
                names.Add(System.Text.Encoding.UTF8.GetString(reader.ReadBytes(size)).ToLowerInvariant());
                reader.BaseStream.Position = end;
            }
            return names.Order().ToArray();
        }
        private int index = -1;
        private bool loading, edited;
        private static readonly string[] Kinds = ["domain","suffix","ip","geoip","geosite","any"];
        private static readonly string[] Via = ["proxy","direct","block"];
        private static readonly string[] Names = ["VPN","Напрямую","Блокировать"];
        private static readonly string[] Nets = ["","tcp","udp"];

        internal PolicyEditor(MainForm form, Fields f, TrafficPolicy initial)
        {
            this.form = form;
            rules = new(initial.Checked().Rules ?? []);
            f.LabelLine("Порядок обработки", true);
            f.LabelLine("Срабатывает первое подходящее правило. В TUN сначала проверяются DNS и прямые исключения. Затем идут правила ниже, локальная сеть, выбранные программы и сайты.");
            lan = f.Check("Локальная сеть напрямую", initial.Lan);
            list = f.Add(new ListBox { Height = 115, AccessibleName = "Приоритет правил", BackColor = Surface,
                ForeColor = DashboardTheme.Text, HorizontalScrollbar = true, IntegralHeight = false });
            void Button(string text, Action click)
            {
                f.Add(PageButton(text)).Click += (_, _) =>
                {
                    try { click(); }
                    catch (Exception ex) when (ex is FormatException or IOException or UnauthorizedAccessException or JsonException)
                    { MessageBox.Show(form, ex is FormatException ? ex.Message : "Не удалось прочитать или сохранить файл правил.", "Seeker"); }
                };
            }
            Button("Новое правило", () => { Flush(); Load(-1); value!.Focus(); });
            Button("Выше в списке", () => Move(-1));
            Button("Ниже в списке", () => Move(1));
            Button("Удалить правило", () =>
            {
                if (index < 0) throw new FormatException("Сначала выберите правило.");
                rules.RemoveAt(index); Load(-1);
            });
            f.LabelLine("Условия правила", true);
            enabled = f.Check("Правило включено", true);
            group = f.Field("Группа (необязательно)", "");
            kind = f.Choice("Что проверять", ["Точный домен", "Домен и поддомены", "IP или подсеть", "GeoIP · страна", "GeoSite · категория", "Любой адрес"]);
            value = f.Field("Адрес, код страны или категория", "");
            f.LabelLine("Примеры — example.org, *.example.org, 10.0.0.0/8, ru, google. Для Geo нужен Xray или TUN. IP проверяется по адресу назначения без дополнительного запроса DNS.");
            ports = f.Field("Порт или диапазон · пусто для всех", "");
            net = f.Choice("Протокол", ["TCP и UDP","TCP","UDP"]);
            via = f.Choice("Действие", Names);
            foreach (var box in new[] { group, value, ports }) box.TextChanged += (_, _) => edited |= !loading;
            foreach (var choice in new[] { kind, net, via }) choice.SelectedIndexChanged += (_, _) => edited |= !loading;
            enabled.CheckedChanged += (_, _) => edited |= !loading;
            void GeoHints()
            {
                value.AutoCompleteMode = AutoCompleteMode.None;
                if (kind.SelectedIndex is not (3 or 4)) return;
                try
                {
                    var hints = new AutoCompleteStringCollection();
                    hints.AddRange(GeoNames(Kinds[kind.SelectedIndex]));
                    value.AutoCompleteCustomSource = hints;
                    value.AutoCompleteSource = AutoCompleteSource.CustomSource;
                    value.AutoCompleteMode = AutoCompleteMode.SuggestAppend;
                }
                catch (Exception e) when (e is IOException or FormatException or UnauthorizedAccessException) { }
            }
            kind.SelectedIndexChanged += (_, _) => { GeoHints(); value.Enabled = kind.SelectedIndex != 5; if (!value.Enabled) value.Clear(); };
            Button("Сбросить поля", () => Load(-1));
            Button("Применить к списку", () => { if (!edited && index < 0) throw new FormatException("Задайте условия правила."); Flush(); Load(-1); f.ScrollControlIntoView(list); });
            Button("Включить группу", () => ToggleGroup(true));
            Button("Выключить группу", () => ToggleGroup(false));
            f.LabelLine("Обмен правилами", true);
            f.LabelLine("Файл содержит правила и режим локальной сети. Импорт заменяет черновик. До сохранения можно отменить изменения.");
            Button("Импорт JSON…", () =>
            {
                using var d = new OpenFileDialog { Filter="Правила Seeker|*.json" };
                if (d.ShowDialog(form) != DialogResult.OK) return;
                if (new FileInfo(d.FileName).Length > 1048576) throw new FormatException("Файл больше 1 МБ.");
                var next = TrafficPolicy.Import(File.ReadAllText(d.FileName));
                if (MessageBox.Show(form, $"Заменить список? Правил в файле — {next.Rules!.Length}.", "Seeker", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
                rules.Clear(); rules.AddRange(next.Rules); lan.Checked = next.Lan; Load(-1); f.ScrollControlIntoView(list);
            });
            Button("Экспорт JSON…", () =>
            {
                Flush();
                using var d = new SaveFileDialog { Filter="Правила Seeker|*.json", FileName="seeker-rules.json" };
                if (d.ShowDialog(form) == DialogResult.OK)
                    File.WriteAllText(d.FileName, JsonSerializer.Serialize(new TrafficPolicy(lan.Checked, rules.ToArray()), new JsonSerializerOptions { WriteIndented=true }));
            });
            list.SelectedIndexChanged += (_, _) =>
            {
                if (loading || list.SelectedIndex < 0) return;
                int next = list.SelectedIndex;
                try { Flush(); Load(next); }
                catch (FormatException e) { loading = true; list.SelectedIndex = index; loading = false; MessageBox.Show(form,e.Message,"Seeker"); }
            };
            Load(-1);
        }

        private void Flush()
        {
            if (!edited) return;
            var r = new TrafficRule(Kinds[kind.SelectedIndex], value.Text, Via[via.SelectedIndex],
                ports.Text.Trim(), Nets[net.SelectedIndex], group.Text, enabled.Checked).Checked();
            if (index < 0) { index = rules.Count; rules.Add(r); } else rules[index] = r;
            edited = false;
            Load(index);
        }
        private void Load(int selected)
        {
            loading = true;
            index = selected;
            list.BeginUpdate();
            list.Items.Clear();
            int number = 0;
            foreach (var rule in rules)
                list.Items.Add($"{++number}. {(rule.Enabled ? "" : "Выкл. ")}{rule.Group}  {Names[Array.IndexOf(Via,rule.Via)]}  {(rule.Kind=="any" ? "*" : rule.Value)}  {rule.Ports} {rule.Network}");
            list.SelectedIndex = selected;
            list.EndUpdate();
            var r = index < 0 ? new TrafficRule("domain","","proxy") : rules[index];
            enabled.Checked = r.Enabled;
            kind.SelectedIndex = Array.IndexOf(Kinds,r.Kind);
            via.SelectedIndex = Array.IndexOf(Via,r.Via);
            net.SelectedIndex = Array.IndexOf(Nets,r.Network);
            value.Text = r.Value; ports.Text = r.Ports; group.Text = r.Group;
            edited = loading = false;
        }
        private void Move(int delta)
        {
            Flush();
            if (index < 0) throw new FormatException("Сначала выберите правило.");
            int target = index + delta;
            if (target < 0 || target >= rules.Count) return;
            (rules[index],rules[target]) = (rules[target],rules[index]); Load(target);
        }
        private void ToggleGroup(bool on)
        {
            Flush();
            if (index < 0 || group.Text.Trim() == "") throw new FormatException("Выберите правило с названием группы.");
            for (int i=0; i<rules.Count; i++)
                if (rules[i].Group.Equals(group.Text.Trim(),StringComparison.OrdinalIgnoreCase)) rules[i] = rules[i] with { Enabled=on };
            Load(index);
        }
        internal TrafficPolicy? Result()
        {
            Flush();
            foreach (var category in rules.Where(r => r.Enabled && r.Kind is "geoip" or "geosite").GroupBy(r => r.Kind))
            {
                var known = GeoNames(category.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var r in category)
                    if (!known.Contains(r.Value)) throw new FormatException("В базе " + r.Kind + " нет категории " + r.Value + ".");
            }
            return !lan.Checked && rules.Count == 0 ? null : new TrafficPolicy(lan.Checked,rules.ToArray()).Checked();
        }

        internal void Preview(Fields f, Func<bool> split, Func<string[]> proxy, Func<string[]> direct, Func<bool> tun,
            Func<bool> only, Func<string[]> programs, Func<string[]> vpnPrograms)
        {
            f.LabelLine("Проверить черновик без подключения", true);
            f.LabelLine("Расчёт по текущим условиям. Динамические связи и DNS не запрашиваются.");
            var host = f.Field("Домен или IP", "");
            var app = f.Field("Путь к программе (необязательно)", "");
            var port = f.Number("Порт",443,65535);
            var protocol = f.Choice("Транспорт", ["TCP","UDP"]);
            var result = f.Add(new Label { ForeColor=Teal });
            string Predict()
            {
                string address = RoutingHost.Normalize(host.Text.Trim());
                bool matchApp = programs().Contains(app.Text.Trim(),StringComparer.OrdinalIgnoreCase);
                if (tun() && port.Value == 53) return "VPN · DNS";
                if (tun() && matchApp) return "Напрямую · исключение приложения";
                var policy = Result();
                if (policy != null)
                {
                    foreach (var r in policy.Ordered())
                    {
                        if (r.Kind is "geoip" or "geosite") return "Для проверки Geo нужен журнал работающего TUN.";
                        if (r.Matches(address, (int)port.Value, protocol.SelectedIndex == 0 ? "tcp" : "udp"))
                            return Names[Array.IndexOf(Via,r.Via)] + " · " + (r.Value == "" ? "любой адрес" : r.Value);
                    }
                }
                if (tun() && vpnPrograms().Contains(app.Text.Trim(),StringComparer.OrdinalIgnoreCase)) return "VPN · выбранное приложение";
                if(split())
                    foreach(var (host,via) in direct().Select(h=>(RoutingHost.Normalize(h),"Напрямую")).Concat(
                        proxy().Select(h=>(RoutingHost.Normalize(h),"VPN"))).OrderByDescending(p=>p.Item1.Length))
                        if(address==host || !IPAddress.TryParse(address,out _) && address.EndsWith("."+host,StringComparison.Ordinal))
                            return via+" · список адресов";
                return tun() && only() ? "Напрямую · общий маршрут" : "VPN · общий маршрут";
            }
            f.Add(PageButton("Проверить маршрут")).Click += (_, _) =>
            {
                try { result.Text = Predict(); }
                catch (FormatException ex) { result.Text = ex.Message; }
                catch (ArgumentException) { result.Text = "Проверьте адрес." ; }
                f.PerformLayout();
                f.ScrollControlIntoView(result);
            };
        }
    }
}
