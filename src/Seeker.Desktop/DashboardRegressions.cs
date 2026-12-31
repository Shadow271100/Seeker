using System.Runtime.InteropServices;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    // GDI+ can round bilinear samples differently when painting a clipped child.
    private static bool SameBackdrop(Color a, Color b) =>
        Math.Abs(a.R - b.R) <= 2 && Math.Abs(a.G - b.G) <= 2 && Math.Abs(a.B - b.B) <= 2;
    private void VerifyHorizontalGeometry()
    {
        if (dashboardHero is not { } hero) return;
        var detect=hero.Controls.OfType<ToggleSwitch>().SingleOrDefault(t=>t.AccessibleName=="Автоматическое определение")
            ?? throw new InvalidOperationException("Нет тумблера автоматического определения");
        if(!detect.Checked)throw new InvalidOperationException("Распознавание должно быть включено по умолчанию");
        bool server=autoToggle.Checked;
        detect.Checked=false;
        if(Book(Guid.Empty).Detection.Enabled || autoToggle.Checked!=server)throw new InvalidOperationException("Неверное отключение определения");
        detect.Checked=true;
        if(!Book(Guid.Empty).Detection.Enabled || autoToggle.Checked!=server)throw new InvalidOperationException("Неверное включение определения");
        var original = ClientSize;
        var originalState = powerButton.VisualState;
        SendMessage(Handle, 0x0231, IntPtr.Zero, IntPtr.Zero); // WM_ENTERSIZEMOVE
        try
        {
            foreach (int width in Enumerable.Range(0, 155).Select(i => 340 + i * 4)
                         .Concat(Enumerable.Range(0, 155).Reverse().Select(i => 340 + i * 4)))
            {
                ClientSize = new(width, 420);
                var controls = new Control[] { tunToggle, powerButton, autoToggle, detect };
                if(detect.Top<=autoToggle.Bottom || Math.Abs(detect.Left+detect.Width/2-autoToggle.Left-autoToggle.Width/2)>1)
                    throw new InvalidOperationException("Распознавание должно быть под AUTO");
                foreach (var control in controls)
                    if (!hero.ClientRectangle.Contains(control.Bounds))
                        throw new InvalidOperationException($"Outside hero at {width}: {control.GetType().Name} {control.Bounds}, hero={hero.ClientRectangle}");
                for (int i = 0; i < controls.Length; i++)
                    for (int j = i + 1; j < controls.Length; j++)
                        if (controls[i].Bounds.IntersectsWith(controls[j].Bounds))
                            throw new InvalidOperationException($"Overlapping controls at {width}: {controls[i].Bounds} / {controls[j].Bounds}");
                foreach (var toggle in new[] { tunToggle, autoToggle })
                {
                    int textWidth = TextRenderer.MeasureText(toggle.Text, toggle.Font, Size.Empty, TextFormatFlags.NoPadding).Width;
                    if (toggle.Width < textWidth + 8 || toggle.Size != toggle.TrackSize)
                        throw new InvalidOperationException($"Clipped toggle label at {width}: {toggle.Text}");
                }
            }
            powerButton.VisualState = PowerVisualState.Off;
            using var image = new Bitmap(powerButton.Width, powerButton.Height);
            powerButton.DrawToBitmap(image, powerButton.ClientRectangle);
            int builds = powerButton.FaceBuildCount;
            powerButton.DrawToBitmap(image, powerButton.ClientRectangle);
            if (powerButton.FaceBuildCount != builds)
                throw new InvalidOperationException("Unchanged power face was rebuilt during repaint.");
        }
        finally
        {
            SendMessage(Handle, 0x0232, IntPtr.Zero, IntPtr.Zero); // WM_EXITSIZEMOVE
            powerButton.VisualState = originalState;
            ClientSize = original;
            Application.DoEvents();
        }
    }

    [DllImport("user32.dll")] private static extern IntPtr GetCursor();
    [DllImport("user32.dll")] private static extern IntPtr SetCursor(IntPtr cursor);
    [DllImport("user32.dll")] private static extern IntPtr ChildWindowFromPointEx(IntPtr hwnd, Point point, uint flags);
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RectangleRect rect);
    [StructLayout(LayoutKind.Sequential)] private struct RectangleRect { public int Left, Top, Right, Bottom; }

    internal void VerifyPaintingRegressions()
    {
        static void CheckCells(LatencySample? ping,ServerMeasurement? m,ProbeStep step,params string[] expected)
        {
            if(!TestCells(ping,m,step).SequenceEqual(expected))
                throw new InvalidOperationException("Test display: "+step);
        }
        var goodPing=new LatencySample(108,5,5);
        var partialTest=new ServerMeasurement("sample",DateTimeOffset.UtcNow,true,108,0,0,0,0,IpStabilityAvailable:false);
        CheckCells(null,null,ProbeStep.None,"—","—","—","—");
        CheckCells(null,null,ProbeStep.Ping,"…","—","—","—");
        CheckCells(new(null,5,0),null,ProbeStep.None,"?","—","—","—");
        CheckCells(goodPing,partialTest,ProbeStep.Ip,"108","—","…","—");
        var unknownIp=partialTest with { IpIssue="Тайм-аут" };
        CheckCells(goodPing,unknownIp,ProbeStep.Udp,"108","—","?","…");
        var estonia=unknownIp with { UdpReachable=true,DownloadMbps=78 };
        CheckCells(goodPing,estonia,ProbeStep.None,"108","78/—","?","Да");
        CheckCells(goodPing,estonia,ProbeStep.Upload,"108","78/…","?","Да");
        CheckCells(goodPing,estonia with {SpeedIssue="Ошибка"},ProbeStep.None,"108","78/?","?","Да");
        CheckCells(goodPing,partialTest with {UdpIssue="Тайм-аут"},ProbeStep.Download,"108","…/—","—","?");
        CheckCells(goodPing,partialTest with {IpStabilityAvailable=true,UdpReachable=false,SpeedIssue="Ошибка"},ProbeStep.None,"108","?/—","Нет","Нет");
        if (Available(new LatencySample(null, 3, 0)) || !Available(new LatencySample(20, 3, 3)))
            throw new InvalidOperationException("Availability gate");
        const string link = "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls#Test";
        var matrix = new ZXing.QrCode.QRCodeWriter().encode(link, ZXing.BarcodeFormat.QR_CODE, 240, 240);
        using var qr = new Bitmap(240, 240);
        for (int y = 0; y < 240; y++)
            for (int x = 0; x < 240; x++) qr.SetPixel(x, y, matrix[x,y] ? Color.Black : Color.White);
        var scratch = new SubscriptionCatalog();
        if (ReadQr(qr) != link || CatalogEditor.ImportProfiles(scratch, link) != 1 ||
            CatalogEditor.ImportProfiles(scratch, link) != 0 || scratch.ManualIds.Count != 1)
            throw new InvalidOperationException("VPN import");
        VerifyCrystalRendering();
        VerifyFullRingColorMotion();
        VerifySplitPowerButton();
        VerifyHorizontalGeometry();
        VerifyFluidTable();
        VerifyToggleFill();
        VerifyRapidResizePainting();
        VerifyDeferredSettings();
        var reportText = DirectReport(new(DateTimeOffset.UtcNow, 10, 25, 50, 20,
            ExternalIp: "192.0.2.1", PingTarget: new Uri("https://private.example/secret")));
        if (reportText.Contains("192.0.2.1") || reportText.Contains("private.example") || reportText.Contains("secret"))
            throw new InvalidOperationException("Private data in direct report");
        VerifySettingsPages();
        var failures = new List<string>();
        for (int i = 0; i < 12; i++)
        {
            int x = (int)((i + .5) * 360 / 12);
            if (PriorityStrip.ValueAt(x, 360) != i - 1)
                throw new InvalidOperationException($"Неверная ячейка приоритета {i}.");
        }
        if (PriorityStrip.ValueAt(-1, 360) != -2 || PriorityStrip.ValueAt(360, 360) != -2)
            throw new InvalidOperationException("Полоса принимает значения за границей.");
        if (previewActiveId is { } priorityId)
        {
            using var sourceMenu=GroupMenu(catalog.Groups().First().Key);
            var menuNames=sourceMenu.Items.Cast<ToolStripItem>().Select(item=>item.Text).ToArray();
            if(!menuNames.Contains("Переименовать группу") || !menuNames.Contains("Удалить группу") || menuNames.Contains("Удалить"))
                throw new InvalidOperationException("Group menu");
            using var menu = CreateServerMenu(priorityId);
            if (menu.Items.Count != 5 || menu.Items[3].Text != "Оптимизировать сервер" || menu.Items[2] is not ToolStripMenuItem tests ||
                !tests.DropDownItems.Cast<ToolStripItem>().Select(x => x.Text).SequenceEqual(new[] { "Полный", "Пинг + скорость", "Очистить результаты", "Полный даже при пинге > 200 мс" }))
                throw new InvalidOperationException("Server menu");
            foreach (int value in new[] { -1, 0, 10 })
            {
                ShowPriorityStrip(priorityId);
                Application.DoEvents();
                if (priorityPopup is not { Visible: true } popup ||
                    popup.Items[0] is not ToolStripControlHost { Control: PriorityStrip strip } ||
                    !profiles.TryGetRowBounds(priorityId, out var row) || strip.Width != row.Width ||
                    strip.Height >= row.Height)
                    throw new InvalidOperationException("Полоса приоритета не помещается поверх строки.");
                VerifySharedBackdrop();
                int x = (int)((value + 1.5) * strip.Width / 12);
                SendMessage(strip.Handle, 0x0202, IntPtr.Zero, (IntPtr)((strip.Height / 2 << 16) | x));
                Application.DoEvents();
                var pref = catalog.GetPreferences(priorityId);
                if (priorityPopup is not null || pref.Enabled != (value >= 0) || (value >= 0 && pref.Priority != value))
                    throw new InvalidOperationException("Выбор приоритета не применился или полоса не закрылась.");
            }
            dirty = false; // Preview changes are synthetic and must not prompt on close.
        }
        VerifySharedBackdrop();
        VerifyStableServerViewport();
        static IEnumerable<Control> Descendants(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                yield return child;
                foreach (var nested in Descendants(child)) yield return nested;
            }
        }
        var icon = Descendants(this).OfType<DashboardIcon>().First();
        ClientSize = new(420, 400);
        Application.DoEvents();
        int left = icon.Left, iconWidth = icon.Width, iconHeight = icon.Height;
        ClientSize = new(500, 400);
        Application.DoEvents();
        if (icon.Left != left || icon.Width != iconWidth || icon.Height != iconHeight)
            failures.Add("Значки панели меняются при изменении ширины.");
        foreach (int width in new[] { 340, 420, 500, 900 })
        {
            ClientSize = new(width, 400);
            Application.DoEvents();
            int needed = TextRenderer.MeasureText("100", profiles.Font, Size.Empty,
                TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width;
            if (profiles.ColumnWidths.Score < needed)
                failures.Add($"Баллы не помещаются при ширине {width}.");
        }

        Size = MinimumSize;
        int tableHeight = profiles.ClientSize.Height;
        StatusText = "Проверка отображения длинного сообщения состояния подключения.";
        ArrangeDashboard();
        Application.DoEvents();
        if (profiles.ClientSize.Height != tableHeight)
            failures.Add("Сообщение состояния изменило высоту таблицы.");
        if (profiles.ClientSize.Height < Math.Max(24, (int)Math.Round(32 * profiles.DeviceDpi / 96d)) * 2)
            failures.Add("Второй сервер не помещается.");

        ClientSize = new(731, 517);
        Application.DoEvents();
        PopulateScrollPreview();
        if (profiles.HitTest(new Point(5, profiles.ClientSize.Height - 1)).Row is null)
            failures.Add("При прокрутке внизу таблицы остается пустая полоса.");
        if (dashboardHero is { } hero)
        {
            using var background = new Bitmap(hero.Width, hero.Height);
            using (var g = Graphics.FromImage(background))
            using (var origin = new Control { Bounds = hero.ClientRectangle })
                hero.PaintBehind(g, origin);
            if (background.GetPixel(2, 2).ToArgb() != background.GetPixel(hero.Width - 3, 2).ToArgb())
                failures.Add("Неоднородная заливка.");
            foreach (var toggle in new[] { tunToggle, autoToggle })
            {
                using var rendered = new Bitmap(toggle.Width, toggle.Height);
                toggle.DrawToBitmap(rendered, toggle.ClientRectangle);
                var expected = background.GetPixel(toggle.Left + 1, toggle.Top + 1);
                if (!SameBackdrop(rendered.GetPixel(1, 1), expected))
                    failures.Add($"Фон переключателя {toggle.Text} отличается от панели.");
            }
        }
        SendMessage(Handle, 0x0006, IntPtr.Zero, IntPtr.Zero);
        Application.DoEvents();
        SendMessage(Handle, 0x0006, (IntPtr)1, IntPtr.Zero);
        Application.DoEvents();
        if (dashboardHero is { } activeHero)
        {
            using var background = new Bitmap(activeHero.Width, activeHero.Height);
            using (var g = Graphics.FromImage(background))
            using (var origin = new Control { Bounds = activeHero.ClientRectangle })
                activeHero.PaintBehind(g, origin);
            using var rendered = new Bitmap(tunToggle.Width, tunToggle.Height);
            tunToggle.DrawToBitmap(rendered, tunToggle.ClientRectangle);
            if (!SameBackdrop(rendered.GetPixel(1, 1), background.GetPixel(tunToggle.Left + 1, tunToggle.Top + 1)))
                failures.Add("После активации фон переключателя не восстановился.");
        }
        powerButton.VisualState = PowerVisualState.Off;
        if (failures.Count > 0) throw new InvalidOperationException(string.Join(Environment.NewLine, failures));
    }

    private static void VerifyFullRingColorMotion()
    {
        var animation = new RingProgress();
        animation.Set(.5f, 0);
        animation.Advance(130);
        if (Math.Abs(animation.Value - .25f) > .001f) throw new InvalidOperationException("Нет плавного заполнения.");
        animation.Finish(false, 130);
        animation.Advance(390);
        if (animation.Value != 1 || !animation.Finishing) throw new InvalidOperationException("Нет полного кольца.");
        animation.Advance(570);
        animation.Advance(845);
        if (animation.Value <= 0 || animation.Value >= 1) throw new InvalidOperationException("Нет обратного заполнения.");
        animation.Advance(1120);
        if (animation.Value != 0) throw new InvalidOperationException("Кольцо не погасло.");
        var scan = new ScanRingProgress();
        var shortScan = new RingProgress();
        shortScan.Snap(.1f);
        shortScan.Finish(false, 0, true);
        shortScan.Advance(260);
        if (shortScan.Value <= .1f || shortScan.Value >= .2f)
            throw new InvalidOperationException("Скачок при завершении короткого теста.");
        shortScan.Advance(1900);
        if (shortScan.Value != 1) throw new InvalidOperationException("Не завершено заполнение.");
        float previous = 0;
        foreach (var p in new[] { new ScanProgress("latency", 1, 2), new ScanProgress("latency", 2, 2),
                     new ScanProgress("full", 1, 2), new ScanProgress("speed", 1, 1) })
        {
            float value = scan.Report(p, 0);
            if (value < previous) throw new InvalidOperationException("Прогресс пошёл назад.");
            previous = value;
        }
        previous = scan.Sample(2500);
        if (previous <= 0 || previous > .10f) throw new InvalidOperationException("Нет резерва до завершения тестов.");
        if (ProfileColumns.Score(98.72) != "99" || ProfileColumns.Score(100) != "100" || ProfileColumns.Score(null) != "—")
            throw new InvalidOperationException("Баллы должны отображаться целыми.");
        var multi = new ScanRingProgress();
        multi.Reset(2, 0);
        float firstPass = multi.Report(new ScanProgress("speed", 1, 1), 0);
        float secondPass = multi.Report(new ScanProgress("baseline", 0, 1), 10);
        if (firstPass > .51f || secondPass < firstPass)
            throw new InvalidOperationException("Неверный прогресс нескольких движков.");
        var estimate = new ScanRingProgress();
        estimate.Report(new ScanProgress("speed", 0, 4), 0);
        float early = estimate.Sample(3000), later = estimate.Sample(6000);
        if (!(early > 0 && later > early && later < 1))
            throw new InvalidOperationException("Прогресс должен двигаться между событиями теста.");
        if (estimate.Sample(600000) >= estimate.Sample(6000000))
            throw new InvalidOperationException("Прогресс остановился при долгом тесте.");
        var overrun = new ScanRingProgress();
        overrun.Report(new ScanProgress("speed", 1, 1), 0);
        float hour = overrun.Sample(3600000);
        float laterHour = overrun.Sample(3660000);
        if (laterHour - hour < .00001f)
            throw new InvalidOperationException("При долгом тесте заполнение практически останавливается.");
        var continuous = new ScanRingProgress();
        continuous.Report(new ScanProgress("latency", 0, 10), 0);
        float last = continuous.Sample(1000);
        float report = continuous.Report(new ScanProgress("latency", 10, 10), 1000);
        if (report != last) throw new InvalidOperationException("Отчёт теста скачком изменил угол.");
        for (int time = 1016; time <= 10000; time += 16)
        {
            float next = continuous.Sample(time);
            if (next <= last) throw new InvalidOperationException("Заполнение остановилось между отчётами.");
            last = next;
        }
        var quiet = new ScanRingProgress();
        quiet.Reset(1, 0);
        float edge = 0;
        for (int ms = 16; ms <= 180000; ms += 16)
        {
            if (ms == 32000) quiet.Report(new ScanProgress("speed", 0, 8), ms);
            float next = quiet.Sample(ms);
            if (next <= edge || next-edge > .00065f)
                throw new InvalidOperationException($"Ring stalled or jumped at {ms} ms.");
            edge = next;
        }
        var late = new ScanRingProgress();
        late.Reset(1, 0);
        late.Report(new ScanProgress("speed", 9, 12), 0);
        float atMinute = late.Sample(60000);
        float afterWait = late.Sample(120000);
        if (atMinute < .5 || afterWait - atMinute < .06 || afterWait > .94)
            throw new InvalidOperationException($"Long speed phase: {atMinute:P2} -> {afterWait:P2}");
        static float Plan(int servers, int remaining)
        {
            var scan = new ScanRingProgress();
            scan.Reset(1, 0, servers: servers);
            scan.Report(new ScanProgress("baseline", 0, 1), 0);
            scan.Report(new ScanProgress("latency", 0, servers), 20000);
            scan.Report(new ScanProgress("full", 0, remaining), 30000);
            scan.Report(new ScanProgress("speed", 0, remaining), 50000);
            return scan.Sample(70000);
        }
        if (Plan(12, 1) <= Plan(12, 12) || Plan(1, 1) <= Plan(30, 30))
            throw new InvalidOperationException("Scan progress ignores server count.");
        var transfer = new ScanRingProgress();
        transfer.Reset(1, 0);
        transfer.Report(new ScanProgress("speed", 0, 3), 0);
        float startDown = transfer.Sample(160000);
        float checkpoint = startDown;
        foreach (bool upload in new[] { false, true })
        {
            for (int i = 1; i <= 25; i++)
            {
                double now = 160000 + (upload ? 5000 : 0) + i * 200;
                transfer.Transfer(new SustainedSpeedProgress(upload, i * 4096,
                    TimeSpan.FromMilliseconds(i * 200), Finished: i == 25), now);
            }
            float next = transfer.Sample(upload ? 170000 : 165000);
            if (next - checkpoint < .01f) throw new InvalidOperationException($"Transfer stalled: {next-checkpoint}");
            checkpoint = next;
        }
        var replay = new ScanRingProgress();
        replay.Reset(1, 0);
        replay.Report(new ScanProgress("speed", 0, 1), 0);
        float prior = replay.Sample(60000);
        for (int sec = 61; sec <= 600; sec++)
        {
            float position = replay.Sample(sec * 1000);
            if (position - prior < .00049f || position >= 1)
                throw new InvalidOperationException($"Insufficient motion at {sec}s: {position-prior:F7}");
            prior = position;
        }
        var follower = new RingProgress();
        follower.Follow(0, 0);
        follower.Follow(1, 16);
        if (follower.Value <= 0 || follower.Value > .1f)
            throw new InvalidOperationException("Скачок заполнения кольца.");
        using var button = new PowerButton { Size = new Size(240, 240) };
        Bitmap Render(float progress)
        {
            button.PreviewProgress = progress;
            var image = new Bitmap(240, 240);
            button.DrawToBitmap(image, button.ClientRectangle);
            return image;
        }
        var longScan = new ScanRingProgress();
        longScan.Reset(1, 0);
        longScan.Report(new ScanProgress("speed", 0, 1), 0);
        int contrast = -1;
        for (int seconds = 60; seconds <= 191; seconds++)
        {
            using var frame = Render(longScan.Sample(seconds * 1000));
            int sum = 0;
            for (int sample = 0; sample < 1440; sample++)
            {
                double radians = Math.PI * sample / 720;
                var pixel = frame.GetPixel((int)(120 + 103 * Math.Sin(radians)), (int)(120 - 103 * Math.Cos(radians)));
                sum += Math.Max(pixel.R, Math.Max(pixel.G, pixel.B)) - Math.Min(pixel.R, Math.Min(pixel.G, pixel.B));
            }
            if (sum <= contrast) throw new InvalidOperationException($"Ring did not advance at {seconds}s.");
            contrast = sum;
        }
        using var off = Render(0);
        using var half = Render(.5f);
        using var full = Render(1);
        using var slow = Render(hour);
        using var slowLater = Render(laterHour);
        bool changed = false;
        for (int y = 0; y < 240 && !changed; y++)
            for (int x = 0; x < 240; x++)
                if (slow.GetPixel(x, y).ToArgb() != slowLater.GetPixel(x, y).ToArgb()) { changed = true; break; }
        if (!changed) throw new InvalidOperationException("Медленное заполнение не изменило ни одного пикселя.");
        foreach (int angle in new[] { 45, 135, 225, 315 })
        {
            double a = (angle-90) * Math.PI / 180;
            int x = (int)(120 + 103 * Math.Cos(a)), y = (int)(120 + 103 * Math.Sin(a));
            int expected = (angle < 180 ? full : off).GetPixel(x,y).ToArgb();
            if (half.GetPixel(x,y).ToArgb() != expected)
                throw new InvalidOperationException("Неверное направление заполнения кольца.");
        }
    }

    private static void VerifySplitPowerButton()
    {
        using var host = new Form { StartPosition = FormStartPosition.Manual,
            Location = new Point(-32000, -32000), ShowInTaskbar = false };
        using var button = new PowerButton { Size = new Size(200, 200) };
        host.Controls.Add(button);
        int power = 0, tests = 0;
        button.Click += (_, _) => power++;
        button.TestRequested += (_, _) => tests++;
        host.Show();
        Application.DoEvents();
        void ClickAt(int x, int y)
        {
            var point = (IntPtr)((y << 16) | x);
            SendMessage(button.Handle, 0x0201, (IntPtr)1, point);
            SendMessage(button.Handle, 0x0202, IntPtr.Zero, point);
        }
        ClickAt(100, 75);
        ClickAt(100, 110);
        ClickAt(100, 12); // The ring itself is decorative.
        foreach (var (y, expected) in new[] { (12, 0), (75, 1), (110, 2) })
        {
            SendMessage(button.Handle, 0x0200, IntPtr.Zero, (IntPtr)((y << 16) | 100));
            if (button.HoverArea != expected)
                throw new InvalidOperationException("Подсвечивается неверная область кнопки.");
        }
        if (power != 1 || tests != 1)
            throw new InvalidOperationException($"Области кнопки вызвали питание {power}, тесты {tests}.");
        host.Close();
    }

    private static void VerifyCrystalRendering()
    {
        foreach (var size in new[] { new Size(1320, 580), new Size(420, 340), new Size(900, 680), new Size(600, 900) })
        {
            using var frame = new DashboardFrame { Size = size };
            using var canvas = new Bitmap(size.Width, size.Height);
            using (var graphics = Graphics.FromImage(canvas)) frame.PaintBackdrop(graphics, Point.Empty);
            for (int x = 5; x < size.Width; x += 37)
                for (int y = 45; y < size.Height; y += 31)
                    if (canvas.GetPixel(x,y).ToArgb() != DashboardTheme.Background.ToArgb())
                        throw new InvalidOperationException("Неоднородный фон.");
        }
        using var button = new PowerButton { Size = new Size(200, 200), PreviewProgress = 1 };
        using var face = new Bitmap(200, 200);
        button.DrawToBitmap(face, button.ClientRectangle);
        var edge = face.GetPixel(100, 4);
        if (Math.Max(edge.R, Math.Max(edge.G, edge.B)) < 100)
            throw new InvalidOperationException("На внешнем крае кольца осталась обводка.");
        using var seamButton = new PowerButton { Size = new Size(200, 200), BackColor = Color.Magenta };
        using var seamImage = new Bitmap(200, 200);
        seamButton.DrawToBitmap(seamImage, seamButton.ClientRectangle);
        for (int angle = 0; angle < 360; angle += 3)
        {
            double a = angle * Math.PI / 180;
            int x = (int)(100 + 74.5 * Math.Cos(a)), y = (int)(100 + 74.5 * Math.Sin(a));
            var pixel = seamImage.GetPixel(x, y);
            if (pixel.R > 150 && pixel.B > 150 && pixel.G < 100)
                throw new InvalidOperationException("Просвет на внутренней границе кольца.");
        }
        using var toggle = new ToggleSwitch("AUTO") { Size = new Size(70, 32), Checked = true };
        using var track = new Bitmap(70, 32);
        toggle.DrawToBitmap(track, toggle.ClientRectangle);
        var green = track.GetPixel(10, 16);
        if (green.G < green.R + 55 || green.G < green.B + 20)
            throw new InvalidOperationException("Зелёная заливка включённого тумблера недостаточно заметна.");
    }

    private static void VerifyFluidTable()
    {
        using var list = new ServerList { Dock = DockStyle.None, Size = new(340, 95) };
        list.SetRows(Enumerable.Range(0, 40).Select(i => new ServerRow(i.ToString())).ToList(), "0");
        var columns = list.ColumnWidths;
        foreach (var (w, count) in new[] { (900, 4), (600, 3), (550, 2), (450, 1), (340, 0) })
        {
            list.Width = w * list.DeviceDpi / 96;
            if (list.DetailCount != count || list.HitTest(new Point(8, 4)).Row is not null ||
                list.HitTest(new Point(8, list.HeaderHeight + 1)).Row?.Id != "0")
                throw new InvalidOperationException($"Header or detail count at {w}: {list.DetailCount}");
        }
        foreach (int width in new[] { 400, 600, 900, 340 })
        {
            list.Width = width;
            if (list.ColumnWidths != columns)
                throw new InvalidOperationException("Numeric columns changed width with the viewport.");
        }
        list.SelectRow("39");
        int previousTop = -1;
        for (int h = 95; h <= 200; h++)
        {
            list.Height = h;
            if (!list.TryGetRowBounds("39", out var row) || row.Bottom != h ||
                list.HitTest(new Point(5, h - 1)).Row?.Id != "39" ||
                (previousTop >= 0 && Math.Abs(row.Top - previousTop) > 1))
                throw new InvalidOperationException("Bottom row jumps during resize.");
            previousTop = row.Top;
        }
    }

    private void VerifyToggleFill()
    {
        float last = 0;
        for (int i = 0; i <= 100; i++)
        {
            float value = ToggleSwitch.InterpolateFill(0, 1, i / 100f);
            float reverse = ToggleSwitch.InterpolateFill(1, 0, i / 100f);
            if (value < last || Math.Abs(value + reverse - 1) > .001f)
                throw new InvalidOperationException("Toggle fill is not smooth and reversible.");
            last = value;
        }
        if (dashboardHero is not { } hero) return;
        using var toggle = new ToggleSwitch("TEST");
        hero.Controls.Add(toggle);
        try
        {
            toggle.Bounds = new Rectangle(2, 2, toggle.TrackSize.Width, toggle.TrackSize.Height);
            toggle.CreateControl();
            toggle.Checked = true;
            Thread.Sleep(65);
            float middle = toggle.ReadFill();
            if (middle <= 0 || middle >= 1)
                throw new InvalidOperationException("Toggle did not animate its fill.");
            toggle.Checked = false;
            if (Math.Abs(toggle.ReadFill() - middle) > .12f)
                throw new InvalidOperationException("Toggle fill jumped when reversed.");
            Thread.Sleep(250);
            Application.DoEvents();
            if (toggle.ReadFill() > .001f)
                throw new InvalidOperationException("Toggle fill did not return to zero.");
        }
        finally { hero.Controls.Remove(toggle); }
    }

    private void VerifyRapidResizePainting()
    {
        if (dashboardRoot is not DashboardFrame frame || dashboardHero is not { } hero ||
            dashboardEngineRow is not { } engineRow) return;
        var original = ClientSize;
        try
        {
            void VerifyControls()
            {
                using var background = new Bitmap(frame.Width, frame.Height);
                using (var g = Graphics.FromImage(background)) frame.PaintBackdrop(g, Point.Empty);
                foreach (var (control, parent) in new (Control, Control)[] {
                    (tunToggle, hero), (autoToggle, hero), (powerButton, hero) })
                {
                    using var rendered = new Bitmap(control.Width, control.Height);
                    control.DrawToBitmap(rendered, control.ClientRectangle);
                    foreach (var p in new[] { new Point(0, 0), new Point(control.Width - 1, 0),
                        new Point(0, control.Height - 1), new Point(control.Width - 1, control.Height - 1) })
                    {
                        var expected = background.GetPixel(parent.Left + control.Left + p.X, parent.Top + control.Top + p.Y);
                        if (!SameBackdrop(rendered.GetPixel(p.X, p.Y), expected))
                            throw new InvalidOperationException($"Resize background mismatch: {control.GetType().Name} at {p}, actual={rendered.GetPixel(p.X, p.Y).ToArgb():X8}, expected={expected.ToArgb():X8}");
                    }
                }
            }
            foreach (var size in new Size[] { new(440, 310), new(960, 660), new(380, 280),
                         new(820, 588), new(510, 370), new(900, 610) })
            {
                ClientSize = size;
                VerifyControls();
            }
            Application.DoEvents();
            VerifyControls();
        }
        finally { ClientSize = original; Application.DoEvents(); }
    }

    private void VerifyDeferredSettings()
    {
        if (!preview) throw new InvalidOperationException("Проверка требует режима предпросмотра.");
        var oldTun = tunSettings;
        var oldRouting = routingSettings;
        var oldEngines = engineSettings;
        try
        {
            connection = new DesktopConnection(); // No process or network session is started.
            var tun = new SystemTunSettings("Preview", Guid.Empty, []);
            var routing = (oldRouting ?? DesktopRoutingSettings.Empty) with { ObserveDns = true };
            var engines = oldEngines with { Manual = oldEngines.Manual == Seeker.Core.EngineKind.Xray
                ? Seeker.Core.EngineKind.SingBox : Seeker.Core.EngineKind.Xray };
            SetTunSettings(tun);
            SetRoutingSettings(routing);
            SetEngineSettings(engines);
            if (!RestartRequired || !powerButton.RestartRequired || tunSettings != oldTun ||
                routingSettings != oldRouting || engineSettings != oldEngines)
                throw new InvalidOperationException("Настройки применились до отключения.");
            SetTunSettings(oldTun);
            SetRoutingSettings(oldRouting ?? DesktopRoutingSettings.Empty);
            SetEngineSettings(oldEngines);
            if (pendingTunChange || pendingEngines is not null ||
                (oldRouting is not null && pendingRouting is not null))
                throw new InvalidOperationException("Возврат настроек не отменил перезапуск.");
            SetTunSettings(tun);
            SetRoutingSettings(routing);
            SetEngineSettings(engines);
            connection = null;
            ApplyPendingSettings();
            UpdateControls();
            if (RestartRequired || powerButton.RestartRequired || tunSettings != tun ||
                routingSettings != routing || engineSettings != engines)
                throw new InvalidOperationException("Настройки не применились после отключения.");
        }
        finally
        {
            connection = null;
            pendingTunChange = false;
            pendingTun = null;
            pendingRouting = null;
            pendingEngines = null;
            tunSettings = oldTun;
            routingSettings = oldRouting;
            engineSettings = oldEngines;
            UpdateControls();
        }
    }

    private void VerifySharedBackdrop()
    {
        if (dashboardRoot is not DashboardFrame frame || dashboardHero is not { } hero) return;
        using var bitmap = new Bitmap(frame.Width, frame.Height);
        using (var g = Graphics.FromImage(bitmap)) frame.PaintBackdrop(g, Point.Empty);
        using var heroImage = new Bitmap(hero.Width, hero.Height);
        using (var g = Graphics.FromImage(heroImage)) frame.PaintBackdrop(g, hero.Location);
        for (int x = 0; x < hero.Width; x += 29)
            for (int y = 0; y < hero.Height; y += 19)
                if (!SameBackdrop(heroImage.GetPixel(x,y), bitmap.GetPixel(hero.Left+x,hero.Top+y)))
                    throw new InvalidOperationException("Смещение общего фона.");
        foreach (var toggle in new[] { tunToggle, autoToggle })
        {
            using var rendered = new Bitmap(toggle.Width, toggle.Height);
            toggle.DrawToBitmap(rendered, toggle.ClientRectangle);
            foreach (var p in new[] { new Point(1, 1), new Point(toggle.Width - 2, 1),
                         new Point(1, toggle.Height - 2), new Point(toggle.Width - 2, toggle.Height - 2) })
                if (!SameBackdrop(rendered.GetPixel(p.X, p.Y),
                    bitmap.GetPixel(hero.Left + toggle.Left + p.X, hero.Top + toggle.Top + p.Y)))
                    throw new InvalidOperationException("Фон переключателя не совпадает с общим фоном.");
        }
    }

    private void VerifyStableServerViewport()
    {
        using var list = new ServerList { Dock = DockStyle.None, Size = new(300, 64) };
        list.SetRows(Enumerable.Range(0, 40).Select(i => new ServerRow(i.ToString())).ToList(), "0");
        int previous = 0;
        int pitch = Math.Max(24, (int)Math.Round(32 * list.DeviceDpi / 96d));
        for (int height = pitch * 2; height <= pitch * 12; height++)
        {
            list.Height = height;
            var visible = Enumerable.Range(0, height).Select(y => list.HitTest(new Point(5, y)).Row?.Id)
                .Where(id => id is not null).Distinct().Count();
            if (visible < previous)
                throw new InvalidOperationException($"При увеличении высоты до {height} число строк уменьшилось: {previous} → {visible}.");
            previous = visible;
        }
        list.Height = pitch * 3;
        list.SelectRow("39");
        list.Height = pitch * 2;
        if (list.HitTest(new Point(5, list.Height - 1)).Row?.Id != "39")
            throw new InvalidOperationException("При уменьшении прокрученной до конца таблицы последняя строка исчезла.");
        if (dashboardRoot?.RowCount != 4)
            throw new InvalidOperationException("В окне осталась отдельная строка состояния.");
    }

    internal static void RenderPowerMotionFrames(string directory)
    {
        Directory.CreateDirectory(directory);
        using var button = new PowerButton { Size = new(240, 240), VisualState = PowerVisualState.Working };
        for (int i = 0; i < 48; i++)
        {
            button.PreviewProgress = i / 47f;
            using var frame = new Bitmap(button.Width, button.Height);
            button.DrawToBitmap(frame, button.ClientRectangle);
            frame.Save(Path.Combine(directory, $"frame-{i:00}.png"), System.Drawing.Imaging.ImageFormat.Png);
        }
    }

    internal static void RenderPowerSheet(string path)
    {
        using var bitmap = new Bitmap(690, 300);
        using var g = Graphics.FromImage(bitmap);
        g.Clear(DashboardTheme.Background);
        using var font = new Font("Segoe UI", 13);
        var states = new[] { PowerVisualState.Off, PowerVisualState.Working, PowerVisualState.On };
        var labels = new[] { "Выключен", "Проверка / подключение", "Подключен" };
        using var button = new PowerButton();
        for (int column = 0; column < states.Length; column++)
        {
            int x = column * 230;
            TextRenderer.DrawText(g, labels[column], font, new Rectangle(x, 6, 230, 28),
                DashboardTheme.Text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            button.VisualState = states[column];
            button.PreviewProgress = column / 2f;
            foreach (var (size, y) in new[] { (180, 39), (56, 233) })
            {
                button.Size = new(size, size);
                using var image = new Bitmap(size, size);
                button.DrawToBitmap(image, button.ClientRectangle);
                g.DrawImageUnscaled(image, x + (230 - size) / 2, y);
            }
        }
        bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
    }

    internal void VerifyDashboardRegressions()
    {
        using(var list=new ServerList { Dock=DockStyle.None, Size=new Size(500,400), Sort=new(1,ProfileSortDirection.Ascending) })
        {
            list.SetRows([new("@a"){Group="@a"},new("a"){Group="@a",NameText="A"},
                new("z"){Group="@a",NameText="Z",IsActive=true},new("@b"){Group="@b"},
                new("b"){Group="@b",NameText="B"}],null);
            if(list.HitTest(new Point(42,list.HeaderHeight+list.RowPitch+8)).Row?.Id!="z" ||
               list.HitTest(new Point(42,list.HeaderHeight+4*list.RowPitch+8)).Row?.Id!="b")
                throw new InvalidOperationException("Active server group ordering");
        }
        var savedRows=new Dictionary<string,RowResult>(rowTests);
        try
        {
            var ids=catalog.Servers.Take(2).Select(s=>s.Id).ToArray();
            if(ids.Length!=2)throw new InvalidOperationException("Expiry preview requires two servers.");
            rowTests[ids[0]]=new RowResult { At=DateTimeOffset.UtcNow.AddMinutes(-11), Ping=new LatencySample(42,1,1) };
            rowTests[ids[1]]=new RowResult { At=DateTimeOffset.UtcNow.AddMinutes(-9), Ping=new LatencySample(43,1,1) };
            Render();
            if(rowTests.ContainsKey(ids[0]) || !rowTests.ContainsKey(ids[1]))
                throw new InvalidOperationException("Test result expiration");
            var server=catalog.Servers.First(s=>s.Id==ids[1]);
            var pref=catalog.GetPreferences(server.Id) with { Enabled=true };
            var ping=new LatencySample(43,3,3);
            var speed=new ServerMeasurement(server.Id,DateTimeOffset.UtcNow,true,43,120,0,0,0,
                Complete:true,IpStabilityAvailable:false) { DownloadMbps=120,UploadMbps=55 };
            var row=new ServerRow(server.Id);
            ApplyRowResult(row,server,pref,null,new RowResult { Ping=ping,Speed=speed });
            if(row.ForeColor!=DashboardTheme.Priority(ServerDisplayState.Working) ||
               !row.Details.SequenceEqual(new[]{"43","120/55","—","—"}))
                throw new InvalidOperationException("Completed speed result presentation");
            ApplyRowResult(row,server,pref,server.Id,new RowResult { Ping=ping,Speed=speed });
            if(row.ForeColor!=DashboardTheme.Priority(ServerDisplayState.Active))
                throw new InvalidOperationException("Active speed result presentation");
            var failed=speed with { UploadMbps=null,SpeedIssue="Тайм-аут" };
            ApplyRowResult(row,server,pref,null,new RowResult { Ping=ping,Speed=failed });
            if(!row.Details.SequenceEqual(new[]{"43","120/?","—","—"}))
                throw new InvalidOperationException("Partial speed result presentation");
        }
        finally
        {
            rowTests.Clear();
            foreach(var pair in savedRows)rowTests.Add(pair.Key,pair.Value);
            Render();
        }
        using (var table=new ServerList { Size=new Size(500,400),Sort=new(2,Seeker.Core.ProfileSortDirection.Ascending) })
        {
            table.SetRows([new("@a"){Group="@a"},new("a"){Group="@a",Ping=44},new("b"){Group="@a",Ping=23},
                new("@b"){Group="@b"},new("c"){Group="@b",Ping=11}],"b");
            string? At(int i)=>table.HitTest(new Point(42,table.HeaderHeight+i*table.RowPitch+8)).Row?.Id;
            if (At(0)!="@a" || At(1)!="b" || At(2)!="a" || At(3)!="@b" || At(4)!="c") throw new Exception("group sorting");
            table.ToggleGroup("@a");
            if (table.RowCount!=3 || At(1)!="@b" || table.SelectedRow?.Id!="b") throw new Exception("collapse");
            table.ToggleGroup("@a");
            if (table.RowCount!=5 || At(1)!="b") throw new Exception("expand");
        }
        var failures = new List<string>();
        if (MinimumSize.Width > 360 || MinimumSize.Height > 280)
            failures.Add("Минимальный размер окна слишком велик.");
        if (GetChildAtPoint(new Point(2, ClientSize.Height / 2)) is not null)
            failures.Add("Дочерний элемент перекрывает границу изменения размера.");
        var edge = new Point(2, ClientSize.Height / 2);
        if (ChildWindowFromPointEx(Handle, edge, 0) != Handle)
            failures.Add("Нативная граница перекрыта дочерним окном.");
        var screen = PointToScreen(edge);
        var coordinates = (IntPtr)((screen.X & 0xffff) | ((screen.Y & 0xffff) << 16));
        if (SendMessage(Handle, 0x0084, IntPtr.Zero, coordinates).ToInt32() != 10)
            failures.Add("Windows не распознаёт левую границу.");
        var previousCursor = GetCursor();
        try
        {
            SendMessage(Handle, 0x0020, Handle, (IntPtr)((0x0200 << 16) | 10));
            if (GetCursor() != Cursors.SizeWE.Handle) failures.Add("Курсор границы не установлен.");
        }
        finally { SetCursor(previousCursor); }

        Size = MinimumSize;
        Application.DoEvents();
        int minimumRow = Math.Max(24, (int)Math.Round(36 * profiles.DeviceDpi / 96d));
        if (profiles.ClientSize.Height - profiles.HeaderHeight < 2 * profiles.RowPitch)
            failures.Add("При минимальном размере видны менее двух строк.");
        if (dashboardHero is { } hero)
        {
            GetWindowRect(Handle, out var windowRect);
            if (hero.Controls.Cast<Control>().Any(c=>c.Name=="Optimize")) failures.Add("Лишняя кнопка оптимизации.");
            foreach (var toggle in new[] { tunToggle, autoToggle })
            {
                var bounds = toggle.RectangleToScreen(toggle.ClientRectangle);
                if (!hero.ClientRectangle.Contains(toggle.Bounds) || bounds.Left < windowRect.Left ||
                    bounds.Right > windowRect.Right || bounds.Top < windowRect.Top || bounds.Bottom > windowRect.Bottom)
                    failures.Add($"Переключатель {toggle.Text} выходит за панель: {toggle.Bounds}, панель {hero.ClientRectangle}.");
            }
        }

        ClientSize = new Size(620, 510);
        Application.DoEvents();
        int small = powerButton.Height;
        ClientSize = new Size(621, 511);
        Application.DoEvents();
        if (Math.Abs(powerButton.Height - small) > 12)
            failures.Add("Кнопка резко меняет размер на границе режимов.");

        using (var list = new ServerList { Dock = DockStyle.None, Size = new Size(400, 113) })
        {
            list.SetRows(Enumerable.Range(0, 10).Select(i => new ServerRow(i.ToString())).ToList(), "0");
            list.SelectRow("9");
            if (list.HitTest(new Point(5, list.Height - 1)).Row?.Id != "9")
                failures.Add("Последняя строка не видна после прокрутки.");
        }

        ClientSize = new Size(820, 588);
        Application.DoEvents();
        static IEnumerable<Control> Descendants(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                yield return child;
                foreach (var nested in Descendants(child)) yield return nested;
            }
        }
        foreach (var anchor in Descendants(this).OfType<DashboardIcon>().Cast<Control>().ToArray())
        {
            // The real button opens its popup. The next mouse-down must be consumed
            // before ToolStrip dismisses it and delivers a second Click.
            if (anchor is DashboardIcon icon) icon.PerformClick();
            else engineButton.PerformClick();
            Application.DoEvents();
            var position = (IntPtr)((anchor.Height / 2 << 16) | (anchor.Width / 2));
            PostMessage(anchor.Handle, 0x0201, (IntPtr)1, position);
            Application.DoEvents();
            PostMessage(anchor.Handle, 0x0202, IntPtr.Zero, position);
            Application.DoEvents();
            bool visible = anchor == engineButton ? enginePopup?.Visible == true :
                toolPanels.TryGetValue(anchor, out var panel) && panel.Visible;
            if (visible) failures.Add($"Повторное нажатие не закрывает {anchor.AccessibleName}.");
        }
        if (failures.Count > 0) throw new InvalidOperationException(string.Join(Environment.NewLine, failures));
    }
    private void VerifySettingsPages()
    {
        if (!preview) throw new InvalidOperationException();
        var original = ClientSize;
        var options = preferences;
        var route = routingSettings;
        var engines = engineSettings;
        Fields Body() => settingsPage!.Controls.OfType<Fields>().Single();
        T Input<T>(string text) where T : Control => Body().Controls.OfType<T>().Single(x => x.Text == text || x.AccessibleName == text);
        void Geometry()
        {
            foreach (var size in new[] { new Size(340, 260), new Size(820, 588), new Size(360, 400) })
            {
                ClientSize = size;
                Application.DoEvents();
                var body = Body();
                if (body.HorizontalScroll.Visible || body.Height < 40 || dashboardHero!.Visible ||
                    !settingsPage!.Visible || settingsPage.Bottom > dashboardRoot!.Height)
                    throw new InvalidOperationException($"Settings geometry {size} {settingsPage!.Bounds} {body.Bounds} scroll={body.HorizontalScroll.Visible} hero={dashboardHero!.Visible} page={settingsPage.Visible} root={dashboardRoot!.Bounds}");
                int last = int.MinValue;
                foreach (Control c in body.Controls.Cast<Control>().OrderBy(c => c.TabIndex))
                {
                    if (!c.Visible) continue;
                    if (c.Top < last || c.Right > body.ClientSize.Width) throw new InvalidOperationException($"Settings overlap {c.AccessibleName} {c.Bounds}");
                    last = c.Bottom;
                }
                var end = body.Controls.Cast<Control>().OrderBy(c=>c.TabIndex).Last(c => c.Visible);
                body.ScrollControlIntoView(end);
                if (end.Bottom > body.ClientSize.Height + 1) throw new InvalidOperationException($"Scroll to last field {end.GetType()} {end.Bounds} {body.ClientSize} {body.AutoScrollMinSize}");
                body.AutoScrollPosition = Point.Empty;
            }
        }
        try
        {
            ShowSettingsPage(false);
            Geometry();

            var detect=Input<CheckBox>("Считать рост задержки обрывом");
            var threshold=Input<NumericUpDown>("Порог роста задержки, мс");
            detect.Checked=false;
            if(threshold.Enabled)throw new InvalidOperationException("Latency threshold disabled");
            detect.Checked=true;
            if(!threshold.Enabled)throw new InvalidOperationException("Latency threshold enabled");
            var startup=Input<CheckBox>("Запускать при входе в Windows");
            var minimized=Input<CheckBox>("Запускать свёрнутым");
            if(minimized.Enabled) throw new InvalidOperationException("Startup disabled");
            startup.Checked=true;
            if(!minimized.Enabled) throw new InvalidOperationException("Startup enabled");
            minimized.Checked=true;
            CloseSettings();
            ShowSettingsPage(true);
            Body().Navigate("Клиент");
            var interval = Input<NumericUpDown>("Интервал теста серверов, мин");
            decimal beforeWheel = interval.Value;
            SendMessage(interval.Handle, 0x020A, (IntPtr)(120 << 16), IntPtr.Zero);
            if (interval.Value != beforeWheel) throw new InvalidOperationException("Wheel changed interval");
            Input<TextBox>("Проверка внешнего IP").Text = "bad";
            try { SaveSettings(); throw new InvalidOperationException("Invalid test URL"); } catch (FormatException) { }
            CloseSettings();
            if (preferences != options || !dashboardHero!.Visible) throw new InvalidOperationException("Settings rollback");
            connection = new DesktopConnection();
            ShowSettingsPage(true);
            Input<NumericUpDown>("Интервал теста серверов, мин").Value = 15;
            Input<NumericUpDown>("Одновременных проверок IP и UDP (1–8)").Value = 2;
            SaveSettings();
            if (DesktopConnection.Tests.AutoMinutes == 15 || pendingTests?.AutoMinutes != 15 || !powerButton.RestartRequired)
                throw new InvalidOperationException("AUTO applied too early");
            ShowSettingsPage(true);
            Geometry();
            foreach (var category in new[] { "Маршрутизация", "Правила и приоритеты", "Проверка маршрута" })
            {
                Body().Navigate(category);
                Geometry();
            }
            var found=new Dictionary<string,string>();
            var js=SiteDiscovery.Parse(new Uri("https://a.example/"),
                """<img src="//cdn.example/x"><a href="https://unrelated.example/">x</a><script src="/one.js"></script><script>fetch("https://api.example/data")</script>""",
                (host,kind)=>found[host]=kind);
            if(js.Length!=1 || found["cdn.example"]!="HTML" || found["api.example"]!="JS" || found.ContainsKey("unrelated.example") ||
                SiteDiscovery.Public(System.Net.IPAddress.Loopback))throw new InvalidOperationException("Site discovery");
            List<string> pairs=["a.example cdn.example","CDN.example b.example","a.example keep.example"];
            List<string> d=["a.example"],p=["b.example"];
            if(PromoteShared(pairs,d,p,_=>null) || pairs.Count!=3 ||
                !PromoteShared(pairs,d,p,_=>true) || p.Count!=2 || pairs is not ["a.example keep.example"])
                throw new InvalidOperationException("Shared route conflict");
            pairs=["a.example cdn.example","b.example cdn.example"];d=["a.example","b.example"];
            if(!PromoteShared(pairs,d,[],_=>throw new Exception()) || d.Count!=3 || pairs.Count!=0)
                throw new InvalidOperationException("Shared route");
            VerifyOwnership();
            SystemTunSession.DomainEvent[] sample=[
                new("www.source.example",10000),new("cdn.example",10200),new("noise.example",10300),
                new("www.source.example",20000),new("cdn.example",20100,null,true),new("other-cdn.example",20200),
                new("noise.example",20300,"other.exe"),new("other.example",20400),new("noise.example",20500)];
            if(BrowserSites.Related(sample,"source.example",["source.example","other.example"],21000)
                is not [{Host:"cdn.example",Hits:2,Failed:true}] ||
                BrowserSites.Related(sample,"source.example",[],400000).Length!=0)
                throw new InvalidOperationException("Dependency isolation");
            Body().Navigate("Маршрутизация");
            var files=Input<RouteView>("Приложения Direct");
            files.Fill([@"C:\Programs\One.exe",@"C:\Programs\Two.exe",@"C:\Programs\One.exe"]);
            if(files.Values.Length!=2 || files.Items[0].Text!="One.exe" || files.Items[0].ToolTipText!=files.Values[0])
                throw new InvalidOperationException("Application display");
            files.ShowChildren([new(1,0,files.Values[0],1),new(2,1,@"C:\Programs\Child.exe",2),new(3,1,@"C:\Programs\Stale.exe",0)]);
            if(files.Items.Count!=3 || files.Values.Length!=2 || files.Items[1].Tag as string!=@"C:\Programs\Child.exe")
                throw new InvalidOperationException("Suggested process");
            var graph=new WindowsNetworkObserver.ProcessLink[]{new(1,0,files.Values[0],1),new(2,1,@"C:\Programs\Child.exe",2)};
            files.Fill([graph[0].Path,@"C:\Programs\Two.exe",graph[1].Path]);
            files.ShowChildren([..graph,new(3,0,files.Values[1],1),new(4,3,graph[1].Path,2)]);
            if(!files.Independent.Contains(graph[1].Path) || files.Parents.ContainsKey(graph[1].Path) || files.Items.Count!=3)
                throw new InvalidOperationException("Shared child");
            files.Independent.Clear();
            files.Fill([graph[1].Path,@"C:\Programs\Two.exe"]);
            files.ShowChildren([..graph,new(3,1,files.Values[1],3)]);
            if(!files.Independent.Contains(graph[0].Path) || files.Parents.Count!=0)throw new InvalidOperationException("Shared parent");
            files.Independent.Clear();
            files.Fill([graph[0].Path]);
            files.ShowChildren([new(1,2,graph[0].Path,2),new(2,0,@"C:\Windows\explorer.exe",1),new(3,1,@"C:\Other\Unrelated.exe",3)]);
            if(files.Items.Count!=1 || files.Items[0].Name!=graph[0].Path)throw new InvalidOperationException("Launcher dependency");
            files.Fill([graph[1].Path]);
            files.ShowChildren(graph);
            if(files.Items[0].Tag as string!=graph[0].Path)throw new InvalidOperationException("Parent not suggested");
            files.Fill([graph[1].Path,graph[0].Path]);
            files.ShowChildren(graph);
            files.ToggleBranch(graph[0].Path);
            if(files.Items.Count!=1 || files.Values.Length!=2)throw new InvalidOperationException("Collapsed branch");
            files.ToggleBranch(graph[0].Path);
            if(files.Items.Count!=2 || files.Items[1].Tag!=null || files.Items[1].Name!=graph[1].Path)throw new InvalidOperationException("Added child");
            using(var bitmap=new Bitmap(files.Width,files.Height)) files.DrawToBitmap(bitmap,files.ClientRectangle);
            var grid=(TableLayoutPanel)Body().Controls["RoutingTrees"]!;
            var tree=(TreeView)grid.GetControlFromPosition(0,1)!;
            if(tree.Nodes.Count!=1 || tree.Nodes[0].Nodes.Count!=1)throw new InvalidOperationException("Inline child");
            tree.Nodes[0].Checked=true;
            tree.Nodes[0].Nodes[0].Checked=true;
            var arrows=(TableLayoutPanel)grid.GetControlFromPosition(0,2)!;
            arrows.Controls.OfType<Button>().Single(b=>b.Text=="↓ Proxy").PerformClick();
            var destination=Input<RouteView>("Приложения Proxy");
            if(destination.Values.Length!=2)throw new InvalidOperationException("Move tree");
            destination.Fill([]);
            if(files.Values.Length!=0) throw new InvalidOperationException("Application removal");
            Body().Navigate("Правила и приоритеты");
            var choice = Input<ComboBox>("Что проверять");
            choice.SelectedIndex = 1;
            SendMessage(choice.Handle, 0x020A, (IntPtr)(120 << 16), IntPtr.Zero);
            if (choice.SelectedIndex != 1) throw new InvalidOperationException("Wheel changed dropdown");
            Input<TextBox>("Адрес, код страны или категория").Text = "*.example.com";
            Input<ComboBox>("Действие").SelectedIndex = 2;
            Body().Navigate("Маршрутизация");
            Input<RouteView>("Адреса Proxy").Fill(["example.org"]);
            Input<RouteView>("Адреса Direct").Fill(["example.org"]);
            try { SaveSettings(); throw new InvalidOperationException("Routing conflict"); } catch (FormatException) { }
            Input<RouteView>("Адреса Direct").Fill(["example.net"]);
            SaveSettings();
            if (pendingRouting?.UsesRules != true || pendingRouting.Policy?.Rules?.Single().Via != "block" || routingSettings != route) throw new InvalidOperationException("Routing not deferred");
            connection = null;
            ApplyPendingSettings();
            if (DesktopConnection.Tests.AutoMinutes != 15 || DesktopConnection.Tests.Parallel != 2 || routingSettings?.UsesRules != true) throw new InvalidOperationException("Apply settings");
            ShowSettingsPage(true);
            SaveSettings();
            if (tunSettings != null || !routingSettings!.UsesRules || !routingSettings.Json.Contains("example.org")) throw new InvalidOperationException("Preserve routes");
            tunSettings=rememberedTun;
            ShowSettingsPage(true);
            if(Body().Controls.OfType<Control>().Any(c=>c.AccessibleName=="Сетевой адаптер")) throw new InvalidOperationException("Ручной выбор адаптера");

            Input<CheckBox>("Задать MTU вручную").Checked = true;
            Input<NumericUpDown>("MTU в байтах (1280–9000)").Value = 1420;
            Input<ComboBox>("Заполнить адреса").SelectedIndex = 3;
            Input<ComboBox>("Основное подключение").SelectedIndex = 0;
            Input<RouteView>("Приложения Proxy").Fill([@"C:\Apps\Browser.exe"]);
            Input<CheckBox>("Показывать последние маршруты TUN").Checked = true;
            SaveSettings();
            if (tunSettings is not { Stack:"mixed", Mtu:1420, OnlyApps:true, TraceRoutes:true, BackupDns:"149.112.112.112", VpnApplications.Length:1 })
                throw new InvalidOperationException("TUN fields not saved");
            tunSettings=rememberedTun=tunSettings with { DirectApplications=[Environment.ProcessPath!,Path.Combine(Environment.SystemDirectory,"cmd.exe")],VpnApplications=[Path.Combine(Environment.SystemDirectory,"notepad.exe")] };
            connection=new DesktopConnection();
            ShowSettingsPage(true);
            Body().Navigate("Маршрутизация");
            Geometry();
            var autoApps=Input<RouteView>("Приложения Proxy");
            var autoSites=Input<RouteView>("Адреса Direct");
            // Simulate a background decision in the preview's in-memory book.
            typeof(LearnedRoutes).GetMethod("Remember",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!
                .Invoke(learned,["live.example",0,false,false,null,true,false]);
            UpdateControls();
            if(!autoSites.Items.Cast<ListViewItem>().Any(i=>i.Text=="Авто · live.example") || !Unchanged())
                throw new InvalidOperationException("Open address list missed a background route");
            learned!.Forget(learned.Snapshot(),[]);
            UpdateControls();
            if(autoSites.Items.Cast<ListViewItem>().Any(i=>i.Text=="Авто · live.example"))
                throw new InvalidOperationException("Open address list retained a removed route");
            autoApps.Automatic=()=>[new RouteView.AutoRow(@"C:\Games\Sample.exe",null)];
            autoSites.Automatic=()=>[new RouteView.AutoRow("play.example",new LearnedRoute("play.example",0,false,false,null,DateTimeOffset.UnixEpoch)),
                new RouteView.AutoRow("img.example",new LearnedRoute("img.example",0,false,false,null,DateTimeOffset.UnixEpoch){ForecastParent="play.example"})];
            autoApps.ShowChildren([]);autoSites.DrawAutomatic();
            if(!autoApps.Items.Cast<ListViewItem>().Any(i=>i.Text=="Авто · Sample.exe") ||
               !autoSites.Items.Cast<ListViewItem>().Any(i=>i.Text=="Авто · play.example") ||
               !autoSites.Items.Cast<ListViewItem>().Any(i=>i.Text=="Прогноз · img.example" && i.ToolTipText.Contains("play.example")) ||
               autoSites.Values.Contains("play.example") || !Unchanged())
                throw new InvalidOperationException("Automatic row leaked into manual settings");
            foreach(var view in new[]{autoApps,autoSites})
            {
                view.ToggleAll();
                if(view.Items.Cast<ListViewItem>().Any(i=>i.Checked==(i.Tag is string)))
                    throw new InvalidOperationException("Checkbox selection includes suggestions or misses automatic rows");
                view.ToggleAll();
                if(view.Items.Cast<ListViewItem>().Any(i=>i.Checked))throw new InvalidOperationException("Clear marks");
            }
            var routeGrid=(TableLayoutPanel)Body().Controls["RoutingTrees"]!;
            var addressTree=(TreeView)routeGrid.GetControlFromPosition(1,1)!;
            var savedAutomatic=autoSites.Automatic;
            autoSites.Automatic=()=>new[]{"www.video.example","rr3---node-6.c.video.example","rr3---node-6.cdn.example"}
                .Select(h=>new RouteView.AutoRow(h,new LearnedRoute(h,0,false,false,null,DateTimeOffset.UtcNow)))
                .Concat(new[]{false,true}.Select(udp=>new RouteView.AutoRow("192.0.2.1",
                    new LearnedRoute("192.0.2.1",80,udp,false,null,DateTimeOffset.UtcNow))));
            autoSites.Fill(autoSites.Values);
            var retained=addressTree.Nodes["@TCP"]!;
            retained.Expand();
            retained.Checked=true;
            var rows=autoSites.Automatic!;
            autoSites.Automatic=()=>rows().Append(new RouteView.AutoRow("extra.example",
                new LearnedRoute("extra.example",0,false,false,null,DateTimeOffset.UtcNow)));
            autoSites.Fill(autoSites.Values);
            if(addressTree.Nodes["@TCP"]!=retained || !retained.Checked || !retained.IsExpanded ||
                addressTree.Nodes["extra.example"]==null)throw new InvalidOperationException("Tree refresh lost existing rows");
            retained.Checked=false;
            foreach(var kind in new[]{"@TCP","@UDP"})
                if(addressTree.Nodes[kind]?.Nodes.Count!=1)throw new InvalidOperationException("Missing protocol group");
            if(addressTree.Nodes["www.video.example"]?.Nodes["rr3---node-6.c.video.example"]==null || addressTree.Nodes["rr3---node-6.cdn.example"]==null)
                throw new InvalidOperationException("Missing media group");
            autoSites.Automatic=savedAutomatic;
            autoSites.Fill(autoSites.Values);
            using(var popup=new ContextMenuStrip())
            {
                popup.Items.Add("Direct");
                DisposeAfterClose(popup);
                popup.Show(new Point(-32000,-32000));
                popup.Close(ToolStripDropDownCloseReason.AppClicked);
                Application.DoEvents();
                if(!popup.IsDisposed || IsDisposed)throw new InvalidOperationException("Popup lifetime");
            }
            autoApps.RemoveAutomatic(autoApps.Automatic().Single());
            if(Unchanged() || autoApps.Items.Cast<ListViewItem>().Any(i=>i.Tag is RouteView.AutoRow))
                throw new InvalidOperationException("Automatic route removal");
            autoApps.Removed.Clear();
            if(!Unchanged() || !LeavePage()) throw new InvalidOperationException("Unchanged page");
            connection=null;
            tunSettings = rememberedTun = null;
        }
        finally
        {
            connection = null;
            if (settingsPage != null) CloseSettings();
            routingSettings = route;
            engineSettings = engines;
            preferences = options;
            DesktopConnection.Configure(options.Tests);
            ClientSize = original;
            UpdateControls();
        }
    }
    private void VerifyImportCommand(string label)
    {
        if (!preview) throw new InvalidOperationException();
        int count = catalog.Servers.Count;
        var link = $"vless://11111111-2222-4333-8444-555555555555@example.org:{9000 + count}?security=tls#Toolbar";
        string value = link;
        string? temporary = null;
        try
        {
            if (label != "Ссылка")
            {
                value = temporary = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + (label == "Файл" ? ".txt" : ".png"));
                if (label == "Файл") File.WriteAllText(value, link);
                else
                {
                    var matrix = new ZXing.QrCode.QRCodeWriter().encode(link, ZXing.BarcodeFormat.QR_CODE, 240, 240);
                    using var qr = new Bitmap(240, 240);
                    for (int y = 0; y < 240; y++)
                        for (int x = 0; x < 240; x++) qr.SetPixel(x, y, matrix[x,y] ? Color.Black : Color.White);
                    qr.Save(value, System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            var input = settingsPage!.Controls.OfType<Fields>().Single().Controls.OfType<TextBox>().Single();
            input.Text = value;
            // DoEvents in this offscreen harness can clear the WinForms context.
            SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
            pageApply!.PerformClick();
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (busy && watch.ElapsedMilliseconds < 5000) { Application.DoEvents(); Thread.Sleep(1); }
            Application.DoEvents();
            if (!engineButton.Enabled) throw new InvalidOperationException($"Engine disabled after {label} busy={busy} importing={importing} settings={settingsPage != null} count={catalog.Servers.Count} elapsed={watch.ElapsedMilliseconds} thread={Environment.CurrentManagedThreadId}");
            if (catalog.Servers.Count != count + 1 || settingsPage != null || busy)
                throw new InvalidOperationException("Импорт: " + label);
            var server = catalog.Servers.First();
            var row = new ServerRow(server.Id);
            var now = DateTimeOffset.UtcNow;
            var answer = new ServerMeasurement(server.Id, now, true, 30, 0, 0, 0, 1,
                Complete: false, RejectionReason: "Нет прямого эталона скорости");
            FillDashboardItem(row, server, new(), null, answer, null, null, now);
            if (row.ForeColor != DashboardTheme.Priority(ServerDisplayState.Untested) || row.Score != null ||
                !row.ToolTipText.Contains("Сервер ответил")) throw new InvalidOperationException("Missing reference");
            FillDashboardItem(row, server, new(), null, answer with { Reachable = false }, null, null, now);
            if (row.ForeColor != DashboardTheme.Priority(ServerDisplayState.Rejected))
                throw new InvalidOperationException("Unreachable server");
        }
        finally { if (temporary != null) File.Delete(temporary); }
    }

    internal void RenderToolbar(Bitmap bitmap, string command)
    {
        var anchor = dashboardRoot!.GetControlFromPosition(0, 0)!.Controls.OfType<DashboardIcon>()
            .Single(i => i.AccessibleName == command);
        anchor.PerformClick();
        Application.DoEvents();
        var menu = toolPanels[anchor];
        using var drop = new Bitmap(menu.Width, menu.Height);
        menu.DrawToBitmap(drop, menu.ClientRectangle);
        using var g = Graphics.FromImage(bitmap);
        g.DrawImageUnscaled(drop, anchor.Left + ResizeBorder + 1, anchor.Bottom + ResizeBorder + 2);
        menu.Close();
    }

    private static void VerifyOwnership()
    {
        static Ownership Reload(Ownership original)
        {
            var json=System.Text.Json.JsonSerializer.Serialize(original.Export());
            return new(System.Text.Json.JsonSerializer.Deserialize<Dictionary<string,string[]>>(json));
        }
        List<string> d=["a.example"],p=["b.example"],pairs=["a.example cdn.example","b.example cdn.example"];
        var links=new Ownership();
        if(!PromoteShared(pairs,d,p,_=>true,links))throw new Exception();
        links=Reload(links);
        links.Remove(["b.example"],d,p,pairs);
        if(p.Count!=0 || pairs is not ["a.example cdn.example"])throw new Exception("Site demotion");
        links.Remove(["a.example"],d,p,pairs);
        if(pairs.Count!=0 || d.Count!=0)throw new Exception("Orphan site");
        using var a=new RouteView(false);using var b=new RouteView(false);using var field=new TextBox();
        a.Fill(["site.example"]);field.Lines=["site.example static.example"];
        ConfigureOwnership(a,b,new(),field);
        a.PinRoute!("static.example");
        a.RemoveRoutes!(["site.example"]);
        if(a.Values is not ["static.example"] || Lines(field).Length>0)throw new Exception("Pinned site");
        const string first=@"C:\Test\One.exe",second=@"C:\Test\Two.exe",child=@"C:\Test\Worker.exe";
        using var left=new RouteView(true,true);using var right=new RouteView(true,true);
        left.Fill([first]);right.Fill([second]);left.OtherRoutes=[second];
        ConfigureOwnership(left,right,new());
        left.ShowChildren([new(1,0,first,1),new(2,0,second,1),new(3,1,child,2),new(4,2,child,2)]);
        left.Adopt(child);
        if(left.Links.Map[child].Length!=2)throw new Exception("Shared executable");
        var restored=Reload(left.Links);
        d=[first,child];p=[second];
        restored.Remove([first],d,p,null);
        if(d.Count!=0 || !p.Contains(child) || restored.Map[child].Single()!=second)throw new Exception("Executable route");
        restored.Remove([second],d,p,null);
        if(p.Count!=0 || restored.Map.Count!=0)throw new Exception("Orphan executable");
        left.PinRoute!(child);left.RemoveRoutes!([first]);right.RemoveRoutes!([second]);
        if(left.Values is not [child] || left.Links.Map.Count!=0)throw new Exception("Pinned executable");
    }
}
