using System.Text.Json;
using Seeker.Core;

namespace Seeker.Desktop;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        Directory.CreateDirectory(PortableRegistry.TempDirectory);
        Environment.SetEnvironmentVariable("TEMP", PortableRegistry.TempDirectory);
        Environment.SetEnvironmentVariable("TMP", PortableRegistry.TempDirectory);
        bool minimized = args.LastOrDefault()=="--minimized";
        if(minimized) args=args[..^1];
        if(args is ["--check-route-sources"])
        {
            try { MainForm.VerifyRouteSources().GetAwaiter().GetResult(); }
            catch(Exception e) { Console.Error.WriteLine(e.Message);Environment.ExitCode=1; }
            return;
        }
        if(args is ["--compare-test-exit"])
        {
            var route=PhysicalRoute.DetectAsync(default).GetAwaiter().GetResult();
            if(route==null || !route.HasDirectInternetAsync(default).GetAwaiter().GetResult() || !route.VerifyExitAsync().GetAwaiter().GetResult()){Environment.ExitCode=1;return;}
            Console.WriteLine("Different IPv4 exits confirmed");
            return;
        }
        if(args is ["--inspect-vpn"])
        {
            Environment.ExitCode=VpnHandoff.InspectAsync().GetAwaiter().GetResult();
            return;
        }
        if(args is ["--physical-route-check"])
        {
            MainForm.VerifyPresets();
            var route=PhysicalRoute.DetectAsync(default).GetAwaiter().GetResult();
            if(route==null){Environment.ExitCode=1;return;}
            Console.WriteLine(route.Name+" protected="+route.ProtectConnection);
            Console.WriteLine(route.ProtectConnection?"Exclusive optimization requires VPN handoff":"Direct route available");
            return;
        }
        if (args is ["--active-mtu-check",var adapterGuid,var expected] && Guid.TryParse(adapterGuid,out var activeId))
        {
            int mtu=MtuSession.ActiveMtu(activeId);
            Console.WriteLine(mtu);
            Environment.ExitCode=mtu.ToString()==expected ? 0 : 1;
            return;
        }
        if (args is ["--tuning-read-check",var adapterId] && Guid.TryParse(adapterId,out var readId))
        {
            try { new WindowsTuning(readId).VerifyReadOnly(); }
            catch(Exception e) { Console.Error.WriteLine(e.Message); Environment.ExitCode=1; }
            return;
        }
        if (args is ["--restore-options"])
        {
            using var mutex=new Mutex(true,WindowsTuning.LockName,out bool owner);
            try { if (owner) WindowsTuning.Restore(); else Environment.ExitCode=1; }
            catch { Environment.ExitCode=1; }
            return;
        }
        if (args is ["--mtu-guard",var nonce,var adapter] && Guid.TryParseExact(nonce,"N",out var key) &&
            Guid.TryParseExact(adapter,"N",out var nic))
        {
            try { Environment.ExitCode = MtuSession.Guard(key,nic); }
            catch { Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 1 && args[0] == "--runtime-check") return;
        if (args.Length == 1 && args[0] == "--proxy-watch")
        {
            Environment.ExitCode = WindowsProxySession.Watch();
            return;
        }
        if (args.Length == 1 && args[0] == "--proxy-read-check")
        {
            try
            {
                var settings = new WindowsProxyStore().Read();
                Console.WriteLine($"WinINet read succeeded; flags={settings.Flags}");
            }
            catch (Exception ex) { Console.WriteLine($"WinINet read failed: {ex.GetType().Name}"); Environment.ExitCode = 1; }
            return;
        }
        ApplicationConfiguration.Initialize();
        if (args is ["--portable-first-run-check"])
        {
            using var form = new MainForm(null)
            {
                StartPosition = FormStartPosition.Manual, Location = new Point(-32000, -32000),
                ShowInTaskbar = false, Opacity = 0
            };
            using var timer = new System.Windows.Forms.Timer { Interval = 2000 };
            timer.Tick += (_, _) => { timer.Stop(); Environment.ExitCode = form.HasEmptyReleaseCatalog ? 0 : 1; Application.ExitThread(); };
            form.Shown += (_, _) => timer.Start();
            Application.Run(form);
            return;
        }
        if (args.Length > 0 && (args[0].StartsWith("--ui-", StringComparison.Ordinal) ||
            args[0].StartsWith("--render-", StringComparison.Ordinal)))
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        if(args is ["--ui-exit-check"])
        {
            using var form=new MainForm(null,preview:true){StartPosition=FormStartPosition.Manual,Location=new Point(-32000,-32000),ShowInTaskbar=false};
            form.Show();
            form.VerifyHiddenExit();
            return;
        }
        if (args.Length == 1 && args[0] == "--ui-ring-motion-check")
        {
            try { RingMotionDiagnostics.Run(); }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 2 && args[0] == "--render-power-sheet")
        {
            try { MainForm.RenderPowerSheet(args[1]); }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 2 && args[0] == "--render-power-motion-frames")
        {
            try { MainForm.RenderPowerMotionFrames(args[1]); }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 1 && args[0] is "--ui-regression-check" or "--ui-paint-check")
        {
            try
            {
                using var form = new MainForm(null, preview: true)
                {
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-32000, -32000),
                    ShowInTaskbar = false
                };
                form.Show();
                Application.DoEvents();
                if (args[0] == "--ui-paint-check") form.VerifyPaintingRegressions();
                else form.VerifyDashboardRegressions();
                form.Close();
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 2 && args[0] == "--render-glyph-sheet")
        {
            try { DashboardGlyphs.RenderSheet(args[1]); }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 1 && args[0] == "--ui-layout-check")
        {
            try
            {
                DashboardGlyphs.Verify();
                using var form = new MainForm(null, preview: true)
                {
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-32000, -32000),
                    ShowInTaskbar = false
                };
                form.Show();
                Application.DoEvents();
                form.VerifyResponsiveLayout();
                form.Close();
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 1 && args[0] == "--ui-interaction-check")
        {
            try
            {
                using var form = new MainForm(null, preview: true)
                {
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-32000, -32000),
                    ShowInTaskbar = false
                };
                form.Show();
                Application.DoEvents();
                form.VerifyPopupInteractions();
                form.Close();
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        if ((args.Length == 2 && args[0] == "--render-preview") ||
            (args.Length is 4 or 5 && args[0] == "--render-preview-size"))
        {
            try
            {
                using var form = new MainForm(null, preview: true)
                {
                    StartPosition = FormStartPosition.Manual,
                    Location = new Point(-32000, -32000),
                    ShowInTaskbar = false
                };
                form.Show();
                if (args.Length >= 4) form.ClientSize = new Size(int.Parse(args[2]), int.Parse(args[3]));
                Application.DoEvents();
                if (args.Length == 5 && args[4] == "--scroll") { form.PopulateScrollPreview(); Application.DoEvents(); }
                if (args.Length == 5 && args[4] is "--general" or "--connection")
                { form.ShowSettingsPage(args[4] == "--connection"); Application.DoEvents(); }
                if (args.Length == 5 && args[4] is "--tun" or "--rules")
                {
                    form.ShowSettingsPage(true);
                    Application.DoEvents();
                    if (args[4] == "--rules") form.ShowSettingsSection("Правила и приоритеты");
                    Application.DoEvents();
                }
                using var bitmap = new Bitmap(form.Width, form.Height);
                form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size));
                if (args.Length == 5 && args[4] is "--add-menu" or "--settings-menu")
                    form.RenderToolbar(bitmap, args[4] == "--add-menu" ? "Добавить" : "Настройки");
                bitmap.Save(args[1], System.Drawing.Imaging.ImageFormat.Png);
                form.Close();
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); Environment.ExitCode = 1; }
            return;
        }
        if (args.Length == 2 && args[0] == "--ui-instance-child" && Guid.TryParseExact(args[1], "N", out _))
        {
            using var child = new SingleInstance(args[1]);
            Environment.ExitCode = child.Enter() ? 1 : 0;
            return;
        }
        if (args.Length == 1 && args[0] == "--ui-instance-check")
        {
            var suffix = Guid.NewGuid().ToString("N");
            using var check = new SingleInstance(suffix);
            if (!check.Enter()) { Environment.ExitCode = 1; return; }
            using var window = new MainForm(null, preview:true)
                { StartPosition = FormStartPosition.Manual, Location = new Point(-32000,-32000), ShowInTaskbar = false };
            check.Attach(window);
            try { window.VerifyInstanceRestore(suffix); } catch (Exception ex) { Console.Error.WriteLine(ex); Environment.ExitCode = 1; }
            return;
        }
        bool resumeHandoff=args.Length>=2 && args[0]=="--handoff";
        if (args.Length >= 2 && args[0] == "--handoff" && int.TryParse(args[1], out int previous))
        {
            try
            {
                using var owner = System.Diagnostics.Process.GetProcessById(previous);
                if (owner.ProcessName == "Seeker.Desktop") owner.WaitForExit(15000);
            }
            catch (ArgumentException) { }
            args = args[2..];
        }
        using var instance = new SingleInstance();
        if (!instance.Enter()) return;
        string? catalog = null, core = null, hash = null;
        if (args.Length == 1) catalog = args[0];
        else if (args.Length == 4 && args[0] == "--core" && args[2] == "--lock")
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(args[3]));
                hash = doc.RootElement.EnumerateArray().Single(e => e.GetProperty("name").GetString() == "xray")
                    .GetProperty("executableSha256").GetString();
                if (hash is not null && CoreIntegrity.Verify(args[1], hash)) core = Path.GetFullPath(args[1]);
                else hash = null;
            }
            catch (Exception ex) when (ex is IOException or JsonException or InvalidOperationException or
                KeyNotFoundException or UnauthorizedAccessException or FormatException) { hash = null; }
        }
        if (core is null && args.Length == 0)
        {
            string candidate = Path.Combine(PortableRegistry.Root, "vendor", "xray", "xray.exe");
            string locks = Path.Combine(PortableRegistry.Root, "app", "cores.lock.json");
            if (File.Exists(candidate) && File.Exists(locks))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(locks));
                string? coreDigest = doc.RootElement.EnumerateArray().Single(e => e.GetProperty("name").GetString() == "xray")
                    .GetProperty("executableSha256").GetString();
                if (coreDigest is not null && CoreIntegrity.Verify(candidate, coreDigest)) { core = candidate; hash = coreDigest; }
            }
        }
        using var main = new MainForm(catalog, core, hash,resumeHandoff:resumeHandoff);
        instance.Attach(main);
        WindowsTuning.CheckRecovery();
        if (minimized) main.WindowState=FormWindowState.Minimized;
        Application.Run(main);
    }
}
