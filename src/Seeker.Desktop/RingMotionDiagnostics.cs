using Seeker.Core;

namespace Seeker.Desktop;

// Exercises the real WinForms message loop and painting path without network access.
internal static class RingMotionDiagnostics
{
    // Use the production throughput loop with delayed in-memory HTTP responses.
    private sealed class TransferHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Content != null) await request.Content.CopyToAsync(Stream.Null, token);
            await Task.Delay(1800, token);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[65536]) };
        }
    }

    internal static void Run()
    {
        using var form = new Form
        {
            StartPosition = FormStartPosition.Manual,
            Location = new Point(-32000, -32000),
            ClientSize = new Size(260, 260),
            ShowInTaskbar = false
        };
        using var button = new PowerButton { Size = new Size(240, 240), Location = new Point(10, 10) };
        form.Controls.Add(button);
        var scan = new ScanRingProgress();
        using var client = new HttpClient(new TransferHandler());
        int downloads = 0, uploads = 0;
        Task? transfer = null;
        async Task ExerciseTransfer()
        {
            var progress = new Progress<SustainedSpeedProgress>(sample =>
            {
                if (sample.Upload) uploads++; else downloads++;
                scan.Transfer(sample);
            });
            foreach (bool upload in new[] { false, true })
                await SustainedSpeedTest.MeasureAsync(client, upload, (_, _) => new Uri("https://example.invalid/"),
                    new(Streams: 1, Seconds: 5, MaxBytes: 65536), progress);
        }
        using var timer = new System.Windows.Forms.Timer { Interval = 100 };
        using var bitmap = new Bitmap(240, 240);
        var pixels = new int[240 * 240];
        var clock = System.Diagnostics.Stopwatch.StartNew();
        int samples = 0, unchanged = 0, maxUnchanged = 0;
        uint previous = 0;
        float lastEdge = 0, largestStep = 0;
        timer.Tick += (_, _) =>
        {
            samples++;

            if (samples == 15) button.SetResizing(true);
            if (samples >= 15)
            {
                int side = 240 - 6 * Math.Min(20, Math.Abs(samples - 35));
                button.Size = new Size(side, side);
            }
            // Off-screen windows do not receive normal WM_PAINT messages.
            // DrawToBitmap invokes the same control painting path explicitly.
            button.DrawToBitmap(bitmap, button.ClientRectangle);
            var data = bitmap.LockBits(new Rectangle(0, 0, 240, 240),
                System.Drawing.Imaging.ImageLockMode.ReadOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            try
            {
                for (int y = 0; y < 240; y++)
                    System.Runtime.InteropServices.Marshal.Copy(IntPtr.Add(data.Scan0, y * data.Stride), pixels, y * 240, 240);
            }
            finally { bitmap.UnlockBits(data); }
            uint hash = 2166136261;
            foreach (int pixel in pixels) hash = unchecked((hash ^ (uint)pixel) * 16777619);
            float edge = button.DisplayedProgress;
            if (samples > 1 && (edge <= lastEdge || hash == previous))
                maxUnchanged = Math.Max(maxUnchanged, ++unchanged);
            else unchanged = 0;
            previous = hash;
            if (samples > 1) largestStep = Math.Max(largestStep, edge - lastEdge);
            lastEdge = edge;
            if (clock.ElapsedMilliseconds < 5000) return;
            Console.WriteLine($"Samples={samples}; paints={button.FaceBuildCount}; longest unchanged={maxUnchanged}; progress={button.DisplayedProgress:F6}");
            Console.WriteLine($"Largest step={largestStep:P3}");
            Console.WriteLine($"Transfer reports: down={downloads}, up={uploads}");
            if (transfer?.IsCompletedSuccessfully != true || downloads < 2 || uploads < 2) Environment.ExitCode = 1;
            if (lastEdge < .5 || button.FaceBuildCount < 15 || maxUnchanged > 0 || largestStep > .012f) Environment.ExitCode = 1;
            timer.Stop();
            form.Close();
        };
        form.Shown += (_, _) =>
        {
            button.VisualState = PowerVisualState.On;
            button.BeginProgress(true);
            MainForm.StartScanAnimation(button, scan);
            button.VisualState = PowerVisualState.Working;
            double start = ScanRingProgress.Now - 160000;
            scan.Reset(1, start);
            scan.Report(new Seeker.Core.ScanProgress("speed", 9, 12), start);
            transfer = ExerciseTransfer();
            timer.Start();
        };
        Application.Run(form);
        if (transfer?.IsFaulted == true) throw transfer.Exception!;
    }
}
