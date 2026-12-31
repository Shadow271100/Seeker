using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Seeker.Desktop;

internal sealed class SingleInstance : IDisposable
{
    [DllImport("user32.dll")] private static extern bool AllowSetForegroundWindow(int processId);
    private delegate bool WindowVisitor(IntPtr hwnd, IntPtr data);
    [DllImport("user32.dll")] private static extern bool EnumWindows(WindowVisitor callback, IntPtr data);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool SetProp(IntPtr hwnd, string key, IntPtr value);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetProp(IntPtr hwnd, string key);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr RemoveProp(IntPtr hwnd, string key);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr hwnd, int message, IntPtr w, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int RegisterWindowMessage(string name);
    [DllImport("user32.dll")] private static extern bool ChangeWindowMessageFilterEx(IntPtr hwnd, int message, uint action, IntPtr filter);

    private readonly string key;
    private readonly Mutex? mutex;
    private readonly int message;
    private bool owns;
    internal SingleInstance(string suffix = "")
    {
        using var identity = WindowsIdentity.GetCurrent();
        key = "Seeker.Desktop.Restore." + identity.User!.Value + suffix;
        message = RegisterWindowMessage(key);
        if (message == 0) throw new InvalidOperationException("Не удалось зарегистрировать команду открытия.");
        try { mutex = new Mutex(false, @"Local\" + key); }
        catch (UnauthorizedAccessException) { /* Elevated owner can still accept the restore message. */ }
    }

    internal bool Enter()
    {
        var elapsed = Stopwatch.StartNew();
        do
        {
            try { owns = mutex?.WaitOne(0) == true; }
            catch (AbandonedMutexException) { owns = true; }
            if (owns) return true;
            bool posted = false;
            EnumWindows((window, _) =>
            {
                if (GetProp(window, key) != (IntPtr)1) return true;
                GetWindowThreadProcessId(window, out var pid);
                AllowSetForegroundWindow(pid);
                posted = PostMessage(window, message, IntPtr.Zero, IntPtr.Zero);
                return !posted;
            }, IntPtr.Zero);
            if (posted) return false;
            Thread.Sleep(40);
        } while (elapsed.Elapsed < TimeSpan.FromSeconds(10));
        throw new TimeoutException("Seeker уже запущен, но его окно пока не отвечает.");
    }

    internal void Attach(MainForm form)
    {
        form.RestoreMessage = message;
        void Register()
        {
            ChangeWindowMessageFilterEx(form.Handle, message, 1, IntPtr.Zero);
            if (!SetProp(form.Handle, key, (IntPtr)1)) throw new InvalidOperationException("Не удалось зарегистрировать окно.");
        }
        form.HandleCreated += (_, _) => Register();
        if (form.IsHandleCreated) Register();
        form.FormClosed += (_, _) => { if (form.IsHandleCreated) RemoveProp(form.Handle, key); };
    }

    public void Dispose()
    {
        if (owns) mutex!.ReleaseMutex();
        mutex?.Dispose();
    }
}
