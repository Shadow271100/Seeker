using System.Runtime.InteropServices;

namespace Seeker.Desktop;

internal sealed class ProfileHeaderTips : NativeWindow
{
    private readonly ListView list;
    private readonly ToolTip tips;
    private int shown = -1;

    internal ProfileHeaderTips(ListView list, ToolTip tips)
    {
        this.list = list;
        this.tips = tips;
        list.HandleCreated += (_, _) => Attach();
        list.HandleDestroyed += (_, _) => { tips.Hide(list); if (Handle != IntPtr.Zero) ReleaseHandle(); };
        if (list.IsHandleCreated) Attach();
    }

    private void Attach()
    {
        var header = SendMessage(list.Handle, 0x101F, IntPtr.Zero, IntPtr.Zero);
        if (header != IntPtr.Zero) AssignHandle(header);
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == 0x0200)
        {
            var tracking = new TrackMouse { Size = (uint)Marshal.SizeOf<TrackMouse>(), Flags = 2, Window = Handle };
            TrackMouseEvent(ref tracking);
            int x = unchecked((short)((long)m.LParam & 0xffff));
            int found = -1;
            for (int i = 0; i < list.Columns.Count; i++)
                if (SendMessageRect(Handle, 0x1207, (IntPtr)i, out var rect) != IntPtr.Zero &&
                    x >= rect.Left && x < rect.Right) { found = i; break; }
            if (found != shown)
            {
                tips.Hide(list);
                shown = found;
                if (found >= 0)
                    tips.Show(ProfileColumns.Descriptions[found], list, new Point(Math.Max(0, x), 25), 8000);
            }
        }
        else if (m.Msg == 0x02A3) { shown = -1; tips.Hide(list); }
        base.WndProc(ref m);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrackMouse { public uint Size, Flags; public IntPtr Window; public uint HoverTime; }
    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessageRect(IntPtr hwnd, int msg, IntPtr wparam, out Rect rect);
    [DllImport("user32.dll")]
    private static extern bool TrackMouseEvent(ref TrackMouse tracking);
}
