namespace Seeker.Desktop;

internal sealed class PriorityStrip : Control
{
    private readonly Font cellFont = new("Segoe UI", 11);
    private int selected, hover = -2;
    internal event Action<int>? Chosen;
    internal event Action? Cancelled;

    internal PriorityStrip(int current)
    {
        selected = Math.Clamp(current, -1, 10);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
        TabStop = true;
        AccessibleName = "Приоритет сервера";
        Cursor = Cursors.Hand;
    }

    // -1 is the disabled server, -2 is outside the strip.
    internal static int ValueAt(int x, int width) =>
        width <= 0 || x < 0 || x >= width ? -2 : Math.Min(11, (int)((long)x * 12 / width)) - 1;

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(DashboardTheme.Background);
        using var active = new SolidBrush(Color.FromArgb(25, 82, 77));
        using var hot = new SolidBrush(Color.FromArgb(44, 49, 64));
        using var border = new Pen(DashboardTheme.Border);
        for (int i = 0; i < 12; i++)
        {
            int left = (int)Math.Ceiling(i * Width / 12d);
            int right = (int)Math.Ceiling((i + 1) * Width / 12d);
            var cell = new Rectangle(left, 0, right - left, Height);
            int value = i - 1;
            if (value == selected) g.FillRectangle(active, cell);
            else if (value == hover) g.FillRectangle(hot, cell);
            if (i > 0) g.DrawLine(border, left, 3, left, Height - 4);
            TextRenderer.DrawText(g, value < 0 ? "–" : value.ToString(), cellFont, cell,
                value == selected ? DashboardTheme.Teal : DashboardTheme.Text,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
        }
        using var outline = new Pen(DashboardTheme.Teal);
        if (Width > 1 && Height > 1) g.DrawRectangle(outline, 0, 0, Width - 1, Height - 1);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        int next = ValueAt(e.X, Width);
        if (next != hover) { hover = next; Invalidate(); }
    }
    protected override void OnMouseLeave(EventArgs e)
    { base.OnMouseLeave(e); hover = -2; Invalidate(); }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        int value = ValueAt(e.X, Width);
        if (e.Button == MouseButtons.Left && ClientRectangle.Contains(e.Location) && value >= -1)
            Chosen?.Invoke(value);
    }
    protected override bool IsInputKey(Keys keyData) =>
        (keyData & Keys.KeyCode) is Keys.Left or Keys.Right or Keys.Home or Keys.End or Keys.Escape or Keys.Enter ||
        base.IsInputKey(keyData);
    protected override void OnKeyDown(KeyEventArgs e)
    {
        switch (e.KeyCode)
        {
            case Keys.Left: selected = Math.Max(-1, selected - 1); break;
            case Keys.Right: selected = Math.Min(10, selected + 1); break;
            case Keys.Home: selected = -1; break;
            case Keys.End: selected = 10; break;
            case Keys.Enter: Chosen?.Invoke(selected); e.SuppressKeyPress = true; return;
            case Keys.Escape: Cancelled?.Invoke(); e.SuppressKeyPress = true; return;
            default: base.OnKeyDown(e); return;
        }
        e.Handled = true;
        Invalidate();
    }
    protected override void Dispose(bool disposing)
    { if (disposing) cellFont.Dispose(); base.Dispose(disposing); }
}
