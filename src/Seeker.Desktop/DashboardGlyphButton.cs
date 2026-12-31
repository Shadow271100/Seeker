using System.Drawing.Drawing2D;

namespace Seeker.Desktop;

internal enum GlyphButtonState { Normal, Hover, Pressed, Disabled }

// Shared by the toolbar and the window controls. Geometry is in 24-unit coordinates.
internal abstract class DashboardGlyphButton : Button
{
    private bool hovered, pressed;
    protected abstract string Glyph { get; }
    protected virtual bool IsCaption => false;
    protected virtual bool IsRestored => false;

    protected DashboardGlyphButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        BackColor = DashboardTheme.Surface;
        ForeColor = DashboardTheme.Text;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnMouseEnter(EventArgs e) { hovered = true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { hovered = false; pressed = false; base.OnMouseLeave(e); Invalidate(); }
    protected override void OnMouseDown(MouseEventArgs e)
    { if (e.Button == MouseButtons.Left) pressed = true; base.OnMouseDown(e); Invalidate(); }
    protected override void OnMouseUp(MouseEventArgs e) { pressed = false; base.OnMouseUp(e); Invalidate(); }
    protected override void OnMouseCaptureChanged(EventArgs e)
    { if (!Capture) pressed = false; base.OnMouseCaptureChanged(e); Invalidate(); }
    protected override void OnKeyDown(KeyEventArgs e)
    { if (e.KeyCode == Keys.Space) { pressed = true; Invalidate(); } base.OnKeyDown(e); }
    protected override void OnKeyUp(KeyEventArgs e)
    { if (e.KeyCode == Keys.Space) { pressed = false; Invalidate(); } base.OnKeyUp(e); }
    protected override void OnLostFocus(EventArgs e) { pressed = false; base.OnLostFocus(e); Invalidate(); }
    protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var state = !Enabled ? GlyphButtonState.Disabled : pressed ? GlyphButtonState.Pressed :
            hovered ? GlyphButtonState.Hover : GlyphButtonState.Normal;
        DashboardGlyphs.Draw(e.Graphics, ClientRectangle, Glyph, state, IsCaption, IsRestored, DeviceDpi);
        if (Focused && ShowFocusCues)
        {
            var focus = Rectangle.Inflate(ClientRectangle, -4, -4);
            ControlPaint.DrawFocusRectangle(e.Graphics, focus, DashboardTheme.Teal, DashboardTheme.Surface);
        }
    }
}

internal static class DashboardGlyphs
{
    private static readonly Color Accent = Color.FromArgb(39, 215, 194);
    private static readonly Color Hover = Color.FromArgb(32, 45, 54);
    private static readonly Color Down = Color.FromArgb(27, 61, 64);
    private static readonly Color Danger = Color.FromArgb(173, 43, 58);

    internal static void RenderSheet(string path)
    {
        using var bitmap = new Bitmap(1008, 250);
        using var g = Graphics.FromImage(bitmap);
        g.Clear(DashboardTheme.Background);
        using var title = new Font("Segoe UI", 18, FontStyle.Bold);
        using var label = new Font("Segoe UI", 10);
        TextRenderer.DrawText(g, "Seeker · гранёные значки", title, new Point(20, 12), DashboardTheme.Text);
        var glyphs = new (string Glyph, string Label, bool Caption, bool Restored)[]
        {
            ("plus", "Добавить", false, false), ("gear", "Настройки", false, false),
            ("search", "Подробности", false, false), ("minimize", "Свернуть", true, false),
            ("maximize", "Развернуть", true, false), ("maximize", "Восстановить", true, true),
            ("close", "Закрыть", true, false)
        };
        for (int i = 0; i < glyphs.Length; i++)
        {
            var item = glyphs[i];
            int x = i * 144 + 12;
            TextRenderer.DrawText(g, item.Label, label, new Rectangle(x, 47, 128, 22),
                DashboardTheme.Text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            Draw(g, new Rectangle(x+4, 73, 120, 108), item.Glyph, GlyphButtonState.Normal, item.Caption, item.Restored, 288);
            Draw(g, new Rectangle(x+14, 187, 48, 45), item.Glyph, GlyphButtonState.Normal, item.Caption, item.Restored, 96);
            Draw(g, new Rectangle(x+66, 187, 48, 45), item.Glyph, GlyphButtonState.Hover, item.Caption, item.Restored, 96);
        }
        bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
    }

    internal static void Verify()
    {
        static int[] Pixels(string glyph, GlyphButtonState state, bool restored = false)
        {
            using var bitmap = new Bitmap(48, 45);
            using (var graphics = Graphics.FromImage(bitmap))
                Draw(graphics, new Rectangle(0, 0, 48, 45), glyph, state,
                    glyph is "minimize" or "maximize" or "close", restored, 96);
            var pixels = new int[48 * 45];
            for (int y = 0; y < 45; y++)
                for (int x = 0; x < 48; x++) pixels[y * 48 + x] = bitmap.GetPixel(x, y).ToArgb();
            return pixels;
        }
        var glyphs = new[] { "plus", "gear", "search", "minimize", "maximize", "close" };
        var signatures = new HashSet<string>();
        foreach (var glyph in glyphs)
        {
            var normal = Pixels(glyph, GlyphButtonState.Normal);
            if (normal.Distinct().Count() < 2 || !signatures.Add(string.Join(",", normal)))
                throw new InvalidOperationException($"Значок {glyph} пуст или совпадает с другим.");
            foreach (var state in new[] { GlyphButtonState.Hover, GlyphButtonState.Pressed, GlyphButtonState.Disabled })
                if (normal.SequenceEqual(Pixels(glyph, state)))
                    throw new InvalidOperationException($"Состояние {state} значка {glyph} не отличается.");
        }
        if (Pixels("maximize", GlyphButtonState.Normal).SequenceEqual(Pixels("maximize", GlyphButtonState.Normal, true)))
            throw new InvalidOperationException("Значки разворачивания и восстановления совпадают.");
    }

    internal static void Draw(Graphics g, Rectangle bounds, string glyph, GlyphButtonState state,
        bool caption, bool restored, int dpi)
    {
        var saved = g.Save();
        g.SmoothingMode = SmoothingMode.AntiAlias;
        bool hot = state is GlyphButtonState.Hover or GlyphButtonState.Pressed;
        bool close = glyph == "close";
        using (var background = new SolidBrush(hot ? close
            ? state == GlyphButtonState.Pressed ? Color.FromArgb(132, 30, 45) : Danger
            : state == GlyphButtonState.Pressed ? Down : Hover : DashboardTheme.Surface))
            g.FillRectangle(background, bounds);
        if (hot && !caption)
        {
            using var edge = new Pen(Accent, Math.Max(1f, dpi / 96f));
            float y = bounds.Bottom - Math.Max(2, 2 * dpi / 96);
            g.DrawLine(edge, bounds.Left + bounds.Width * .30f, y, bounds.Right - bounds.Width * .30f, y);
        }
        float size = Math.Min((caption ? 21f : 25f) * dpi / 96f, Math.Min(bounds.Width, bounds.Height) - 6f);
        if (size <= 0) { g.Restore(saved); return; }
        g.TranslateTransform(bounds.Left + (bounds.Width - size) / 2, bounds.Top + (bounds.Height - size) / 2);
        g.ScaleTransform(size / 24f, size / 24f);
        DashboardFacets.Draw(g, glyph, restored, state == GlyphButtonState.Disabled);
        g.Restore(saved);
    }
}
