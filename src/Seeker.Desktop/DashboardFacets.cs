namespace Seeker.Desktop;

// Flat, coloured planes follow the cut-crystal treatment of the Seeker mark.
internal sealed class DashboardFacets : IDisposable
{
    private readonly SolidBrush[] brushes;
    private readonly Graphics g;
    private static readonly Color[] Colors =
    [
        Color.FromArgb(0, 204, 185), Color.FromArgb(0, 158, 151),
        Color.FromArgb(0, 111, 111), Color.FromArgb(137, 246, 225),
        Color.FromArgb(28, 207, 108), Color.FromArgb(0, 145, 83),
        Color.FromArgb(94, 237, 152), Color.FromArgb(166, 46, 247),
        Color.FromArgb(210, 149, 255), Color.FromArgb(102, 24, 178)
    ];

    private DashboardFacets(Graphics graphics, bool disabled)
    {
        g = graphics;
        brushes = Colors.Select(c => new SolidBrush(disabled
            ? Color.FromArgb(255, (c.R + 80) / 2, (c.G + 88) / 2, (c.B + 98) / 2) : c)).ToArray();
    }

    private void Face(int color, params PointF[] points) => g.FillPolygon(brushes[color], points);
    private static PointF P(float x, float y) => new(x, y);
    private static PointF Polar(float x, float y, float radius, float angle) =>
        new(x + radius * MathF.Cos(angle), y + radius * MathF.Sin(angle));

    private void Band(PointF[] outer, PointF[] inner, Func<int, (int, int)> colors)
    {
        using var shape = new System.Drawing.Drawing2D.GraphicsPath(System.Drawing.Drawing2D.FillMode.Alternate);
        shape.AddPolygon(outer);
        shape.AddPolygon(inner);
        g.FillPath(brushes[2], shape);
        for (int i = 0; i < outer.Length; i++)
        {
            int n = (i + 1) % outer.Length;
            var (a, b) = colors(i);
            Face(a, outer[i], outer[n], inner[n]);
            Face(b, outer[i], inner[n], inner[i]);
        }
    }

    private void RoundBand(float x, float y, float radius, float hole, int count, bool teeth)
    {
        var outer = new PointF[count];
        var inner = new PointF[count];
        for (int i = 0; i < count; i++)
        {
            float angle = -MathF.PI / 2 + i * MathF.Tau / count;
            float r = teeth && i % 4 is 0 or 3 ? radius * .78f : radius;
            outer[i] = Polar(x, y, r, angle);
            inner[i] = Polar(x, y, hole, angle);
        }
        Band(outer, inner, i =>
        {
            float angle = -MathF.PI / 2 + (i + .5f) * MathF.Tau / count;
            float vertical = MathF.Sin(angle), horizontal = MathF.Cos(angle);
            if (vertical < -.45f) return horizontal < 0 ? (3, 0) : (0, 1);
            if (vertical > .45f) return horizontal < 0 ? (5, 4) : (4, 6);
            return horizontal < 0 ? (1, 0) : (2, 1);
        });
    }

    private void SquareBand(float x, float y, float size, float thickness)
    {
        PointF[] outer = [P(x,y), P(x+size,y), P(x+size,y+size), P(x,y+size)];
        PointF[] inner = [P(x+thickness,y+thickness), P(x+size-thickness,y+thickness),
            P(x+size-thickness,y+size-thickness), P(x+thickness,y+size-thickness)];
        Band(outer, inner, i => i switch { 0 => (3,0), 1 => (1,2), 2 => (4,5), _ => (0,1) });
    }

    private void Gear()
    {
        for (int i = 0; i < 8; i++)
        {
            float a = -MathF.PI / 2 + i * MathF.Tau / 8;
            PointF left = Polar(12, 12, 7.3f, a - .24f);
            PointF right = Polar(12, 12, 7.3f, a + .24f);
            PointF tipLeft = Polar(12, 12, 10.7f, a - .16f);
            PointF tipRight = Polar(12, 12, 10.7f, a + .16f);
            bool upper = MathF.Sin(a) < -.3f;
            bool lower = MathF.Sin(a) > .3f;
            Face(upper ? 3 : lower ? 6 : 0, left, tipLeft, tipRight);
            Face(upper ? 0 : lower ? 4 : 1, left, tipRight, right);
        }
        RoundBand(12, 12, 8.5f, 4.5f, 8, false);
    }

    private void Plus()
    {
        Face(3, P(9,3), P(12,2), P(12,12), P(9,9));
        Face(0, P(12,2), P(15,4), P(15,9), P(12,12));
        Face(1, P(21,9), P(22,12), P(12,12), P(15,9));
        Face(2, P(22,12), P(20,15), P(15,15), P(12,12));
        Face(4, P(15,20), P(12,22), P(12,12), P(15,15));
        Face(5, P(12,22), P(9,20), P(9,15), P(12,12));
        Face(0, P(3,15), P(2,12), P(12,12), P(9,15));
        Face(1, P(2,12), P(4,9), P(9,9), P(12,12));
        Face(8, P(12,9), P(15,12), P(12,12), P(9,12));
        Face(7, P(9,12), P(12,12), P(15,12), P(12,15));
    }

    internal static void Draw(Graphics g, string glyph, bool restored, bool disabled)
    {
        using var art = new DashboardFacets(g, disabled);
        switch (glyph)
        {
            case "plus": art.Plus(); break;
            case "gear": art.Gear(); break;
            case "search":
                art.Face(7, P(13,15), P(15,13), P(22,20), P(20,22));
                art.Face(8, P(15,13), P(22,20), P(18,18));
                art.Face(9, P(13,15), P(18,18), P(20,22));
                art.RoundBand(9.5f, 9.5f, 7.5f, 4.7f, 12, false);
                break;
            case "minimize":
                art.Face(3, P(3,14), P(12,13), P(12,15), P(5,17));
                art.Face(0, P(12,13), P(21,14), P(12,15));
                art.Face(1, P(5,17), P(12,15), P(21,14), P(19,17));
                break;
            case "maximize":
                if (restored)
                {
                    art.Face(3, P(8,3), P(21,3), P(18,5), P(8,5));
                    art.Face(1, P(21,3), P(21,16), P(19,16), P(19,5));
                    art.SquareBand(3, 8, 14, 2.5f);
                }
                else art.SquareBand(4, 4, 16, 3);
                break;
            case "close":
                art.Face(0, P(5,3), P(12,9), P(10,12), P(3,5));
                art.Face(1, P(12,9), P(21,19), P(19,21), P(10,12));
                art.Face(4, P(19,3), P(21,5), P(14,12), P(12,10));
                art.Face(5, P(12,10), P(14,12), P(5,21), P(3,19));
                art.Face(8, P(12,9), P(15,12), P(12,12), P(9,12));
                art.Face(7, P(9,12), P(12,12), P(15,12), P(12,15));
                break;
        }
    }

    public void Dispose() { foreach (var brush in brushes) brush.Dispose(); }
}
