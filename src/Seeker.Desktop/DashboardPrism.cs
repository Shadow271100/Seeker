using System.Drawing.Drawing2D;

namespace Seeker.Desktop;

internal static class DashboardPrism
{
    internal static void PaintBackground(Graphics g, Rectangle rect, float dpi)
    {
        if (rect.Width < 1 || rect.Height < 1) return;
        var state = g.Save();
        try
        {
            g.SetClip(rect, CombineMode.Intersect);
            // The palette spans the window. Only the viewport changes over the facets.
            using var field = new LinearGradientBrush(new Point(rect.Left-1, 0),
                new Point(rect.Right+1, 0), Color.Black, Color.Black)
            {
                InterpolationColors = new ColorBlend
                {
                    Positions = [0, .16f, .34f, .48f, .60f, .73f, .89f, 1],
                    Colors = [Rgb(0x00e3dc), Rgb(0x00baa9), Rgb(0x009592), Rgb(0x006683),
                        Rgb(0x305995), Rgb(0x6034a6), Rgb(0x8300c4), Rgb(0x9600d0)]
                }
            };
            g.FillRectangle(field, rect);
            // One composition, cropped symmetrically. Both axes use the same scale.
            float scale = Math.Max(.58f * dpi, rect.Width / 764f);
            g.TranslateTransform(rect.Left + rect.Width * .5f - 450 * scale,
                rect.Top + 41 - Math.Max(0, scale - dpi) * 112);
            g.ScaleTransform(scale, scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            DrawFacets(g);
            g.Restore(state);
            state = g.Save();
            using var shade = new LinearGradientBrush(new Point(0, 40), new Point(0, 40+(int)(320*dpi)),
                Color.Transparent, Color.FromArgb(120, 0, 10, 15)) { WrapMode = WrapMode.TileFlipXY };
            int fadeEnd = 40 + (int)(320*dpi);
            g.FillRectangle(shade, 0, 40, rect.Width, fadeEnd-40);
            using var bottom = new SolidBrush(Color.FromArgb(120, 0, 10, 15));
            if (rect.Height > fadeEnd) g.FillRectangle(bottom, 0, fadeEnd, rect.Width, rect.Height-fadeEnd);
        }
        finally { g.Restore(state); }
    }

    private static Color Rgb(int rgb) => Color.FromArgb(unchecked((int)0xff000000) | rgb);

    private static void DrawFacets(Graphics g)
    {
        void Face(int from, int to, params PointF[] points)
        {
            using var brush = new LinearGradientBrush(points[0], points[1],
                Color.FromArgb(from, 3, 10, 20), Color.FromArgb(to, 3, 10, 20))
                { WrapMode = WrapMode.TileFlipXY };
            g.FillPolygon(brush, points);
        }
        PointF a = new(0,122), b = new(270,46), c = new(122,145), d = new(219,184),
            e = new(105,230), f = new(473,226), h = new(540,74), i = new(630,118),
            j = new(554,215), k = new(752,161), l = new(750,88), m = new(648,265),
            n = new(848,220), o = new(900,122);
        Face(84, 55, a, new(42,28),new(75,-50), new(110,-50));
        Face(8, 39, a, new(192,-50), new(110,-50));
        Face(96, 142, a, b, new(390,-50), new(192,-50));
        Face(24, 92, a,b,c);
        Face(102, 153, b,new(586,-50),new(390,-50));
        Face(128, 196, b,h,new(586,-50));
        Face(175, 114, h,new(861,-50),new(586,-50));
        Face(78, 127, h,l,new(861,-50));
        Face(17, 74, l,new(942,28),new(975,-50),new(861,-50));
        Face(157, 125, l,o,new(942,28));
        Face(121, 93, l,k,o);
        Face(123, 80, h,l,i);
        Face(113, 143, i,k,l);
        Face(181, 139, b,c,d,h);
        Face(117, 153, a,c,new(-52,220));
        Face(183, 142, c,d,e,new(-31,261),new(-52,220));
        Face(129, 188, d,h,f);
        Face(182, 149, h,i,j,f);
        Face(115, 163, i,k,j);
        Face(68, 109, j,k,m,f);
        Face(97, 147, k,n,m);
        Face(173, 130, o,k,n);
        Face(139, 179, e,d,new(372,322));
        Face(105, 154, d,f,new(372,322));
        Face(182, 145, f,m,new(372,322));
        Face(193, 149, m,n,new(787,323));
        Face(109, 93, n,new(869,261),new(900,361),new(787,323));
        Face(179, 152, e,new(0,361),new(-31,261));
        Face(99, 138, e,new(372,322),new(0,361));
        Face(174, 127, m,new(787,323),new(372,322));
        Face(130, 195, new(0,361),new(372,322),new(0,720));
        Face(161, 197, new(372,322),new(787,323),new(900,361),new(900,720),new(0,720));
        Face(192, 192, new(0,720),new(900,720),new(900,16000),new(0,16000));
    }
}
