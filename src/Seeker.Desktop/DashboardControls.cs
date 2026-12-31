using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Seeker.Desktop;

internal static class DashboardTheme
{
    internal static readonly Color Background = Color.FromArgb(20, 24, 31);
    internal static readonly Color Surface = Color.FromArgb(21, 26, 33);
    internal static readonly Color Border = Color.FromArgb(58, 66, 76);
    internal static readonly Color Text = Color.FromArgb(226, 234, 241);
    internal static readonly Color Muted = Color.FromArgb(151, 165, 180);
    internal static readonly Color Teal = Color.FromArgb(20, 203, 181);
    internal static readonly Color Violet = Color.FromArgb(151, 91, 231);
    internal static readonly Color ServerSelection = Color.FromArgb(21, 50, 52);
    internal static readonly Color ServerSelectionBorder = Color.FromArgb(39, 139, 128);
    internal static readonly Color ToggleActive = Color.FromArgb(8, 119, 88);
    internal static readonly Color ToggleBorder = Color.FromArgb(25, 201, 150);
    internal static Color Priority(ServerDisplayState state) => state switch
    {
        ServerDisplayState.Active => Color.FromArgb(56, 221, 130),
        ServerDisplayState.Working => Color.FromArgb(245, 211, 76),
        ServerDisplayState.Rejected => Color.FromArgb(251, 91, 103),
        ServerDisplayState.Untested => Color.FromArgb(135, 145, 158),
        _ => Muted
    };

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    internal static void DarkTitleBar(IntPtr hwnd)
    {
        try
        {
            int value = 1; DwmSetWindowAttribute(hwnd, 20, ref value, sizeof(int));
            int caption = 0x201914; DwmSetWindowAttribute(hwnd, 35, ref caption, sizeof(int));
            int text = 0xF1EAE2; DwmSetWindowAttribute(hwnd, 36, ref text, sizeof(int));
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }

    internal static void Eye(Graphics g, RectangleF r)
    {
        PointF P(float x, float y) => new(r.X + x * r.Width, r.Y + y * r.Height);
        void Fill(Color color, params PointF[] points) { using var b = new SolidBrush(color); g.FillPolygon(b, points); }
        Fill(Teal, P(0, .56f), P(.5f, .05f), P(1, .56f), P(.5f, .34f));
        Fill(Color.FromArgb(0, 149, 144), P(0, .56f), P(.26f, .30f), P(.5f, .05f), P(.5f, .34f));
        Fill(Color.FromArgb(36, 206, 112), P(.08f, .55f), P(.5f, .78f), P(.92f, .55f), P(.5f, .99f));
        Fill(Color.FromArgb(0, 150, 88), P(.08f, .55f), P(.5f, .78f), P(.5f, .99f));
        Fill(Violet, P(.5f, .38f), P(.58f, .55f), P(.5f, .73f), P(.42f, .55f));
        Fill(Color.FromArgb(197, 145, 255), P(.5f, .38f), P(.5f, .55f), P(.42f, .55f));
    }
}

internal sealed class DashboardIcon : DashboardGlyphButton
{
    private readonly string glyph;
    protected override string Glyph => glyph;
    internal DashboardIcon(string glyph, string name)
    {
        this.glyph = glyph;
        AccessibleName = name;
        Size = new(42, 36);
        Margin = new(3, 0, 3, 0);
        Cursor = Cursors.Hand;
    }
}

internal sealed class DashboardHero : Panel
{
    private PowerButton? power;
    private ToggleSwitch? tun, auto, detect;

    private int preferredPower = 200;
    private bool placing;
    internal DashboardHero()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw | ControlStyles.UserPaint, true);
    }
    internal void SetControls(PowerButton power, ToggleSwitch tun, ToggleSwitch auto, ToggleSwitch detect)
    {
        this.power = power; this.tun = tun; this.auto = auto; this.detect=detect;

        Controls.AddRange([tun, power, auto, detect]);
        PlaceControls();
    }
    internal void SetPowerSize(int size)
    {
        preferredPower = size;
    }
    internal void PlaceControls()
    {
        if (placing || power is null || tun is null || auto is null || detect is null || ClientSize.Width <= 0 || ClientSize.Height <= 0) return;
        placing = true;
        try
        {
            float scale = DeviceDpi / 96f;
            int pad = Math.Max(2, (int)Math.Round(6 * scale));
            int gap = Math.Max(2, (int)Math.Round(6 * scale));
            var leftSize = tun.TrackSize;
            var rightSize = auto.TrackSize;
            int buttonWidth = leftSize.Width;
            int side = Math.Max(buttonWidth, Math.Max(rightSize.Width,detect.TrackSize.Width));
            int room = ClientSize.Width - 2 * (pad + gap + side);
            int diameter = Math.Max(16, Math.Min(Math.Min(preferredPower, ClientSize.Height - 4), room));
            int x = (ClientSize.Width - diameter) / 2;
            int y = (ClientSize.Height - diameter) / 2;
            int space = Math.Clamp((ClientSize.Width - diameter - 2 * Math.Max(leftSize.Width, rightSize.Width)) / 4,
                gap, Math.Max(gap, (int)Math.Round(76 * scale)));
            int left = Math.Max(pad, x - space - leftSize.Width);
            int right = Math.Min(ClientSize.Width - pad - rightSize.Width, x + diameter + space);
            Set(power, new(x, y, diameter, diameter));
            Set(tun, new(left, (ClientSize.Height-leftSize.Height)/2, leftSize.Width, leftSize.Height));
            var size=detect.TrackSize;
            int cx=Math.Clamp(right+rightSize.Width/2,x+diameter+gap+size.Width/2,
                Math.Max(x+diameter+gap+size.Width/2,ClientSize.Width-pad-(size.Width+1)/2));
            int row=Math.Max(0,(ClientSize.Height-rightSize.Height-gap-size.Height)/2);
            Set(auto,new(cx-rightSize.Width/2,row,rightSize.Width,rightSize.Height));
            Set(detect,new(cx-size.Width/2,row+rightSize.Height+gap,size.Width,size.Height));
        }
        finally { placing = false; }
        static void Set(Control control, Rectangle bounds)
        {
            if (control.Bounds != bounds) control.Bounds = bounds;
        }
    }
    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        PlaceControls();
        Invalidate(true);
    }
    protected override void OnPaintBackground(PaintEventArgs e)
    {
        if (Parent is DashboardFrame frame) frame.PaintBackdrop(e.Graphics, Location);
        else base.OnPaintBackground(e);
    }
    internal void PaintBehind(Graphics g, Control child)
    {
        if (Width <= 0 || Height <= 0 || child.Width <= 0 || child.Height <= 0) return;
        if (Parent is DashboardFrame frame)
            frame.PaintBackdrop(g, new Point(Left + child.Left, Top + child.Top));
        else g.Clear(DashboardTheme.Background);
    }
}

internal sealed class DashboardBackdropPanel : Panel
{
    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        Invalidate(true);
    }
    internal void PaintBehind(Graphics g, Control child)
    {
        if (Parent is DashboardFrame frame)
            frame.PaintBackdrop(g, new Point(Left + child.Left, Top + child.Top));
        else g.Clear(DashboardTheme.Background);
    }
    protected override void OnPaintBackground(PaintEventArgs e)
    {
        if (Parent is DashboardFrame frame) frame.PaintBackdrop(e.Graphics, Location);
        else base.OnPaintBackground(e);
    }
}

internal sealed class DashboardButton : Button
{
    protected override void OnPaintBackground(PaintEventArgs e) { }
    protected override void OnLocationChanged(EventArgs e) { base.OnLocationChanged(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Parent is DashboardHero hero) hero.PaintBehind(g, this);
        else if (Parent is DashboardBackdropPanel panel) panel.PaintBehind(g, this);
        else g.Clear(Parent?.BackColor ?? DashboardTheme.Background);
        if (Width < 16 || Height < 16) return;
        var rect = new Rectangle(1, 1, Width - 3, Height - 3);
        using var path = new GraphicsPath();
        const int d = 12;
        path.AddArc(rect.Left, rect.Top, d, d, 180, 90);
        path.AddArc(rect.Right - d, rect.Top, d, d, 270, 90);
        path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
        path.AddArc(rect.Left, rect.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        using var fill = new LinearGradientBrush(rect, DashboardTheme.Surface, DashboardTheme.Background, 90f);
        using var border = new Pen(Parent is DashboardHero && Text == "ON" ? Color.Turquoise : Color.FromArgb(87, 97, 109), 1.5f);
        g.FillPath(fill, path);
        g.DrawPath(border, path);
        var label = ClientRectangle; if (Parent is not DashboardHero) label.Offset(-7, 0);
        TextRenderer.DrawText(g, Text, Font, label, Enabled ? DashboardTheme.Text : DashboardTheme.Muted,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        using var arrow = new Pen(DashboardTheme.Text, 2) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        if (Parent is not DashboardHero) g.DrawLines(arrow, [new(Width - 29, Height / 2 - 3), new(Width - 23, Height / 2 + 3), new(Width - 17, Height / 2 - 3)]);
        if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, ClientRectangle);
    }
}

internal enum PowerVisualState { Off, Working, On }

internal sealed class PowerButton : Button
{
    private readonly System.Windows.Forms.Timer animation = new() { Interval = 16 };
    private readonly System.Diagnostics.Stopwatch clock = new();
    private readonly RingProgress progress = new();
    private Func<float>? progressSource;
    private bool testPressed, blockedPress, powerPressed;
    private int hoverArea;
    internal int HoverArea => hoverArea;
    private PowerVisualState state;
    private bool restartRequired;
    private string upper="",lower="";
    private bool online;
    private bool singleAction;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool SingleAction
    {
        get => singleAction;
        set { if (singleAction != value) { singleAction = value; faceKey = null; Invalidate(); } }
    }
    internal void Labels(string top,string bottom,bool connected)
    {
        if(upper==top && lower==bottom && online==connected)return;
        upper=top;lower=bottom;online=connected;faceKey=null;Invalidate();
    }
    private bool testCancels;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool TestCancels
    {
        get => testCancels;
        set { if (testCancels != value) { testCancels = value; faceKey = null; Invalidate(); } }
    }
    private Bitmap? faceCache;
    private RingSpectrum? spectrum;
    private bool resizing;
    private (Size Size, PowerVisualState State, bool Restart, float Angle, int Hover)? faceKey;
    internal int FaceBuildCount;
    internal float DisplayedProgress => progress.Value;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal float? PreviewProgress { get; set; }
    internal event EventHandler? TestRequested;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool RestartRequired
    {
        get => restartRequired;
        set
        {
            if (restartRequired == value) return;
            restartRequired = value;
            AccessibleName = value ? "Требуется переподключение" : "Подключить или отключить";
            Invalidate();
        }
    }
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal PowerVisualState VisualState
    {
        get => state;
        set
        {
            if (state == value) return;
            state = value;
            if (value == PowerVisualState.On) FinishProgress(true);
            else if (value == PowerVisualState.Off && !progress.Finishing) ClearProgress();
            UpdateAnimation();
            Invalidate();
        }
    }

    internal PowerButton()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Opaque, true);
        Size = new(204, 204);
        BackColor = DashboardTheme.Background;
        AccessibleName = "Подключить или отключить";
        FlatStyle = FlatStyle.Flat;
        Cursor = Cursors.Hand;
        Margin = new(0);
        clock.Start();
        animation.Tick += (_, _) =>
        {
            if (progressSource is not null)
                progress.Snap(progressSource());
            progress.Advance(clock.Elapsed.TotalMilliseconds);
            Invalidate();
            UpdateAnimation();
        };
    }

    internal void BeginProgress(bool connected)
    {
        progressSource = null;
        progress.Snap(connected ? 1 : 0);
        UpdateAnimation(); Invalidate();
    }
    internal void FollowProgress(Func<float> source)
    {
        progressSource = source;
        UpdateAnimation();
    }
    internal void FinishProgress(bool connected)
    {
        bool fromScan = progressSource is not null;
        progressSource = null;
        progress.Finish(connected, clock.Elapsed.TotalMilliseconds, fromScan);
        UpdateAnimation(); Invalidate();
    }
    internal void ClearProgress()
    {
        progressSource = null;
        progress.Clear(clock.Elapsed.TotalMilliseconds);
        UpdateAnimation(); Invalidate();
    }
    internal void UpdateAnimation()
    {
        bool run = Visible && FindForm()?.WindowState != FormWindowState.Minimized;
        if (run) clock.Start(); else clock.Stop();
        if (run && (progress.Active || progressSource is not null)) animation.Start(); else animation.Stop();
    }

    internal void SetResizing(bool value)
    {
        resizing = value;
        UpdateAnimation();
        Invalidate();
    }

    protected override void OnVisibleChanged(EventArgs e)
    {
        base.OnVisibleChanged(e);
        UpdateAnimation();
    }

    protected override void OnPaintBackground(PaintEventArgs e) { }
    protected override void OnLocationChanged(EventArgs e) { base.OnLocationChanged(e); Invalidate(); }

    private bool InTestArea(Point p)
    {
        float cx = Width / 2f, cy = Height / 2f, radius = (Math.Min(Width, Height)-4) * .375f;
        float dx = p.X-cx, dy = p.Y-cy;
        return !SingleAction && radius > 0 && dx*dx+dy*dy <= radius*radius && dy >= 0;
    }
    private bool InFace(Point p)
    {
        float radius = (Math.Min(Width, Height)-4)*.375f;
        float dx = p.X-Width/2f, dy = p.Y-Height/2f;
        return radius > 0 && dx*dx+dy*dy <= radius*radius;
    }
    protected override void OnMouseMove(MouseEventArgs e)
    {
        float dx = e.X-Width/2f, dy = e.Y-Height/2f;
        float radius = (Math.Min(Width, Height)-4)/2f;
        float inner = radius*.75f;
        int next = dx*dx+dy*dy > inner*inner ? 0 : InTestArea(e.Location) ? 2 : 1;
        Cursor = next == 0 ? Cursors.Default : Cursors.Hand;
        if (next != hoverArea) { hoverArea = next; Invalidate(); }
        base.OnMouseMove(e);
    }
    protected override void OnMouseLeave(EventArgs e)
    {
        hoverArea = 0; Cursor = Cursors.Default; Invalidate(); base.OnMouseLeave(e);
    }
    protected override void OnMouseDown(MouseEventArgs e)
    {
        if (e.Button == MouseButtons.Left && !InFace(e.Location))
        { blockedPress = true; Capture = true; return; }
        if (e.Button == MouseButtons.Left && InTestArea(e.Location))
        { testPressed = true; Capture = true; Invalidate(); return; }
        if (e.Button == MouseButtons.Left) powerPressed = true;
        base.OnMouseDown(e);
    }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        if (blockedPress && e.Button == MouseButtons.Left)
        { blockedPress = false; Capture = false; return; }
        if (testPressed && e.Button == MouseButtons.Left)
        {
            bool invoke = InTestArea(e.Location);
            testPressed = false; Capture = false; Invalidate();
            if (invoke) TestRequested?.Invoke(this, EventArgs.Empty);
            return;
        }
        if (powerPressed && e.Button == MouseButtons.Left)
        {
            powerPressed = false;
            if (!InFace(e.Location) || InTestArea(e.Location)) { Capture = false; return; }
        }
        base.OnMouseUp(e);
    }
    protected override void OnMouseCaptureChanged(EventArgs e)
    {
        if (!Capture) { testPressed = blockedPress = powerPressed = false; Invalidate(); }
        base.OnMouseCaptureChanged(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        if (Parent is DashboardHero hero) hero.PaintBehind(g, this); else g.Clear(BackColor);
        if (Width < 20 || Height < 20) return;
        // WM_TIMER can be delayed by the native sizing loop. Sample the same
        // monotonic timeline at paint time as well.
        if (progressSource is not null && PreviewProgress is null) progress.Snap(progressSource());
        float angle = PreviewProgress ?? progress.Value;
        var key = (Size, state, restartRequired, angle, Enabled ? hoverArea : 0);
        if (faceCache is null || faceKey != key)
        {
            if (faceCache is null || faceCache.Width < Width || faceCache.Height < Height)
            {
                faceCache?.Dispose();
                faceCache = new Bitmap(Math.Max(256, Width), Math.Max(256, Height), System.Drawing.Imaging.PixelFormat.Format32bppPArgb);
            }
            try
            {
                using var buffer = Graphics.FromImage(faceCache);
                buffer.Clear(Color.Transparent);
                DrawPowerFace(buffer, angle);
            }
            catch { faceKey = null; throw; }
            faceKey = key;
            FaceBuildCount++;
        }
        g.DrawImageUnscaledAndClipped(faceCache, ClientRectangle);
        if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, ClientRectangle);
    }

    private void DrawPowerFace(Graphics g, float angle)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        int diameter = Math.Min(Width, Height) - 4;
        if (diameter < 16) return;
        float cx = Width / 2f, cy = Height / 2f, outer = diameter / 2f, inner = outer * .75f;
        var outerRect = new RectangleF(cx - outer, cy - outer, outer * 2, outer * 2);
        var innerRect = new RectangleF(cx - inner, cy - inner, inner * 2, inner * 2);
        spectrum ??= new RingSpectrum();
        var saved = g.Save();
        try
        {
            g.InterpolationMode = resizing ? InterpolationMode.Bilinear : InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            spectrum.Draw(g,outerRect,angle);
        }
        finally { g.Restore(saved); }
        var face = innerRect;
        using var faceFill = new LinearGradientBrush(face, Color.FromArgb(29, 47, 49), Color.FromArgb(20, 25, 35), 90f);
        g.FillEllipse(faceFill, face);
        if (Enabled && hoverArea != 0)
        {
            var clip = g.Save();
            using var circle = new GraphicsPath();
            circle.AddEllipse(face);
            g.SetClip(circle, CombineMode.Intersect);
            float split = cy;
            using var hover = new SolidBrush(Color.FromArgb(22, 111, 234, 212));
            g.FillRectangle(hover, hoverArea == 2
                ? new RectangleF(face.Left, split, face.Width, face.Bottom-split)
                : new RectangleF(face.Left, face.Top, face.Width, split-face.Top));
            g.Restore(clip);
        }
        float dividerY = cy;
        float halfChord = inner;
        if (!SingleAction) using (var divider = new Pen(Color.FromArgb(85, 104, 115), Math.Max(1f, diameter * .007f)))
            g.DrawLine(divider, cx-halfChord, dividerY, cx+halfChord, dividerY);
        float glyph = diameter * .20f;
        float glyphY = SingleAction ? cy : cy - inner * .44f;
        using var power = new Pen(restartRequired ? Color.FromArgb(255, 190, 83) :
            state == PowerVisualState.Off ? DashboardTheme.Muted : DashboardTheme.Text,
            Math.Max(1.7f, diameter * .032f)) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        void Caption(string value,float y)
        {
            using var font=new Font("Segoe UI",Math.Clamp(inner*.18f,12,16),FontStyle.Regular,GraphicsUnit.Pixel);
            using var brush=new SolidBrush(DashboardTheme.Text);
            using var format=new StringFormat{Alignment=StringAlignment.Center,LineAlignment=StringAlignment.Center,
                Trimming=StringTrimming.EllipsisCharacter,FormatFlags=StringFormatFlags.NoWrap};
            value=System.Text.RegularExpressions.Regex.Replace(value,@"[\uD800-\uDBFF][\uDC00-\uDFFF]|[\u200D\uFE0F\u2600-\u27BF]","").Trim();
            var lines=value.Split('\n',2);
            var title=lines[0].Trim();
            var step=lines.Length==2?lines[1].Trim():"";
            var row=MathF.Ceiling(font.GetHeight(g));
            float available=inner*1.72f;
            float Measure(string text)=>g.MeasureString(text,font,PointF.Empty,format).Width;
            if(y>cy && step.Length>0 && Measure(title)>available && inner>=row*3.65f)
            {
                int split=title.Length-1;
                while(split>1 && Measure(title[..split])>available)split--;
                int word=title.LastIndexOf(' ',split);
                if(word>=split/2)split=word;
                lines=[title[..split].Trim(),title[split..].Trim(),step];
            }
            else if(y>cy && step.Length>0 && inner<row*2.35f)lines=[step];
            float center=cy+(y>cy?1:-1)*inner*.44f;
            for(int i=0;i<lines.Length;i++)
            {
                float lineY=center+(i-(lines.Length-1)*.5f)*row;
                if(lines.Length==1 && inner<row*2.35f)lineY=cy+(y>cy?1:-1)*row*.55f;
                float edge=Math.Min(inner*.94f,Math.Abs(lineY-cy)+row*.42f);
                float width=2*MathF.Sqrt(inner*inner-edge*edge)-4;
                if(width<=0)continue;
                if(y>cy && i==lines.Length-1 && step.Length>0 && Measure(step)>width)
                    lines[i]=step switch {"Входящая"=>"Вход.","Исходящая"=>"Исх.",_=>step};
                g.DrawString(lines[i].Trim(),font,brush,new RectangleF(cx-width/2,lineY-row*.55f,width,row*1.1f),format);
            }
        }
        if(SingleAction)
        {
            g.DrawArc(power, cx - glyph / 2, glyphY - glyph / 2 + glyph * .08f, glyph, glyph, -50, 280);
            g.DrawLine(power, cx, glyphY - glyph * .58f, cx, glyphY + glyph * .03f);
            return;
        }
        if(upper.Length>0)Caption(upper,glyphY);
        else if (restartRequired)
        {
            using var ink = new SolidBrush(power.Color);
            using var fmt = new StringFormat { Alignment=StringAlignment.Center,LineAlignment=StringAlignment.Center };
            var message = inner < 55 ? "Подключить\nзаново" : "Нужно\nпереподключение";
            using var sample = new Font("Segoe UI", 16, FontStyle.Bold, GraphicsUnit.Pixel);
            using var textFont = new Font("Segoe UI", Math.Min(18,16*inner*1.76f/g.MeasureString(message,sample).Width),FontStyle.Bold,GraphicsUnit.Pixel);
            g.DrawString(message,textFont,ink,new PointF(cx,glyphY),fmt);
        }
        else
        {
            g.DrawArc(power, cx - glyph / 2, glyphY - glyph / 2 + glyph * .08f, glyph, glyph, -50, 280);
            g.DrawLine(power, cx, glyphY - glyph * .58f, cx, glyphY + glyph * .03f);
        }
        Caption(lower.Length>0?lower:testCancels?"Остановить":"Тест",cy+inner*.44f);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { animation.Dispose(); clock.Stop(); faceCache?.Dispose(); spectrum?.Dispose(); }
        base.Dispose(disposing);
    }
}

internal sealed class ToggleSwitch : CheckBox
{
    private readonly Font labelFont;
    private readonly System.Windows.Forms.Timer fillTimer = new() { Interval = 15 };
    private readonly System.Diagnostics.Stopwatch fillClock = new();
    private float fill, fillStart, fillTarget;
    private double fillDuration = 220;
    internal static float InterpolateFill(float start, float target, float time)
    {
        float t = Math.Clamp(time, 0, 1);
        return start + (target - start) * t * t * (3 - 2 * t);
    }
    private float CurrentFill => fillClock.IsRunning
        ? InterpolateFill(fillStart, fillTarget, (float)(fillClock.Elapsed.TotalMilliseconds / fillDuration)) : fill;
    internal float ReadFill() => CurrentFill;
    internal Size TrackSize
    {
        get
        {
            float scale = DeviceDpi / 96f;
            var measured=TextRenderer.MeasureText(Text,labelFont,Size.Empty,TextFormatFlags.NoPadding);
            if(Text.Contains('\n'))return new(measured.Width+(int)Math.Round(22*scale),Math.Max(measured.Height+5,(int)Math.Round(32*scale)));
            int text=measured.Width;
            return new(Math.Max((int)Math.Round(58 * scale), text + (int)Math.Round(18 * scale)),
                Math.Max(24, (int)Math.Round(32 * scale)));
        }
    }
    internal ToggleSwitch(string text,float points=11)
    {
        labelFont=new("Segoe UI",points,FontStyle.Bold);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Opaque, true);
        Text = text;
        Font = labelFont;
        AutoSize = false;
        Size = new(105, 34);
        ForeColor = DashboardTheme.Text;
        BackColor = DashboardTheme.Background;
        Cursor = Cursors.Hand;
        AccessibleName = text;
        fillTimer.Tick += (_, _) =>
        {
            fill = CurrentFill;
            if (fillClock.Elapsed.TotalMilliseconds >= fillDuration)
            {
                fill = fillTarget;
                fillClock.Reset();
                fillTimer.Stop();
            }
            Invalidate();
        };
    }
    protected override void OnPaintBackground(PaintEventArgs e) { }
    protected override void OnLocationChanged(EventArgs e) { base.OnLocationChanged(e); Invalidate(); }
    protected override void OnCheckedChanged(EventArgs e)
    {
        float current = CurrentFill;
        base.OnCheckedChanged(e);
        float target = Checked ? 1f : 0f;
        fillTimer.Stop();
        fillClock.Reset();
        if (!IsHandleCreated || !Visible || Math.Abs(target - current) < .001f)
            fill = fillTarget = target;
        else
        {
            fill = fillStart = current;
            fillTarget = target;
            fillDuration = Math.Max(70, 220 * Math.Abs(target - current));
            fillClock.Start();
            fillTimer.Start();
        }
        Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Parent is DashboardHero hero) hero.PaintBehind(g, this); else g.Clear(BackColor);
        if (Width < 8 || Height < 8) return;
        var track = new Rectangle(1, 1, Width - 3, Height - 3);
        int d = track.Height;
        using var path = new GraphicsPath();
        path.AddArc(track.X, track.Y, d, d, 90, 180);
        path.AddArc(track.Right - d, track.Y, d, d, 270, 180);
        path.CloseFigure();
        using var off = new LinearGradientBrush(track, DashboardTheme.Border, DashboardTheme.Surface, 90f);
        g.FillPath(off, path);
        float amount = Math.Clamp(CurrentFill, 0, 1);
        if (amount > 0)
        {
            var saved = g.Save();
            try
            {
                g.SetClip(path, CombineMode.Intersect);
                float front = track.Left + track.Width * amount;
                float feather = amount >= 1 ? 0 : Math.Min(7f * DeviceDpi / 96f, front - track.Left);
                using var active = new LinearGradientBrush(track, Color.FromArgb(11, 137, 103),
                    Color.FromArgb(6, 96, 73), 90f);
                if (front - feather > track.Left)
                    g.FillRectangle(active, track.Left, track.Top, front - feather - track.Left, track.Height);
                if (feather > .01f)
                {
                    using var soft = new LinearGradientBrush(new PointF(front - feather, track.Top),
                        new PointF(front, track.Top), DashboardTheme.ToggleActive, Color.FromArgb(0, DashboardTheme.ToggleActive));
                    g.FillRectangle(soft, front - feather, track.Top, feather, track.Height);
                }
            }
            finally { g.Restore(saved); }
        }
        Color border = Color.FromArgb(
            (int)(DashboardTheme.Border.R + (DashboardTheme.ToggleBorder.R - DashboardTheme.Border.R) * amount),
            (int)(DashboardTheme.Border.G + (DashboardTheme.ToggleBorder.G - DashboardTheme.Border.G) * amount),
            (int)(DashboardTheme.Border.B + (DashboardTheme.ToggleBorder.B - DashboardTheme.Border.B) * amount));
        using var edge = new Pen(border, 1.5f);
        g.DrawPath(edge, path);
        if(Text.Contains('\n'))
        {
            var height=TextRenderer.MeasureText(Text,labelFont,Size.Empty,TextFormatFlags.NoPadding).Height;
            var bounds=new Rectangle(track.X,track.Y+(track.Height-height)/2,track.Width,height);
            TextRenderer.DrawText(g,Text,labelFont,bounds,Enabled?ForeColor:DashboardTheme.Muted,
                TextFormatFlags.HorizontalCenter|TextFormatFlags.NoPadding);
        }
        else TextRenderer.DrawText(g, Text, labelFont, track,
            Enabled ? ForeColor : DashboardTheme.Muted, TextFormatFlags.VerticalCenter |
            TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);
        if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, ClientRectangle);
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing) { fillTimer.Dispose(); fillClock.Stop(); labelFont.Dispose(); }
        base.Dispose(disposing);
    }
}

internal sealed class DashboardListSurface : Panel
{
    internal DashboardListSurface() { BackColor = DashboardTheme.Surface; DoubleBuffered = true; ResizeRedraw = true; }
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (Width < 12 || Height < 12) return;
        using var path = new GraphicsPath();
        int right = Width - 2, bottom = Height - 2;
        path.AddArc(0, 0, 10, 10, 180, 90);
        path.AddArc(right - 10, 0, 10, 10, 270, 90);
        path.AddArc(right - 10, bottom - 10, 10, 10, 0, 90);
        path.AddArc(0, bottom - 10, 10, 10, 90, 90);
        path.CloseFigure();
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var border = new Pen(DashboardTheme.Border);
        e.Graphics.DrawPath(border, path);
    }
}
