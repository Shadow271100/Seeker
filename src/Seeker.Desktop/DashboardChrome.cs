using System.Runtime.InteropServices;
using System.Drawing.Drawing2D;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    [DllImport("user32.dll")] private static extern bool ReleaseCapture();
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
    [DllImport("user32.dll")] private static extern bool IsChild(IntPtr parent, IntPtr child);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam);
    private ContextMenuStrip? windowMenu;
    private ChromeResizeFilter? resizeFilter;
    private DashboardCaptionButton? maximizeButton;
    private bool interactiveResize;
    private const int ResizeBorder = 7;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            // Let Windows run its native sizing loop for this borderless window.
            cp.Style |= 0x00040000 | 0x00010000 | 0x00020000;
            return cp;
        }
    }

    private static Cursor ResizeCursor(int hit) => hit switch
    {
        10 or 11 => Cursors.SizeWE,
        12 or 15 => Cursors.SizeNS,
        13 or 17 => Cursors.SizeNWSE,
        _ => Cursors.SizeNESW
    };

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        DashboardTheme.DarkTitleBar(Handle);
        try
        {
            int disabled = 1, noBorder = unchecked((int)0xfffffffe);
            DwmSetWindowAttribute(Handle, 2, ref disabled, sizeof(int));
            DwmSetWindowAttribute(Handle, 34, ref noBorder, sizeof(int));
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        UpdateChromeRegion();
    }

    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        if (IsHandleCreated && !interactiveResize) UpdateChromeRegion();
    }

    protected override void WndProc(ref Message m)
    {
        if (RestoreMessage != 0 && m.Msg == RestoreMessage) { Restore(); m.Result = (IntPtr)1; return; }
        const int enterSizeMove = 0x0231, exitSizeMove = 0x0232, ncHitTest = 0x0084;
        // Keep the entire window client-drawn while retaining WS_THICKFRAME.
        if (m.Msg == 0x0083 || m.Msg == 0x0085) { m.Result = IntPtr.Zero; return; }
        if (m.Msg == 0x0086) { m.Result = (IntPtr)1; return; }
        if (m.Msg == 0x0020)
        {
            int hit = unchecked((short)(m.LParam.ToInt64() & 0xffff));
            if (hit is >= 10 and <= 17)
            {
                Cursor.Current = ResizeCursor(hit);
                m.Result = (IntPtr)1;
                return;
            }
        }
        if (m.Msg == enterSizeMove)
        {
            interactiveResize = true;
            powerButton?.SetResizing(true);
            var old = Region;
            Region = null;
            old?.Dispose();
        }
        else if (m.Msg == exitSizeMove)
        {
            interactiveResize = false;
            powerButton?.SetResizing(false);
            UpdateChromeRegion();
            Invalidate(true);
        }
        else if (m.Msg == ncHitTest && WindowState == FormWindowState.Normal)
        {
            long value = m.LParam.ToInt64();
            var screen = new Point(unchecked((short)(value & 0xffff)), unchecked((short)((value >> 16) & 0xffff)));
            int hit = ResizeHit(PointToClient(screen));
            if (hit != 0) { m.Result = (IntPtr)hit; return; }
        }
        base.WndProc(ref m);
    }

    private int ResizeHit(Point p)
    {
        if (WindowState != FormWindowState.Normal || !ClientRectangle.Contains(p)) return 0;
        int edge = ResizeBorder;
        bool left = p.X < edge, right = p.X >= ClientSize.Width - edge;
        bool top = p.Y < edge, bottom = p.Y >= ClientSize.Height - edge;
        return top ? left ? 13 : right ? 14 : 12 :
            bottom ? left ? 16 : right ? 17 : 15 : left ? 10 : right ? 11 : 0;
    }

    private void UpdateChromeRegion()
    {
        var old = Region;
        if (WindowState != FormWindowState.Normal || Width < 20 || Height < 20)
            Region = null;
        else
        {
            int d = Math.Max(12, (int)Math.Round(16 * DeviceDpi / 96d));
            using var path = new GraphicsPath();
            path.AddArc(0, 0, d, d, 180, 90);
            path.AddArc(Width - d, 0, d, d, 270, 90);
            path.AddArc(Width - d, Height - d, d, d, 0, 90);
            path.AddArc(0, Height - d, d, d, 90, 90);
            path.CloseFigure();
            Region = new Region(path);
        }
        old?.Dispose();
    }

    private Panel CreateTitleBar()
    {
        var bar = new TitleBarPanel { Dock = DockStyle.Fill, Margin = new(0), BackColor = DashboardTheme.Surface };
        var logo = new PictureBox { Size = new(44, 38), Location = new(8, 1), SizeMode = PictureBoxSizeMode.Zoom,
            AccessibleName = "Seeker", BackColor = DashboardTheme.Surface };
        using (var stream = typeof(MainForm).Assembly.GetManifestResourceStream("Seeker.Branding.seeker.ico"))
        {
            if (stream is not null)
            {
                using var icon = new Icon(stream, new Size(48, 48));
                using var original = icon.ToBitmap();
                logo.Image = new Bitmap(original, new Size(52, 48));
                logo.Disposed += (_, _) => logo.Image?.Dispose();
            }
        }
        bar.Controls.Add(logo);
        AttachTitleDrag(bar);
        logo.Cursor=Cursors.Hand;
        logo.AccessibleName="Главное окно";
        logo.Click+=(_,_)=>{ if(settingsPage!=null && !LeavePage())return; foreach(var menu in toolPanels.Values) menu.Close(); };
        var metrics = new Label { AutoSize = false, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = DashboardTheme.Muted, BackColor = DashboardTheme.Surface,
            Font = SystemFonts.MessageBoxFont, AccessibleName = "Показатели прямого соединения" };
        directMetricsLabel = metrics;
        bar.Controls.Add(metrics);
        AttachTitleDrag(metrics);
        foreach (var (glyph, name, x) in new[] { ("plus", "Добавить", 68), ("gear", "Настройки", 108) })
        {
            var icon = new DashboardIcon(glyph, name) { Location = new(x, 0), Size = new(40, 39),
                Margin = new(0), BackColor = DashboardTheme.Surface };
            tips.SetToolTip(icon, name);
            icon.Click += (_, _) => { if(name=="Настройки")OpenCommand(name); else ShowToolPanel(icon,name); };
            bar.Controls.Add(icon);
        }
        int right = 0;
        foreach (var (action, name) in new[] { ("close", "Закрыть"), ("maximize", "Развернуть"), ("minimize", "Свернуть") })
        {
            var button = new DashboardCaptionButton(action, name) { Size = new(38, 39),
                Location = new(bar.ClientSize.Width - right - 38, 0) };
            right += 38;
            tips.SetToolTip(button, name);
            button.Click += (_, _) =>
            {
                if (action == "close") Close();
                else if (action == "minimize") WindowState = FormWindowState.Minimized;
                else ToggleMaximize();
            };
            if (action == "maximize") maximizeButton = button;
            bar.Controls.Add(button);
        }
        void ArrangeTitleBar()
        {
            logo.Bounds = new(5, 3, 32, 32);
            int left = 46;
            const int iconWidth = 34;
            foreach (var icon in bar.Controls.OfType<DashboardIcon>())
            {
                icon.Bounds = new(left, 0, iconWidth, 39);
                left += iconWidth;
            }
            int x = bar.ClientSize.Width;
            const int captionWidth = 30;
            foreach (var button in bar.Controls.OfType<DashboardCaptionButton>())
            {
                x -= captionWidth; button.Bounds = new(x, 0, captionWidth, 39);
            }
            metrics.Bounds = new(Math.Min(left+2, x), 0, Math.Max(0, x-left-4), 39);
            RefreshDirectMetrics();
        }
        bar.Resize += (_, _) => ArrangeTitleBar();
        ArrangeTitleBar();
        resizeFilter = new ChromeResizeFilter(this);
        Application.AddMessageFilter(resizeFilter);
        Deactivate += (_, _) =>
        {
            if (!IsDisposed && IsHandleCreated) BeginInvoke(() =>
            {
                if (!IsDisposed && !ContainsFocus && !toolPanels.Values.Any(p => p.ContainsFocus)
                    && enginePopup?.ContainsFocus != true) CloseDashboardPopups();
            });
        };
        Activated += (_, _) => RefreshDashboardPainting();
        Deactivate += (_, _) => RefreshDashboardPainting();
        Resize += (_, _) =>
        {
            if (maximizeButton is not null)
            {
                maximizeButton.Restored = WindowState == FormWindowState.Maximized;
                maximizeButton.Invalidate();
            }
        };
        return bar;
    }

    private void RefreshDashboardPainting()
    {
        if (IsDisposed || !IsHandleCreated) return;
        BeginInvoke((Action)(() =>
        {
            if (IsDisposed) return;
            dashboardHero?.Invalidate(true);
            dashboardRoot?.Invalidate(true);
        }));
    }

    private void AttachTitleDrag(Control control)
    {
        control.MouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right) { ShowWindowMenu(new Point(e.X, e.Y), control); return; }
            if (e.Button != MouseButtons.Left) return;
            if (e.Clicks == 2) { ToggleMaximize(); return; }
            ReleaseCapture();
            SendMessage(Handle, 0x00A1, (IntPtr)2, IntPtr.Zero);
        };
    }

    private void ToggleMaximize()
    {
        if (WindowState == FormWindowState.Maximized) WindowState = FormWindowState.Normal;
        else
        {
            MaximizedBounds = Screen.FromHandle(Handle).WorkingArea;
            WindowState = FormWindowState.Maximized;
        }
    }

    private sealed class MenuPainter : ToolStripProfessionalRenderer
    {
        internal MenuPainter() { RoundedEdges = false; }
        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e) =>
            e.Graphics.Clear(DashboardTheme.Surface);
        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            using var pen = new Pen(DashboardTheme.Border);
            e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        }
        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            using var brush = new SolidBrush(e.Item.Selected && e.Item.Enabled ? DashboardTheme.ServerSelection : DashboardTheme.Surface);
            e.Graphics.FillRectangle(brush, new Rectangle(Point.Empty, e.Item.Size));
        }
        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = !e.Item.Enabled ? DashboardTheme.Muted : e.Item.Selected ? DashboardTheme.Teal : DashboardTheme.Text;
            var bounds = e.TextRectangle;
            bounds.Y = 0;
            bounds.Height = e.Item.Height;
            TextRenderer.DrawText(e.Graphics, e.Text, e.TextFont, bounds, e.TextColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        { e.ArrowColor = DashboardTheme.Teal; base.OnRenderArrow(e); }
    }

    private static void StyleMenu(ToolStripDropDown menu)
    {
        if (menu is ToolStripDropDownMenu list) list.ShowImageMargin = false;
        menu.BackColor = DashboardTheme.Surface;
        menu.ForeColor = DashboardTheme.Text;
        menu.Renderer = new MenuPainter();

        var font = new Font("Segoe UI", 11);
        menu.Font = font;
        menu.Disposed += (_, _) => font.Dispose();
        menu.ItemAdded += (_, e) =>
        {
            if (e.Item is ToolStripMenuItem item)
            {
                item.Padding = new Padding(0, 8, 0, 8);
                item.TextAlign = ContentAlignment.MiddleLeft;
            }
        };
    }

    private void ShowWindowMenu(Point point, Control? anchor = null)
    {
        if (windowMenu is null)
        {
            windowMenu = new ContextMenuStrip();
            StyleMenu(windowMenu);
            windowMenu.Items.Add("Восстановить", null, (_, _) => WindowState = FormWindowState.Normal);
            windowMenu.Items.Add("Свернуть", null, (_, _) => WindowState = FormWindowState.Minimized);
            windowMenu.Items.Add("Развернуть", null, (_, _) => ToggleMaximize());
            windowMenu.Items.Add(new ToolStripSeparator());
            windowMenu.Items.Add("Закрыть", null, (_, _) => Close());
        }
        windowMenu.Items[0].Enabled = WindowState == FormWindowState.Maximized;
        windowMenu.Items[2].Enabled = WindowState != FormWindowState.Maximized;
        windowMenu.Show(anchor ?? this, point);
    }

    private void CloseDashboardPopups()
    {
        foreach (var panel in toolPanels.Values)
            if (panel.Visible) panel.Close(ToolStripDropDownCloseReason.CloseCalled);
        if (enginePopup is { Visible: true } engine)
            engine.Close(ToolStripDropDownCloseReason.CloseCalled);
    }

    private sealed class ChromeResizeFilter(MainForm form) : IMessageFilter
    {
        public bool PreFilterMessage(ref Message m)
        {
            if (form.IsDisposed || !form.IsHandleCreated)
                return false;
            if (m.Msg == 0x0100 && m.WParam == (IntPtr)Keys.Escape &&
                (form.enginePopup?.Visible == true || form.toolPanels.Values.Any(p => p.Visible)))
            {
                form.CloseDashboardPopups();
                return true;
            }
            if (m.Msg != 0x0201) return false;
            var target = Control.FromHandle(m.HWnd);
            // ToolStrip normally dismisses on mouse-down before Button.Click.
            // Consume this down so the subsequent click cannot reopen the popup.
            if (target == form.engineButton && form.enginePopup is { Visible: true } engine)
            {
                engine.Close(ToolStripDropDownCloseReason.CloseCalled);
                return true;
            }
            if (target is not null && form.toolPanels.TryGetValue(target, out var panel) && panel.Visible)
            {
                panel.Close(ToolStripDropDownCloseReason.CloseCalled);
                return true;
            }
            // Hosted controls belong to the popup's native window. Leave their
            // mouse input intact, and dismiss other panels on outside clicks.
            static bool Inside(ToolStripDropDown popup, IntPtr hwnd) =>
                popup.IsHandleCreated && (popup.Handle == hwnd || IsChild(popup.Handle, hwnd));
            if (form.enginePopup is { Visible: true } openEngine && !Inside(openEngine, m.HWnd))
                openEngine.Close(ToolStripDropDownCloseReason.CloseCalled);
            foreach (var openPanel in form.toolPanels.Values)
                if (openPanel.Visible && !Inside(openPanel, m.HWnd))
                    openPanel.Close(ToolStripDropDownCloseReason.CloseCalled);
            return false;
        }
    }
}

internal sealed class TitleBarPanel : Panel
{
    internal TitleBarPanel() { DoubleBuffered = true; ResizeRedraw = true; }
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(DashboardTheme.Border);
        e.Graphics.DrawLine(pen, 0, Height - 1, Width, Height - 1);
        e.Graphics.DrawLine(pen, 41, 8, 41, Height - 9);
    }
}

internal sealed class DashboardFrame : TableLayoutPanel
{
    internal DashboardFrame()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
    }
    internal void PaintBackdrop(Graphics g, Point origin) => g.Clear(DashboardTheme.Background);
    protected override void OnPaintBackground(PaintEventArgs e) => e.Graphics.Clear(DashboardTheme.Background);
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (Width < 12 || Height < 12) return;
        using var path = new GraphicsPath();
        int right = Width - 2, bottom = Height - 2;
        path.AddArc(0, 0, 12, 12, 180, 90);
        path.AddArc(right - 12, 0, 12, 12, 270, 90);
        path.AddArc(right - 12, bottom - 12, 12, 12, 0, 90);
        path.AddArc(0, bottom - 12, 12, 12, 90, 90);
        path.CloseFigure();
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var border = new Pen(Color.FromArgb(78, 87, 98));
        e.Graphics.DrawPath(border, path);
    }
}

internal sealed class DashboardCaptionButton : DashboardGlyphButton
{
    private readonly string action;
    internal bool Restored;
    protected override string Glyph => action;
    protected override bool IsCaption => true;
    protected override bool IsRestored => Restored;
    internal DashboardCaptionButton(string action, string name)
    {
        this.action = action;
        AccessibleName = name;
        TabStop = false;
    }
}
