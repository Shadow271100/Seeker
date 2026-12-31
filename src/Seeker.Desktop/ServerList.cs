using Seeker.Core;

namespace Seeker.Desktop;

internal sealed class ServerRow(string id)
{
    internal bool Header=>Id.StartsWith("@",StringComparison.Ordinal);
    internal string Group="";
    internal string Id { get; } = id;
    internal string PriorityText = "";
    internal bool DeepRejected;
    internal bool IsActive;
    internal string NameText = "";
    internal string[] Details = ["—", "—", "—", "—"];
    internal double? Ping, Download, Upload, Score;
    internal IComparable? SortKey(int column) => column switch
    {
        0 => int.TryParse(PriorityText, out int n) ? n : null,
        1 => NameText,
        2 => Ping,
        3 => Download is double d ? (d, Upload ?? -1) : null,
        4 or 5 => Details[column - 2] switch { "Да" => 1, "Нет" => 0, _ => null },
        6 => Score,
        _ => null
    };
    internal string ScoreText = "";
    internal string ToolTipText = "";
    internal Color ForeColor = DashboardTheme.Muted;
}

internal readonly record struct ServerHit(ServerRow? Row, int Column);

internal sealed class ServerList : Control
{
    private List<ServerRow> rows = [], original = [];
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal ProfileTableSort Sort { get; set; } = new(-1, ProfileSortDirection.None);
    internal event Action<ProfileTableSort>? SortChanged;

    internal readonly HashSet<string> ClosedGroups=new();
    private ServerRow? hiddenSelection;
    internal void ToggleGroup(string key)
    {
        if (!ClosedGroups.Add(key)) ClosedGroups.Remove(key);
        SortRows();
        offset=ClampOffset(offset);
        previousScrollMax=ScrollMax;
        ViewportChanged?.Invoke(this,EventArgs.Empty);
        Invalidate();
    }
    private void SortRows()
    {
        string? selected = SelectedRow?.Id;
        rows=[];
        foreach (var group in original.GroupBy(r=>r.Group))
        {
            if (group.First().Header) rows.Add(group.First());
            if (ClosedGroups.Contains(group.Key)) continue;
            var members=group.Where(r=>!r.Header);
            var ordered=Sort.Direction==ProfileSortDirection.None ? members : Sort.Apply(members,r=>r.SortKey(Sort.Column));
            rows.AddRange(ordered.OrderByDescending(r=>r.IsActive));
        }
        hiddenSelection=original.Find(r=>r.Id==selected);
        selectedIndex = selected is null ? -1 : rows.FindIndex(r => r.Id == selected);
    }

    private int HeaderAt(Point p)
    {
        int width = ClientSize.Width - (ScrollVisible ? ScrollWidth : 0);
        if (p.Y < 0 || p.Y >= HeaderHeight || p.X < 0 || p.X >= width) return -1;
        var (priority, score) = Columns();
        if (p.X < priority) return 0;
        if (p.X >= width-score) return 6;
        var details = DetailWidths(width-priority-score);
        int x = width-score-details.Sum();
        if (p.X < x) return 1;
        for (int i = 0; i < details.Length; i++)
            if (p.X < (x += details[i])) return i+2;
        return -1;
    }
    private int selectedIndex = -1, offset, wheelRemainder, dragStartY, dragStartOffset, previousScrollMax;
    private bool dragging, overScroll, scrollGesture;
    private string? hoverId;
    private readonly ToolTip tooltip = new();
    internal event EventHandler? SelectedIndexChanged;
    internal event EventHandler? ViewportChanged;
    internal event Action<string, Point>? RowMenuRequested;
    internal ServerRow? SelectedRow => selectedIndex >= 0 && selectedIndex < rows.Count ? rows[selectedIndex] : hiddenSelection;
    internal int RowCount => rows.Count;
    private readonly Font heading = new("Segoe UI", 9, FontStyle.Bold);
    internal int HeaderHeight => Math.Max(24 * DeviceDpi / 96, heading.Height + 6);
    private int ViewportHeight => Math.Max(0, ClientSize.Height - HeaderHeight);
    private int VisibleCount => Math.Max(1, ViewportHeight / RowHeight);
    internal bool ScrollVisible => ViewportHeight > 0 && ContentHeight > ViewportHeight;
    internal int ScrollOffset => offset;
    internal int RowPitch => RowHeight;
    internal (int Priority, int Score) ColumnWidths => Columns();
    // Keep the row pitch independent of the viewport. Changing it at a height
    // breakpoint can make a larger viewport show fewer rows.
    private int RowHeight => Math.Max(24, (int)Math.Round(32 * DeviceDpi / 96d));
    private readonly Font normalBold = new("Segoe UI", 15, FontStyle.Bold);
    private int ContentHeight => rows.Count * RowHeight;
    private int ScrollMax => Math.Max(0, ContentHeight - ViewportHeight);
    private int ClampOffset(int value) => Math.Clamp(value, 0, ScrollMax);
    private int ScrollWidth => Math.Max(5, (int)Math.Round(7 * DeviceDpi / 96d));

    internal ServerList()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.StandardDoubleClick | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
        TabStop = true;
        AccessibleRole = AccessibleRole.List;
        AccessibleName = "Серверы";
        BackColor = DashboardTheme.Surface;
        ForeColor = DashboardTheme.Text;
        Dock = DockStyle.Fill;
    }

    internal void SetRows(List<ServerRow> next, string? selected)
    {
        ViewportChanged?.Invoke(this, EventArgs.Empty);
        string? previous = SelectedRow?.Id;
        original = next;
        SortRows();
        selectedIndex = selected is null ? -1 : rows.FindIndex(r => r.Id == selected);
        offset = ClampOffset(offset);
        previousScrollMax = ScrollMax;
        hiddenSelection=original.Find(r=>r.Id==selected);
        if (selectedIndex >= 0 && previous != SelectedRow?.Id) EnsureVisible(selectedIndex);
        if (previous != SelectedRow?.Id) SelectedIndexChanged?.Invoke(this, EventArgs.Empty);
        hoverId = null;
        Invalidate();
    }

    internal ServerRow? Find(string id) => original.Find(r => r.Id == id);
    internal bool TryGetRowBounds(string id, out Rectangle bounds)
    {
        int index = rows.FindIndex(r => r.Id == id);
        if (index < 0 || ViewportHeight <= 0)
        { bounds = Rectangle.Empty; return false; }
        int top = Math.Max(0, index * RowHeight - offset);
        int bottom = Math.Min(ViewportHeight, (index + 1) * RowHeight - offset);
        if (bottom - top < Math.Min(24, RowHeight)) { bounds = Rectangle.Empty; return false; }
        bounds = Rectangle.FromLTRB(0, top + HeaderHeight, ClientSize.Width - (ScrollVisible ? ScrollWidth : 0), bottom + HeaderHeight);
        return bounds.Width > 0 && bounds.Height > 0;
    }
    private void ClearSelection()
    {
        if(SelectedRow==null)return;
        selectedIndex=-1;
        hiddenSelection=null;
        SelectedIndexChanged?.Invoke(this,EventArgs.Empty);
        Invalidate();
    }
    internal void SelectRow(string id)
    {
        int index = rows.FindIndex(r => r.Id == id);
        if (index >= 0) SelectIndex(index);
    }
    internal void RefreshRow()
    {
        if (Sort.Direction != ProfileSortDirection.None) SortRows();
        if(hoverId!=null)
        {
            var hovered=HitTest(PointToClient(Cursor.Position)).Row;
            hoverId=hovered?.Id;
            var hint=hovered?.ToolTipText ?? "";
            if(tooltip.GetToolTip(this)!=hint)tooltip.SetToolTip(this,hint);
        }
        Invalidate();
    }
    private void SelectIndex(int index)
    {
        if (index < 0 || index >= rows.Count) return;
        if (rows[index].Header)
        {
            int step=index<selectedIndex || index==rows.Count-1 ? -1 : 1;
            while (index>=0 && index<rows.Count && rows[index].Header) index+=step;
            if (index<0 || index>=rows.Count) return;
        }
        hiddenSelection=null;
        bool changed = selectedIndex != index;
        selectedIndex = index;
        EnsureVisible(index);
        if (changed) SelectedIndexChanged?.Invoke(this, EventArgs.Empty);
        Invalidate();
    }
    private void EnsureVisible(int index)
    {
        int top = index * RowHeight, bottom = top + RowHeight;
        if (top < offset) offset = top;
        else if (bottom > offset + ViewportHeight) offset = bottom - ViewportHeight;
        offset = ClampOffset(offset);
    }
    private (int priority, int score) Columns()
    {
        int width = Math.Max(0, ClientSize.Width - (ScrollVisible ? ScrollWidth : 0));
        int padding = Math.Max(4, (int)Math.Round(7 * DeviceDpi / 96d));
        int priority = TextRenderer.MeasureText("10", normalBold, Size.Empty, TextFormatFlags.NoPadding).Width + padding * 2;
        int score = TextRenderer.MeasureText("100", Font, Size.Empty, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width + padding * 2;
        return (Math.Max(priority, 55 * DeviceDpi / 96), Math.Max(score, 62 * DeviceDpi / 96));
    }
    private static readonly string[] Titles = ["Пинг, мс", "↓ / ↑ Мбит/с", "IP", "UDP"];
    private int[] DetailWidths(int width)
    {
        int[] widths = [70, 133, 64, 58];
        int free = width - 196 * DeviceDpi / 96;
        for (int i = 0; i < widths.Length; i++)
        {
            widths[i] = widths[i] * DeviceDpi / 96;
            free -= widths[i];
            if (free < 0) widths[i] = 0;
        }
        return widths;
    }
    internal int DetailCount => DetailWidths(ClientSize.Width - (ScrollVisible ? ScrollWidth : 0)
        - ColumnWidths.Priority - ColumnWidths.Score).Count(w => w > 0);
    private void PaintHeader(Graphics g, int width, int priority, int score, int name, int[] details)
    {
        using var fill = new SolidBrush(Color.FromArgb(29,36,45));
        g.FillRectangle(fill, 0, 0, ClientSize.Width, HeaderHeight);
        void Title(int column, string text, int x, int w, bool left = false)
        {
            if (Sort.Column == column && Sort.Direction != ProfileSortDirection.None)
                text += Sort.Direction == ProfileSortDirection.Descending ? " ↓" : " ↑";
            TextRenderer.DrawText(g, text, heading, new Rectangle(x, 0, w, HeaderHeight),
                DashboardTheme.Muted, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine |
                TextFormatFlags.VerticalCenter | (left ? TextFormatFlags.Left : TextFormatFlags.HorizontalCenter));
        }
        Title(0, "Приор.", 0, priority);
        Title(1, "Сервер", priority + 8, name - 8, true);
        int x = priority + name;
        for (int i = 0; i < details.Length && details[i] > 0; i++)
        {
            Title(i+2, Titles[i], x, details[i]);
            x += details[i];
        }
        Title(6, "Баллы", width-score, score);
    }
    internal ServerHit HitTest(Point point)
    {
        if (!ClientRectangle.Contains(point) || point.Y < HeaderHeight ||
            (ScrollVisible && point.X >= ClientSize.Width - ScrollWidth))
            return new(null, -1);
        int index = (offset + point.Y - HeaderHeight) / RowHeight;
        if (index < 0 || index >= rows.Count) return new(null, -1);
        var (priority, score) = Columns();
        int contentWidth = ClientSize.Width - (ScrollVisible ? ScrollWidth : 0);
        int column = point.X < priority ? 0 : point.X >= contentWidth - score ? 2 : 1;
        return new(rows[index], column);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(BackColor);
        var (priority, score) = Columns();
        int width = ClientSize.Width - (ScrollVisible ? ScrollWidth : 0), rowHeight = RowHeight;
        var details = DetailWidths(width - priority - score);
        int nameWidth = Math.Max(0, width - priority - score - details.Sum());
        PaintHeader(g, width, priority, score, nameWidth, details);
        using var selected = new SolidBrush(DashboardTheme.ServerSelection);
        using var line = new Pen(DashboardTheme.Border);
        using var highlight = new Pen(DashboardTheme.ServerSelectionBorder);
        var textFont = Font;
        using var strikeFont=new Font(textFont,textFont.Style | FontStyle.Strikeout);
        var bold = normalBold;
        var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis |
            TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;
        int first = Math.Max(0, offset / rowHeight);
        for (int i = first; i < rows.Count; i++)
        {
            int rowTop = i * rowHeight - offset;
            if (rowTop >= ViewportHeight || ViewportHeight == 0) break;
            int y = Math.Max(0, rowTop);
            int bottom = Math.Min(ViewportHeight, rowTop + rowHeight);
            int height = bottom - y;
            if (height <= 0) continue;
            var row = rows[i];
            y += HeaderHeight; bottom += HeaderHeight;
            var bounds = new Rectangle(0, y, width, height);
            if (row.Header)
            {
                using var fill=new SolidBrush(Color.FromArgb(25,44,52));
                g.FillRectangle(fill,bounds);
                g.DrawLine(highlight,0,bottom-1,width-1,bottom-1);
                if (height>=bold.Height)
                    TextRenderer.DrawText(g,(ClosedGroups.Contains(row.Id)?"▸  ":"▾  ")+row.NameText,bold,
                        new Rectangle(9,y,Math.Max(1,width-15),height),Color.FromArgb(108,226,205),flags);
                continue;
            }
            if (i == selectedIndex)
            {
                g.FillRectangle(selected, bounds);
                if (rowTop >= 0) g.DrawLine(highlight, 0, y, width - 1, y);
                if (rowTop + rowHeight <= ViewportHeight) g.DrawLine(highlight, 0, bottom - 1, width - 1, bottom - 1);
            }
            else if (rowTop + rowHeight <= ViewportHeight) g.DrawLine(line, 0, bottom - 1, width - 1, bottom - 1);
            int minText = Math.Min(rowHeight, Math.Max(textFont.Height, bold.Height));
            if (height < minText) continue;
            float opacity = height == rowHeight ? 1f : Math.Clamp((height - minText + 1f) / (rowHeight - minText + 1f), 0, 1);
            Color Fade(Color color)
            {
                var bg = i == selectedIndex ? DashboardTheme.ServerSelection : BackColor;
                return Color.FromArgb((int)(bg.R + (color.R - bg.R) * opacity),
                    (int)(bg.G + (color.G - bg.G) * opacity), (int)(bg.B + (color.B - bg.B) * opacity));
            }
            int detailX = priority + nameWidth;
            for (int col = 0; col < details.Length && details[col] > 0; col++)
            {
                TextRenderer.DrawText(g, row.Details[col], textFont, new Rectangle(detailX, y, details[col], height),
                    Fade(ForeColor), flags | TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding);
                detailX += details[col];
            }
            int inset = Math.Min(Math.Max(4, 8 * DeviceDpi / 96), nameWidth / 5);
            TextRenderer.DrawText(g, row.PriorityText, bold, new Rectangle(0, y, priority, height),
                Fade(DashboardTheme.Muted), flags | TextFormatFlags.HorizontalCenter);
            TextRenderer.DrawText(g, row.NameText, row.DeepRejected?strikeFont:textFont, new Rectangle(priority + inset, y, nameWidth - inset, height),
                Fade(row.ForeColor), flags | TextFormatFlags.Left | TextFormatFlags.NoPadding);
            TextRenderer.DrawText(g, row.ScoreText, textFont, new Rectangle(width - score, y, score, height),
                Fade(ForeColor), TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.HorizontalCenter);
        }
        if (ScrollVisible)
        {
            var thumb = ScrollThumb();
            using var trackBrush = new SolidBrush(Color.FromArgb(35, 40, 48));
            using var thumbBrush = new SolidBrush(overScroll || dragging ? DashboardTheme.Muted : Color.FromArgb(77, 89, 101));
            g.FillRectangle(trackBrush, ClientSize.Width - ScrollWidth, HeaderHeight, ScrollWidth, ViewportHeight);
            g.FillRectangle(thumbBrush, thumb);
        }
        if (Focused && ShowFocusCues) ControlPaint.DrawFocusRectangle(g, ClientRectangle);
    }

    private Rectangle ScrollThumb()
    {
        int height = ViewportHeight;
        if (height <= 0 || ContentHeight <= 0) return Rectangle.Empty;
        int thumbHeight = Math.Clamp((int)((long)height * height / ContentHeight), Math.Min(20, height), height);
        int top = ScrollMax == 0 ? 0 : (int)((long)offset * (height - thumbHeight) / ScrollMax);
        return new(ClientSize.Width - ScrollWidth + 2, HeaderHeight + top + 1, Math.Max(2, ScrollWidth - 4), Math.Max(1, thumbHeight - 2));
    }
    private void ScrollTo(int value)
    {
        int next = ClampOffset(value);
        if (next == offset) return;
        ViewportChanged?.Invoke(this, EventArgs.Empty);
        offset = next;
        hoverId = null;
        tooltip.SetToolTip(this, "");
        Invalidate();
    }
    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        ViewportChanged?.Invoke(this, EventArgs.Empty);
        bool wasAtBottom = offset > 0 && offset == previousScrollMax;
        offset = wasAtBottom ? ScrollMax : ClampOffset(offset);
        previousScrollMax = ScrollMax;
        Invalidate();
    }
    protected override void OnMouseWheel(MouseEventArgs e)
    {
        base.OnMouseWheel(e);
        wheelRemainder += e.Delta;
        int steps = wheelRemainder / SystemInformation.MouseWheelScrollDelta;
        wheelRemainder %= SystemInformation.MouseWheelScrollDelta;
        int lines = SystemInformation.MouseWheelScrollLines;
        if (steps != 0 && lines != 0)
            ScrollTo(offset - steps * (lines < 0 ? VisibleCount * RowHeight : lines * RowHeight));
    }
    protected override void OnMouseDown(MouseEventArgs e)
    {
        scrollGesture = false;
        if (e.Y < HeaderHeight) return;
        if (e.Button == MouseButtons.Left && ScrollVisible && e.X >= ClientSize.Width - ScrollWidth)
        {
            scrollGesture = true;
            var thumb = ScrollThumb();
            if (thumb.Contains(e.Location))
            {
                dragging = true; dragStartY = e.Y; dragStartOffset = offset; Capture = true;
            }
            else ScrollTo(offset + (e.Y < thumb.Top ? -VisibleCount * RowHeight : VisibleCount * RowHeight));
            return;
        }
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left) return;
        Focus();
        var hit = HitTest(e.Location);
        if(hit.Row is {Header:false} && hit.Column!=0)
        {
            if(e.Clicks==1 && SelectedRow?.Id==hit.Row.Id)ClearSelection();
            else SelectIndex(rows.IndexOf(hit.Row));
        }
        else if(hit.Row==null && e.Y>=HeaderHeight)ClearSelection();
    }
    protected override void OnMouseClick(MouseEventArgs e)
    {
        if (scrollGesture) return;
        int column = HeaderAt(e.Location);
        if (column >= 0 && e.Button == MouseButtons.Left)
        {
            Sort = Sort.Click(column);
            SortRows();
            offset = 0;
            ViewportChanged?.Invoke(this, EventArgs.Empty);
            SortChanged?.Invoke(Sort);
            Invalidate();
            return;
        }
        base.OnMouseClick(e);
    }
    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        Cursor = HeaderAt(e.Location) >= 0 || HitTest(e.Location).Row?.Header==true ? Cursors.Hand : Cursors.Default;
        if (dragging)
        {
            int travel = ViewportHeight - ScrollThumb().Height - 2;
            if (travel > 0) ScrollTo(dragStartOffset + (int)((long)(e.Y - dragStartY) * ScrollMax / travel));
            return;
        }
        bool nextOver = ScrollVisible && e.X >= ClientSize.Width - ScrollWidth;
        if (overScroll != nextOver) { overScroll = nextOver; Invalidate(); }
        var row = HitTest(e.Location).Row;
        if (row?.Id != hoverId)
        {
            hoverId = row?.Id;
            tooltip.SetToolTip(this, row?.ToolTipText ?? "");
        }
    }
    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        overScroll = false; hoverId = null; tooltip.SetToolTip(this, ""); Invalidate();
    }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        dragging = false; Capture = false; Invalidate(); base.OnMouseUp(e);
        if (e.Button == MouseButtons.Right && HitTest(e.Location).Row is { } row)
            RowMenuRequested?.Invoke(row.Id, e.Location);
    }
    protected override void OnMouseCaptureChanged(EventArgs e)
    {
        if (!Capture) { dragging = false; Invalidate(); }
        base.OnMouseCaptureChanged(e);
    }
    protected override bool IsInputKey(Keys keyData) =>
        (keyData & Keys.KeyCode) is Keys.Up or Keys.Down or Keys.Home or Keys.End or Keys.PageUp or Keys.PageDown || base.IsInputKey(keyData);
    protected override void OnKeyDown(KeyEventArgs e)
    {
        if(e.KeyCode==Keys.Escape){ClearSelection();e.Handled=true;return;}
        int page = VisibleCount;
        int target = e.KeyCode switch
        {
            Keys.Up => selectedIndex < 0 ? 0 : selectedIndex - 1,
            Keys.Down => selectedIndex + 1,
            Keys.Home => 0, Keys.End => rows.Count - 1,
            Keys.PageUp => selectedIndex - page, Keys.PageDown => selectedIndex + page,
            _ => int.MinValue
        };
        if (target != int.MinValue && rows.Count > 0)
        {
            SelectIndex(Math.Clamp(target, 0, rows.Count - 1)); e.Handled = true; e.SuppressKeyPress = true;
        }
        base.OnKeyDown(e);
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing) { tooltip.Dispose(); normalBold.Dispose(); heading.Dispose(); }
        base.Dispose(disposing);
    }
}
