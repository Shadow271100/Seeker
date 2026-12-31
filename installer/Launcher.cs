using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows.Forms;

internal static class Launcher
{
    private static string Quote(string value)
    {
        var result = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in value)
        {
            if (c == '\\') { slashes++; continue; }
            if (c == '"') { result.Append('\\', slashes * 2 + 1); result.Append(c); }
            else { result.Append('\\', slashes); result.Append(c); }
            slashes = 0;
        }
        result.Append('\\', slashes * 2);
        return result.Append('"').ToString();
    }

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            string root = AppDomain.CurrentDomain.BaseDirectory;
            var start = new ProcessStartInfo(Path.Combine(root, "app", "Seeker.Desktop.exe"));
            start.WorkingDirectory = root;
            start.UseShellExecute = true;
            start.Arguments = string.Join(" ", Array.ConvertAll(args, Quote));
            if (File.Exists(Path.Combine(root, "admin.flag"))) start.Verb = "runas";
            Process.Start(start);
            return 0;
        }
        catch (System.ComponentModel.Win32Exception e) { if (e.NativeErrorCode != 1223) MessageBox.Show(e.Message, "Seeker"); return 1; }
        catch (Exception e) { MessageBox.Show(e.Message, "Seeker", MessageBoxButtons.OK, MessageBoxIcon.Error); return 1; }
    }
}
