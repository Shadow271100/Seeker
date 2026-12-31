using System.Text.Json;
using Microsoft.Win32;

namespace Seeker.Core;

// Store Seeker's own preferences beside the installed application.
public static class PortableRegistry
{
    public static string Root
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            if (dir.Name.Equals("recovery", StringComparison.OrdinalIgnoreCase) && dir.Parent?.Name.Equals("app", StringComparison.OrdinalIgnoreCase) == true)
                dir = dir.Parent;
            return dir.Name.Equals("app", StringComparison.OrdinalIgnoreCase) ? dir.Parent!.FullName : dir.FullName;
        }
    }
    public static string DataDirectory => Path.Combine(Root, "data");
    public static string TempDirectory => Path.Combine(Root, "temp");
    private static readonly object Gate = new();
    private sealed class ProcessLease : IDisposable
    {
        private readonly Mutex mutex;
        internal ProcessLease()
        {
            string digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(Root.ToUpperInvariant())));
            mutex = new Mutex(false, @"Local\Seeker.Preferences." + digest);
            try { mutex.WaitOne(); } catch (AbandonedMutexException) { }
        }
        public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); }
    }
    private sealed record Entry(string Type, string Data);
    private static string FilePath => Path.Combine(DataDirectory, "preferences.json");
    private static Dictionary<string, Entry> Read() => File.Exists(FilePath)
        ? JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(FilePath)) ?? new()
        : new();
    private static bool Own(string path) => path.Equals(@"Software\Seeker", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(@"Software\Seeker\", StringComparison.OrdinalIgnoreCase);
    private static string Strip(string path) => path.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase)
        ? path[@"HKEY_CURRENT_USER\".Length..] : path;
    public static UserHive CurrentUser { get; } = new();
    public sealed class UserHive
    {
        public Key OpenSubKey(string path) => new(path);
        public Key CreateSubKey(string path) => new(path);
    }
    public sealed class Key(string path) : IDisposable
    {
        public object? GetValue(string name) => PortableRegistry.GetValue(path, name, null);
        public void SetValue(string name, object value, RegistryValueKind kind = RegistryValueKind.Unknown) => PortableRegistry.SetValue(path, name, value, kind);
        public void DeleteValue(string name, bool throwOnMissingValue) => Delete(path, name, throwOnMissingValue);
        public void Dispose() { }
    }
    private static string Id(string path, string name) => Strip(path).ToUpperInvariant() + "|" + name.ToUpperInvariant();
    public static object? GetValue(string path, string name, object? fallback)
    {
        path = Strip(path);
        if (!Own(path)) return Registry.GetValue(@"HKEY_CURRENT_USER\" + path, name, fallback);
        lock (Gate)
        {
            using var lease = new ProcessLease();
            if (!Read().TryGetValue(Id(path, name), out var e)) return fallback;
            return e.Type switch {
                "int" => int.Parse(e.Data, System.Globalization.CultureInfo.InvariantCulture),
                "binary" => Convert.FromBase64String(e.Data),
                "strings" => JsonSerializer.Deserialize<string[]>(e.Data),
                _ => e.Data };
        }
    }
    public static void SetValue(string path, string name, object value, RegistryValueKind kind = RegistryValueKind.Unknown)
    {
        path = Strip(path);
        if (!Own(path)) { Registry.SetValue(@"HKEY_CURRENT_USER\" + path, name, value, kind == RegistryValueKind.Unknown ? RegistryValueKind.String : kind); return; }
        lock (Gate)
        {
            using var lease = new ProcessLease();
            var data = Read();
            data[Id(path, name)] = value switch {
                int n => new("int", n.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                byte[] b => new("binary", Convert.ToBase64String(b)),
                string[] s => new("strings", JsonSerializer.Serialize(s)),
                _ => new("string", value.ToString() ?? "") };
            Save(data);
        }
    }
    public static void DeleteValue(string path,string name)=>Delete(path,name,false);

    private static void Delete(string path, string name, bool required)
    {
        path = Strip(path);
        if (!Own(path)) { using var key = Registry.CurrentUser.OpenSubKey(path, true); key?.DeleteValue(name, required); return; }
        lock (Gate) { using var lease = new ProcessLease(); var data = Read(); if (data.Remove(Id(path, name))) Save(data); else if (required) throw new ArgumentException("Value missing"); }
    }
    private static void Save(Dictionary<string, Entry> data)
    {
        Directory.CreateDirectory(DataDirectory);
        string temporary = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { File.WriteAllText(temporary, JsonSerializer.Serialize(data)); File.Move(temporary, FilePath, true); }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
