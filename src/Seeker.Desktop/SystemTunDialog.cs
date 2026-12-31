using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;
using Seeker.Core;

namespace Seeker.Desktop;

internal static class SystemTunSettingsStore
{
    private const string Key = @"Software\Seeker\Desktop";
    internal static SystemTunSettings? Load()
    {
        using var key = Registry.CurrentUser.OpenSubKey(Key);
        if (key?.GetValue("SystemTunEnabled") is int enabled && enabled == 0) return null;
        return LoadRemembered();
    }

    internal static SystemTunSettings? LoadRemembered()
    {
        using var key = Registry.CurrentUser.OpenSubKey(Key);
        if (key?.GetValue("SystemTun") is not byte[] data) return null;
        var plain = new WindowsUserProtector().Unprotect(data);
        try { return (JsonSerializer.Deserialize<SystemTunSettings>(plain) ?? throw new FormatException()) with { Stack="mixed" }; }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal static void Save(SystemTunSettings? settings, bool enabled = true)
    {
        using var key = Registry.CurrentUser.CreateSubKey(Key);
        if (settings is null) { key.SetValue("SystemTunEnabled", 0, RegistryValueKind.DWord); return; }
        var plain = JsonSerializer.SerializeToUtf8Bytes(settings);
        try
        {
            key.SetValue("SystemTun", new WindowsUserProtector().Protect(plain), RegistryValueKind.Binary);
            key.SetValue("SystemTunEnabled", enabled ? 1 : 0, RegistryValueKind.DWord);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}
