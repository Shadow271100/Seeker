namespace Seeker.Core;

public sealed record UserProxySettings(uint Flags, string? Server, string? Bypass, string? AutoConfigUrl);

public interface IUserProxySettingsStore
{
    UserProxySettings Read();
    void Write(UserProxySettings settings);
}

// Restore only settings still owned by this connection. Other applications may change them.
public sealed class ProxySettingsLease
{
    private readonly IUserProxySettingsStore store;
    public UserProxySettings Original { get; }
    public UserProxySettings Owned { get; }

    private ProxySettingsLease(IUserProxySettingsStore store, UserProxySettings original, UserProxySettings owned)
    { this.store = store; Original = original; Owned = owned; }

    public static UserProxySettings ForPort(UserProxySettings original, int port)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        return original with { Flags = 3, Server = $"http=127.0.0.1:{port};https=127.0.0.1:{port}",
            Bypass = "localhost;127.*;[::1]" };
    }

    public static ProxySettingsLease Acquire(IUserProxySettingsStore store, int port,
        UserProxySettings? expected = null)
    {
        var original = store.Read();
        if (expected is not null && original != expected)
            throw new IOException("Windows proxy settings changed before activation.");
        var owned = ForPort(original, port);
        store.Write(owned);
        return new(store, original, owned);
    }

    public static bool RestoreIfOwned(IUserProxySettingsStore store, UserProxySettings original, UserProxySettings owned)
    {
        if (store.Read() != owned) return false;
        store.Write(original);
        return true;
    }

    public bool Restore() => RestoreIfOwned(store, Original, Owned);
}
