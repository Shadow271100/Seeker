using System.Security.Cryptography;

namespace Seeker.Core;

public static class CoreIntegrity
{
    public static string Hash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    public static bool Verify(string path, string expected)
    {
        if (expected.Length != 64) return false;
        try
        {
            var hash = Convert.FromHexString(expected);
            return CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(Hash(path)));
        }
        catch (FormatException) { return false; }
    }
}
