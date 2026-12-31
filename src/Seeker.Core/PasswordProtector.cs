using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Seeker.Core;

// Versioned, authenticated format for explicit portable exports.
public sealed class PasswordProtector : ISecretProtector, IDisposable
{
    private static readonly byte[] Magic = "SKP1"u8.ToArray();
    private const int SaltSize = 16, NonceSize = 12, TagSize = 16;
    private const int HeaderSize = 4 + SaltSize + NonceSize;
    private const int Overhead = HeaderSize + TagSize;
    private const int Iterations = 600_000, MaxPayload = 16_000_000;
    private readonly char[] password;
    private bool disposed;

    public PasswordProtector(ReadOnlySpan<char> password)
    {
        if (password.Length is < 12 or > 256)
            throw new ArgumentException("Password must contain 12 to 256 characters.", nameof(password));
        this.password = password.ToArray();
    }

    public byte[] Protect(byte[] plaintext)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (plaintext.Length > MaxPayload - Overhead) throw new ArgumentOutOfRangeException(nameof(plaintext));
        var result = new byte[Overhead + plaintext.Length];
        Magic.CopyTo(result, 0);
        var salt = result.AsSpan(4, SaltSize);
        var nonce = result.AsSpan(4 + SaltSize, NonceSize);
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);
        var key = DeriveKey(salt);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, result.AsSpan(Overhead), result.AsSpan(HeaderSize, TagSize),
                result.AsSpan(0, HeaderSize));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public byte[] Unprotect(byte[] ciphertext)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (ciphertext.Length < Overhead || ciphertext.Length > MaxPayload || !ciphertext.AsSpan(0, 4).SequenceEqual(Magic))
            throw new CryptographicException("Invalid portable catalog.");
        var key = DeriveKey(ciphertext.AsSpan(4, SaltSize));
        var plaintext = new byte[ciphertext.Length - Overhead];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(ciphertext.AsSpan(4 + SaltSize, NonceSize), ciphertext.AsSpan(Overhead),
                ciphertext.AsSpan(HeaderSize, TagSize), plaintext, ciphertext.AsSpan(0, HeaderSize));
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Invalid password or damaged portable catalog.");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private byte[] DeriveKey(ReadOnlySpan<byte> salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password.AsSpan(), salt, Iterations, HashAlgorithmName.SHA256, 32);

    public void Dispose()
    {
        if (disposed) return;
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
        disposed = true;
    }
}
