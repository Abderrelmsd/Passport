using System.Security.Cryptography;
using System.Text;

namespace Passport;

/// <summary>RFC 6238 TOTP (HMAC-SHA1, 30 s steps) and RFC 4648 base32.</summary>
public static class Totp
{
    public const int StepSeconds = 30;
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(20);

    public static long StepFor(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    public static string Compute(byte[] secret, long step, int digits = 6)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = HMACSHA1.HashData(secret, counter);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % (int)Math.Pow(10, digits)).ToString().PadLeft(digits, '0');
    }

    /// <summary>Accepts the current step ±<paramref name="window"/>, rejecting any step at or before <paramref name="lastUsedStep"/> (replay).</summary>
    public static bool TryVerify(byte[] secret, string code, DateTimeOffset now, long lastUsedStep, out long matchedStep, int window = 1, int digits = 6)
    {
        matchedStep = 0;
        if (code is null || code.Length != digits || !code.All(char.IsAsciiDigit)) return false;
        var current = StepFor(now);
        var matched = false;
        for (var s = current - window; s <= current + window; s++) // no early exit: constant work
        {
            if (s <= lastUsedStep) continue;
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Compute(secret, s, digits)), Encoding.ASCII.GetBytes(code)) && !matched)
            {
                matched = true; matchedStep = s;
            }
        }
        return matched;
    }

    public static string ProvisioningUri(string issuer, string account, byte[] secret)
        => string.IsNullOrEmpty(issuer)
            ? $"otpauth://totp/{Uri.EscapeDataString(account)}?secret={Base32Encode(secret)}&algorithm=SHA1&digits=6&period={StepSeconds}"
            : $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={Base32Encode(secret)}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits=6&period={StepSeconds}";

    public static string Base32Encode(byte[] data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b; bits += 8;
            while (bits >= 5) { sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    public static byte[] Base32Decode(string s)
    {
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var ch in s.TrimEnd('=').ToUpperInvariant())
        {
            var v = Alphabet.IndexOf(ch);
            if (v < 0) throw new FormatException("Invalid base32.");
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF)); bits -= 8; }
        }
        return [.. bytes];
    }
}

/// <summary>MFA requirement resolution: a principal override wins outright (true or false); otherwise any role requiring it; otherwise not required. There is no tenant-wide setting.</summary>
public static class MfaPolicy
{
    public static bool IsRequired(bool? principalOverride, IEnumerable<bool> roleRequirements)
        => principalOverride ?? roleRequirements.Any(r => r);
}
