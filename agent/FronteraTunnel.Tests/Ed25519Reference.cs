using System;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using EightWest.Agent;

// Checks Ed25519 signatures slowly and plainly, as RFC 8032 describes it. Only for these tests, so that they can read what
// Frontera's own relay has signed. The Agent uses the reviewed library for this.
internal sealed class Ed25519Reference : IFronteraStopSignatureVerifier
{
    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger Root = BigInteger.ModPow(2, (P - 1) / 4, P);
    private static readonly BigInteger[] Base = Point(Enumerable.Repeat((byte)0x66, 32).Select((b, at) => at == 0 ? (byte)0x58 : b).ToArray());

    private static BigInteger Mod(BigInteger value) { var rest = value % P; return rest.Sign < 0 ? rest + P : rest; }
    private static BigInteger Inverse(BigInteger value) => BigInteger.ModPow(Mod(value), P - 2, P);
    private static BigInteger Number(byte[] littleEndian) => new BigInteger(littleEndian.Concat(new byte[1]).ToArray());

    // Both coordinates, or null when these bytes are no point.
    private static BigInteger[] Point(byte[] encoded)
    {
        var bytes = (byte[])encoded.Clone();
        var odd = bytes[31] >> 7 != 0;
        bytes[31] &= 0x7f;
        var y = Number(bytes);
        if (y >= P) return null;
        var square = Mod((y * y - 1) * Inverse(D * y * y + 1));
        var x = BigInteger.ModPow(square, (P + 3) / 8, P);
        if (Mod(x * x - square) != 0) x = Mod(x * Root);
        if (Mod(x * x - square) != 0 || (x.IsZero && odd)) return null;
        return new[] { x.IsEven == odd ? Mod(-x) : x, y };
    }

    private static BigInteger[] Add(BigInteger[] a, BigInteger[] b)
    {
        var product = Mod(D * a[0] * b[0] * a[1] * b[1]);
        return new[] { Mod((a[0] * b[1] + b[0] * a[1]) * Inverse(1 + product)), Mod((a[1] * b[1] + a[0] * b[0]) * Inverse(1 - product)) };
    }

    private static BigInteger[] Times(BigInteger count, BigInteger[] point)
    {
        var sum = new[] { BigInteger.Zero, BigInteger.One };
        for (; !count.IsZero; count >>= 1, point = Add(point, point)) if (!count.IsEven) sum = Add(sum, point);
        return sum;
    }

    public bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature)
    {
        if (publicKey?.Length != 32 || signature?.Length != 64) return false;
        byte[] first = signature.Take(32).ToArray(), second = signature.Skip(32).ToArray();
        BigInteger[] key = Point(publicKey), r = Point(first);
        var s = Number(second);
        if (key == null || r == null || s >= L) return false;
        byte[] hash;
        using (var sha = SHA512.Create()) hash = sha.ComputeHash(first.Concat(publicKey).Concat(body).ToArray());
        return Times(s, Base).SequenceEqual(Add(r, Times(Number(hash) % L, key)));
    }

    // Section 7.1, test 2.
    internal bool SelfTest()
    {
        FronteraTunnelProof.TryHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", 32, out var key);
        FronteraTunnelProof.TryHex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", 64, out var signature);
        return VerifyEd25519(key, new byte[] { 0x72 }, signature) && !VerifyEd25519(key, new byte[] { 0x73 }, signature);
    }
}
