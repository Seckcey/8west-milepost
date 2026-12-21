using System;
using System.IO;
using System.Reflection;
using EightWest.Agent;

internal static class ProviderChecks
{
    // RFC 8032 section 7.1, test 1 and test 2: published public keys and signatures.
    private const string EmptyKey =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    private const string EmptySignature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    private const string OneByteKey =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    private const string OneByteSignature = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    internal static void Vectors(IFronteraStopSignatureVerifier provider, IFronteraStopSignatureVerifier oracle,
        Action<bool, string> check)
    {
        var emptyKey = Decode(EmptyKey);
        var emptySignature = Decode(EmptySignature);
        var key = Decode(OneByteKey);
        var signature = Decode(OneByteSignature);
        var body = new byte[] { 0x72 };

        check(provider.VerifyEd25519(emptyKey, Array.Empty<byte>(), emptySignature), "RFC 8032 empty-message test 1");
        check(provider.VerifyEd25519(key, body, signature)
            && oracle.VerifyEd25519(key, body, signature), "RFC 8032 test 2 agrees with Go");

        var alteredBody = new byte[] { 0x73 };
        check(!provider.VerifyEd25519(key, alteredBody, signature)
            && !oracle.VerifyEd25519(key, alteredBody, signature), "changed RFC message rejected by both");

        var alteredSignature = (byte[])signature.Clone();
        alteredSignature[0] ^= 1;
        check(!provider.VerifyEd25519(key, body, alteredSignature)
            && !oracle.VerifyEd25519(key, body, alteredSignature), "changed RFC signature rejected by both");
        alteredSignature = (byte[])signature.Clone();
        alteredSignature[63] = 0xff;
        check(!provider.VerifyEd25519(key, body, alteredSignature)
            && !oracle.VerifyEd25519(key, body, alteredSignature), "noncanonical signature scalar rejected by both");

        var invalidKey = new byte[32];
        for (int i = 0; i < invalidKey.Length; i++) invalidKey[i] = 0xff;
        check(!provider.VerifyEd25519(invalidKey, body, signature), "malformed public key rejected");
        check(!provider.VerifyEd25519(new byte[32], body, signature), "small-order public key rejected");
        check(!provider.VerifyEd25519(new byte[31], body, signature), "short public key rejected");
        check(!provider.VerifyEd25519(key, body, new byte[65]), "long signature rejected");
        check(!provider.VerifyEd25519(key, new byte[FronteraStopEvidence.MaxEnvelopeBytes + 1], signature),
            "oversized message rejected");
        check(!provider.VerifyEd25519(null, body, signature) && !provider.VerifyEd25519(key, null, signature)
            && !provider.VerifyEd25519(key, body, null), "missing inputs rejected");
    }

    internal static bool TryRunRejection(string[] args, Action<bool, string> check)
    {
        if ((args.Length == 2 || args.Length == 3) && args[0] == "--reject-provider")
        {
            if (args.Length == 3) Assembly.LoadFile(Path.GetFullPath(args[2]));
            check(FronteraStopSignatureVerifier.LoadForOfflineTest(Path.GetFullPath(args[1])) == null,
                "rejected provider " + args[1]);
            return true;
        }

        if (args.Length == 3 && args[0] == "--reject-late-conflict")
        {
            var provider = FronteraStopSignatureVerifier.LoadForOfflineTest(Path.GetFullPath(args[1]));
            check(provider != null && provider.VerifyEd25519(Decode(EmptyKey), Array.Empty<byte>(), Decode(EmptySignature)),
                "provider works before conflicting copy loads");
            Assembly.LoadFile(Path.GetFullPath(args[2]));
            check(!provider.VerifyEd25519(Decode(EmptyKey), Array.Empty<byte>(), Decode(EmptySignature)),
                "proof unavailable after conflicting copy loads");
            return true;
        }

        return false;
    }

    private static byte[] Decode(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }
}
