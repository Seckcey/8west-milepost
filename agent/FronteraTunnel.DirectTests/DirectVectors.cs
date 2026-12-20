// Standalone, offline test. Link the existing StopProof GoSignatureVerifier and
// its contract sources. No application, service, production provider or network.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Frontera.StopProof.Tests;
using D = EightWest.Agent.FronteraDirectContract;

internal static class DirectVectors
{
    private static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidDataException(name);
    }

    private static byte[] Hex(string s)
    {
        Check(s.Length % 2 == 0, "hex");
        return Enumerable.Range(0, s.Length / 2).Select(i => Convert.ToByte(s.Substring(2 * i, 2), 16)).ToArray();
    }

    public static int Main(string[] args)
    {
        try
        {
            Check(args.Length == 2, "expected vector path and synthetic verifier");
            var verifier = new GoSignatureVerifier(args[1]);
            var keys = new Dictionary<D.Sender, byte[]>();
            var wires = new Dictionary<string, byte[]>();
            var covered = new HashSet<D.Op>();
            var digest = Enumerable.Repeat((byte)0x31, 32).ToArray();
            var kx = Enumerable.Repeat((byte)0x42, 32).ToArray();
            bool Verify(D.Sender role, byte[] text, byte[] signature) =>
                verifier.VerifyEd25519(keys[role], text, signature);
            int rejected = 0, verdicts = 0, nonces = 0;
            foreach (string line in File.ReadLines(args[0]))
            {
                if (line.Length == 0 || line.StartsWith("#")) continue;
                var row = line.Split(' ');
                string kind = row[0], name = row[1];
                if (kind == "verdict")
                {
                    Check(row.Length == 8 && D.Confirmed(digest, wires[row[6]], wires[row[7]],
                        long.Parse(row[4]), long.Parse(row[3]), row[5] == "1", Verify) == (row[2] == "1"), name);
                    verdicts++;
                    continue;
                }
                Check(row.Length == 4, name);
                var role = (D.Sender)byte.Parse(row[2]);
                var b = Hex(row[3]);
                if (kind == "pub") keys.Add(role, b);
                else if (kind == "kdf1" || kind == "kdf2")
                {
                    var key = D.DeriveKey(kx, digest, role, (byte)(kind[3] - '0'));
                    Check(key != null && key.SequenceEqual(b), name);
                }
                else if (kind == "nonce")
                {
                    var wire = wires[name];
                    var aad = D.PieceContext(D.Decode(wire, role), out var nonce);
                    Check(aad != null && aad.SequenceEqual(wire.Take(182)) && nonce.SequenceEqual(b), name);
                    nonces++;
                }
                else if (kind == "bad")
                {
                    Check(D.Decode(b, role) == null, name);
                    rejected++;
                }
                else
                {
                    Check(kind == "ok" || kind == "signed", name);
                    var r = D.Decode(b, role);
                    Check(r != null && D.Encode(r).SequenceEqual(b), name);
                    if (kind == "signed")
                    {
                        var text = D.SigningBytes(r);
                        Check(text.SequenceEqual(b.Take(b.Length - 64)) && Verify(role, text, r.Signature), name);
                    }
                    if (r.Code == D.Op.Ack)
                    {
                        var text = Encoding.ASCII.GetBytes("frontera-console-viewer-v2").Concat(digest).Concat(r.Proof.Take(45));
                        Check(Verify(D.Sender.Viewer, text.ToArray(), r.Proof.Skip(45).ToArray()), name);
                    }
                    wires.Add(name, b);
                    covered.Add(r.Code);
                    r.Digest = null;
                    Check(D.Encode(r) == null, name);
                }
            }
            Check(covered.Count == 28 && rejected >= 108 && verdicts >= 16 && nonces >= 4, "incomplete coverage");
            var barrier = wires["barrier"];
            var clear = wires["clear"];
            Check(D.Cleared(barrier, clear, Verify) && !D.Cleared(wires["empty_barrier"], clear, Verify), "clear debt");
            foreach (int i in new[] { 6, 38, 42, 46, 53, 78 })
            {
                var other = (byte[])barrier.Clone();
                other[i] ^= 1;
                Check(!D.Cleared(other, clear, Verify), "different barrier");
            }
            Check(D.DecodeScoped(clear, D.Sender.Viewer, D.Lane.Control, digest, 5, 7, 9) == null, "wrong lane");
            Check(D.DeriveKey(kx, digest, D.Sender.Viewer, 2) == null, "reverse picture key");
            Console.WriteLine($"{wires.Count} round trips, {rejected} rejections, {verdicts} verdicts, {nonces} nonces");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
