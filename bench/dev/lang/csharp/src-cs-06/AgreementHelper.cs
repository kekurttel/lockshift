using System.Security.Cryptography;

public class AgreementHelper
{
    public byte[] Mix(ECDiffieHellmanPublicKey peer)
    {
        using var local = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        return local.DeriveKeyMaterial(peer);
    }
}
