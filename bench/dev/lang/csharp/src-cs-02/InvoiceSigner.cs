using System.Security.Cryptography;

public class InvoiceSigner
{
    public byte[] SignInvoice(byte[] pdfBytes)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.SignData(pdfBytes, HashAlgorithmName.SHA256);
    }
}
