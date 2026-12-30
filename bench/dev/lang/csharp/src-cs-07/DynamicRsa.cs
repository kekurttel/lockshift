using System.Security.Cryptography;

public class DynamicRsa
{
    public RSA Make(int keyBits)
    {
        return RSA.Create(keyBits);
    }
}
