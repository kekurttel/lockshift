using System.Security.Cryptography;

public class LegacyTripleDes
{
    public TripleDES BuildCipher()
    {
        return TripleDES.Create();
    }
}
