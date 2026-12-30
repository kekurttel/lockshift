using System.Security.Cryptography;

public class CacheKey
{
    public byte[] ComputeEtag(byte[] content)
    {
        return MD5.HashData(content);
    }
}
