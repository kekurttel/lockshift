// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Example.Billing;

public class AuthToken
{
    public SigningCredentials CreateTokenCredentials()
    {
        var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa);
        return new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
    }

    public SigningCredentials CreateSamlCredentials()
    {
        // SAML assertion signing reference (U10 token lane).
        var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa);
        return new SigningCredentials(key, "RS256");
    }
}
