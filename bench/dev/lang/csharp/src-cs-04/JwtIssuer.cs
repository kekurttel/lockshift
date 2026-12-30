using Microsoft.IdentityModel.Tokens;

public class JwtIssuer
{
    public SigningCredentials Build(SecurityKey key)
    {
        return new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
    }
}
