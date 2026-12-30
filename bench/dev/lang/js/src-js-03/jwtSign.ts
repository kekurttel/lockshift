import jwt from 'jsonwebtoken';

export function signAuthCookie(privateKey: string, userId: string): string {
  return jwt.sign({ sub: userId }, privateKey, {
    algorithm: 'RS256',
    expiresIn: '1h',
  });
}
