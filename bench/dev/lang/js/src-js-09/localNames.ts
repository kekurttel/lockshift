export class RSA {
  public readonly description: string;
  constructor(des: string) {
    this.description = des;
  }
}

export const BLOCKED_ALGOS = ['RSA-1024', 'MD5', 'SHA-1', 'RC4'];
