import { createECDH } from 'node:crypto';

export function deriveShared(curveName: string, peerKey: Buffer): Buffer {
  const ecdh = createECDH(curveName);
  ecdh.generateKeys();
  return ecdh.computeSecret(peerKey);
}
