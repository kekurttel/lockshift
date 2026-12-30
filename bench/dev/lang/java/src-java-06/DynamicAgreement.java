package com.example.core;

import javax.crypto.KeyAgreement;
import java.security.PrivateKey;
import java.security.PublicKey;

public class DynamicAgreement {
    public byte[] agree(String alg, PrivateKey sk, PublicKey pk) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance(alg);
        ka.init(sk);
        ka.doPhase(pk, true);
        return ka.generateSecret();
    }
}
