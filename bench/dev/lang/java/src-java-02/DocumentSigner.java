package com.example.docs;

import java.security.PrivateKey;
import java.security.Signature;

public class DocumentSigner {
    public byte[] signContract(PrivateKey key, byte[] pdf) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(key);
        sig.update(pdf);
        return sig.sign();
    }
}
