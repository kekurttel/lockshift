package com.example.legacy;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class LegacyCipher {
    public byte[] encryptRow(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
