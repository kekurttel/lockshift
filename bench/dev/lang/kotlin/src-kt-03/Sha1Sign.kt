package com.example.legacy

import java.security.PrivateKey
import java.security.Signature

fun signLegacyToken(key: PrivateKey, data: ByteArray): ByteArray {
    val s = Signature.getInstance("SHA1withRSA")
    s.initSign(key)
    s.update(data)
    return s.sign()
}
