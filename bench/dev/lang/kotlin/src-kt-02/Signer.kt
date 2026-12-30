package com.example.release

import java.security.PrivateKey
import java.security.Signature

fun signArtifact(privateKey: PrivateKey, artifact: ByteArray): ByteArray {
    val signer = Signature.getInstance("Ed25519")
    signer.initSign(privateKey)
    signer.update(artifact)
    return signer.sign()
}
