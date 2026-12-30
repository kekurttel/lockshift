package com.example.compat

import java.security.KeyPair
import java.security.KeyPairGenerator

fun createDsaKey(): KeyPair {
    val kpg = KeyPairGenerator.getInstance("DSA")
    kpg.initialize(2048)
    return kpg.generateKeyPair()
}
