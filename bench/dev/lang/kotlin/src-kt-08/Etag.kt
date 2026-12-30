package com.example.http

import java.security.MessageDigest

fun contentHash(body: ByteArray): String =
    MessageDigest.getInstance("MD5").digest(body).joinToString("") { "%02x".format(it) }
