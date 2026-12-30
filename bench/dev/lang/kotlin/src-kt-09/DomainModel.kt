package com.example.crm

data class RSA(val id: String, val designNote: String)

fun render(item: RSA): String = "${item.id}: ${item.designNote}"
