<?php
// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
// Missing 4th algorithm argument in openssl_sign defaults to SHA-1 (PHP-SIG-SHA1-WEAK)!
function sign_report(string $payload, $privKey): string {
    $signature = '';
    openssl_sign($payload, $signature, $privKey);
    return $signature;
}

function seal_export(string $dek, $pubKey): string {
    $encrypted = '';
    openssl_public_encrypt($dek, $encrypted, $pubKey);
    return $encrypted;
}
