<?php
function signInvoice(string $pdf, $privateKey): string {
    openssl_sign($pdf, $signature, $privateKey, OPENSSL_ALGO_SHA256);
    return $signature;
}
