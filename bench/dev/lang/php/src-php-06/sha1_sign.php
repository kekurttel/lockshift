<?php
function signOld(string $data, $key): string {
    openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA1);
    return $sig;
}
