<?php
function encryptLegacy(string $plain, string $key, string $iv): string {
    return openssl_encrypt($plain, 'des-ede3-cbc', $key, 0, $iv);
}
