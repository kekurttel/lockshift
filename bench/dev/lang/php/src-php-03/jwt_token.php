<?php
use Firebase\JWT\JWT;

function makeToken(array $payload, string $privKey): string {
    return JWT::encode($payload, $privKey, 'RS256');
}
