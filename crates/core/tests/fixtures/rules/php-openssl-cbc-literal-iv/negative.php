<?php

function encryptReport(string $data, string $key, string $nonce): string|false {
    $iv = random_bytes(16);
    $encrypted = openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
    openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, "$nonce");
    openssl_encrypt($data, 'aes-256-ctr', $key, OPENSSL_RAW_DATA, '0123456789abcdef');
    openssl_decrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, '0123456789abcdef');
    return $encrypted;
}
