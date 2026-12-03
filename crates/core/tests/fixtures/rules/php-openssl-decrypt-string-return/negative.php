<?php
declare(strict_types=1);

function decryptReport(string $ciphertext, string $key, string $iv): string|false {
    return openssl_decrypt($ciphertext, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
}

function requireReport(string $ciphertext, string $key, string $iv): string {
    $plaintext = openssl_decrypt($ciphertext, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
    if ($plaintext === false) {
        throw new RuntimeException('Could not decrypt report');
    }
    return $plaintext;
}
