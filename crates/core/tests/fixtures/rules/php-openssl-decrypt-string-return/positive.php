<?php
declare(strict_types=1);

function decryptReport(string $ciphertext, string $key, string $iv): string {
    return openssl_decrypt($ciphertext, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
}
