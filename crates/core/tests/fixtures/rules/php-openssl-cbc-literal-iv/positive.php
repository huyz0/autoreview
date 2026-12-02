<?php

function encryptReport(string $data, string $key): string|false {
    return openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, '0123456789abcdef');
}
