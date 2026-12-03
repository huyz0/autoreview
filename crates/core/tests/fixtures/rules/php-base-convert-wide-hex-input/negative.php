<?php

function encodeReportId(string $data): array {
    return [
        base_convert('0775', 8, 10),
        base_convert(substr(hash('sha256', $data), 0, 7), 16, 36),
        base_convert(bin2hex(random_bytes(7)), 16, 36),
        base_convert(hash('crc32b', $data), 16, 36),
    ];
}
