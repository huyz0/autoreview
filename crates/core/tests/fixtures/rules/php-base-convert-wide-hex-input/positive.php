<?php

function reportId(string $data): string {
    return base_convert(hash('sha256', $data), 16, 36);
}
