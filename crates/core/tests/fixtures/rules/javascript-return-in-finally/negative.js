function load() { try { return read(); } finally { function nested() { return fallback(); } cleanup(); } }
