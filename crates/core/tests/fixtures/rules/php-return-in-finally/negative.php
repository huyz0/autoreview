<?php function load() { try { return read(); } finally { $run = function() { return fallback(); }; cleanup(); } }
