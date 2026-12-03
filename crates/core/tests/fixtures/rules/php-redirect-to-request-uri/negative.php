<?php

header('Location: /reports');
header('X-Request-Uri: ' . $_SERVER['REQUEST_URI']);
header('Location: /reports' . $_SERVER['REQUEST_URI']);
