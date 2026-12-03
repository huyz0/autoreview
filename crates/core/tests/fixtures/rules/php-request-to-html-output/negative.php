<?php

function render_label() {
    $label = $_GET['label'];
    echo '<p>' . htmlspecialchars($label) . '</p>';
    print('<p>' . htmlentities($_POST['description']) . '</p>');
    echo '<p>Ready</p>';
    print('<p>Complete</p>');
}
