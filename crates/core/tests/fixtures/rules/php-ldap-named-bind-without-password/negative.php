<?php

function readPublicDirectory($connection): bool {
    if (ldap_bind($connection, '', '')) {
        return true;
    }
    return false;
}

function authenticateDirectory($connection, string $validatedPassword): bool {
    if (ldap_bind($connection, 'cn=report,dc=example,dc=org', $validatedPassword)) {
        return true;
    }
    return false;
}
