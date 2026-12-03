<?php

function acceptConnection($connection): bool {
    if (ldap_bind($connection, 'cn=report,dc=example,dc=org', '')) {
        return true;
    }
    return false;
}
