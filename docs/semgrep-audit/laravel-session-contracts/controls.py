"""Laravel application session settings with explicitly identified deployment contexts."""

BASE = (
    "'driver' => 'database'",
    "'cookie' => 'catalog_session'",
    "'path' => '/'",
    "'domain' => null",
    "'secure' => true",
    "'http_only' => true",
    "'same_site' => 'lax'",
    "'lifetime' => 20",
    "'expire_on_close' => false",
)

LARAVEL = {"require": {"laravel/framework": "^12.0", "symfony/http-foundation": "7.3.*"}}
OTHER = {"require": {"symfony/http-foundation": "^7.2"}}
DEV_ONLY = {"require-dev": {"laravel/framework": "^12.0"}}

PRODUCTION = {"selected": "production", "transport": "https",
              "require_secure": True, "required_same_site": "lax",
              "host_only": True, "max_persistent_cookie_minutes": 30}
LOCAL = {"selected": "local", "transport": "http", "require_secure": False}
CROSS_SITE = {"selected": "production", "transport": "https",
              "require_secure": True, "required_same_site": "none"}
SHARED = {"selected": "production", "transport": "https",
          "require_secure": True, "host_only": False,
          "known_cookie_domain": "example.invalid"}


def php_pairs(entries, suffix=()):
    return "<?php\nreturn [\n" + "".join(f"    {value},\n" for value in (*entries, *suffix)) + "];\n"


def settings(overrides=None, remove=(), suffix=()):
    overrides = overrides or {}
    pairs = []
    for item in BASE:
        name = item.split("'", 2)[1]
        if name not in remove:
            pairs.append(f"'{name}' => {overrides[name]}" if name in overrides else item)
    return php_pairs(pairs, suffix)


def project(source, policy=None, *, manifest=LARAVEL, path="config/session.php"):
    return {"php": source, "policy": policy, "manifest": manifest, "path": path}


CONTROLS = {
    "stock": project(settings({
        "driver": "env('SESSION_DRIVER', 'database')",
        "cookie": "env('SESSION_COOKIE', 'catalog_session')",
        "domain": "env('SESSION_DOMAIN')",
        "secure": "env('SESSION_SECURE_COOKIE')",
        "http_only": "env('SESSION_HTTP_ONLY', true)",
        "same_site": "env('SESSION_SAME_SITE', 'lax')",
        "lifetime": "(int) env('SESSION_LIFETIME', 120)",
        "expire_on_close": "env('SESSION_EXPIRE_ON_CLOSE', false)",
    })),
    "production-clean": project(settings(), PRODUCTION),
    "http-only-false": project(settings({"http_only": "false"}), PRODUCTION),
    "http-only-omitted": project(settings(remove=("http_only",)), PRODUCTION),
    "environment-unknown": project(settings({
        "secure": "env('SESSION_SECURE_COOKIE', false)",
        "http_only": "env('SESSION_HTTP_ONLY', false)",
        "same_site": "env('SESSION_SAME_SITE', 'lax')",
        "domain": "env('SESSION_DOMAIN')",
        "lifetime": "(int) env('SESSION_LIFETIME', 45)",
    }), PRODUCTION),
    "production-secure-false": project(settings({"secure": "false"}), PRODUCTION),
    "production-secure-null": project(settings({"secure": "null"}), PRODUCTION),
    "local-http": project(settings({"secure": "false"}), LOCAL),
    "cross-site-insecure": project(settings({"secure": "false", "same_site": "'none'"}), CROSS_SITE),
    "cross-site-secure": project(settings({"same_site": "'None'"}), CROSS_SITE),
    "cross-site-lax": project(settings(), CROSS_SITE),
    "same-site-invalid": project(settings({"same_site": "'disabled'"}), PRODUCTION),
    "same-site-omitted": project(settings(remove=("same_site",)), PRODUCTION),
    "shared-domain": project(settings({"domain": "'example.invalid'"}), SHARED),
    "unexpected-shared-domain": project(settings({"domain": "'example.invalid'"}), PRODUCTION),
    "lifetime-boundary": project(settings({"lifetime": "30"}), PRODUCTION),
    "lifetime-excess": project(settings({"lifetime": "40"}), PRODUCTION),
    "close-with-server-ttl": project(settings({"lifetime": "40", "expire_on_close": "true"}), PRODUCTION),
    "lifetime-unconfigured": project(settings({"lifetime": "120"})),
    "later-literal-false": project(settings(suffix=("'http_only' => false",)), PRODUCTION),
    "later-literal-true": project(settings({"http_only": "false"}, suffix=("'http_only' => true",)), PRODUCTION),
    "later-known-spread": project(settings({"http_only": "false"}, suffix=("...['lifetime' => 20]",)), PRODUCTION),
    "later-known-safe-spread": project(settings({"http_only": "false"}, suffix=("...['http_only' => true]",)), PRODUCTION),
    "later-known-unsafe-spread": project(settings(suffix=("...['http_only' => false]",)), PRODUCTION),
    "later-dynamic-spread": project(settings({"http_only": "false"}, suffix=("...env('SESSION_OVERRIDES', [])",)), PRODUCTION),
    "later-computed-key": project(settings(suffix=("'http_' . 'only' => false",)), PRODUCTION),
    "wrong-manifest": project(settings({"http_only": "false"}), PRODUCTION, manifest=OTHER),
    "development-dependency": project(settings({"http_only": "false"}), manifest=DEV_ONLY),
    "wrong-path": project(settings({"http_only": "false"}), PRODUCTION, path="fixtures/session.php"),
}
