"""Source-only Android workload and Network Security Config controls."""

from textwrap import dedent


PRIMARY = "7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y="
BACKUP = "fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE="
RESOURCE = "src/main/res/xml/network_security_config.xml"
MANIFEST = "src/main/AndroidManifest.xml"
SDK = "build.gradle.kts"


def lines(text):
    return dedent(text).strip() + "\n"


def module(name):
    return f"cases/{name}/app"


def config_path(name, resource=RESOURCE):
    return f"{module(name)}/{resource}"


def gradle(floor=28):
    return lines(f'''
        plugins {{
            id("com.android.application") version "8.8.0"
        }}
        android {{
            namespace = "com.example.pinpolicy"
            compileSdk = 35
            defaultConfig {{
                applicationId = "com.example.pinpolicy"
                minSdk = {floor}
                targetSdk = 35
            }}
        }}
    ''')


def manifest(reference="@xml/network_security_config", *, cleartext=False):
    setting = f' android:networkSecurityConfig="{reference}"' if reference is not None else ""
    if cleartext:
        setting += ' android:usesCleartextTraffic="false"'
    return lines(f'''
        <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <application{setting} />
        </manifest>
    ''')


def pinset(label, *, expiration=None, pins=(PRIMARY, BACKUP)):
    setting = f' expiration="{expiration}"' if expiration is not None else ""
    body = "".join(f'            <pin digest="SHA-256">{pin}</pin>\n' for pin in pins)
    return f'        <pin-set{setting}> <!-- control: {label} -->\n{body}        </pin-set>\n'


def config(label, *, expiration=None, pins=(PRIMARY, BACKUP)):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n'
            '    <domain-config>\n        <domain includeSubdomains="true">services.example.invalid</domain>\n'
            + pinset(label, expiration=expiration, pins=pins)
            + '    </domain-config>\n</network-security-config>\n')


def authored():
    before, after = {}, {}

    def add(name, source, *, selected="@xml/network_security_config", floor=28,
            cleartext=False, extras=None, manifest_override=None):
        prefix = module(name)
        before[f"{prefix}/{SDK}"] = gradle(floor)
        after[f"{prefix}/{MANIFEST}"] = (
            manifest(selected, cleartext=cleartext) if manifest_override is None else manifest_override
        )
        after[f"{prefix}/{RESOURCE}"] = source
        for path, content in (extras or {}).items():
            after[f"{prefix}/{path}"] = content

    add("required", config("selected-without-date"))
    add("excluded", config("selected-but-excluded-from-policy"))
    add("valid", config("selected-future-date", expiration="2036-02-29", pins=(PRIMARY,)),
        cleartext=True)
    add("past", config("selected-explicit-past-date", expiration="2018-01-01", pins=(PRIMARY,)))
    add("invalid-date", config("selected-impossible-explicit-date", expiration="2035-02-29", pins=(PRIMARY,)))
    add("empty-date", config("selected-empty-explicit-date", expiration="", pins=(PRIMARY,)))
    add("duplicate-date", config("duplicate-xml-attribute", expiration="2035-01-01").replace(
        'expiration="2035-01-01"', 'expiration="2035-01-01" expiration="2036-01-01"'))
    add("empty-pins", config("no-operational-pins", pins=()))
    add("malformed-pin", config("invalid-sha256-pin-content", pins=("short", BACKUP)))
    add("duplicate-pin-value", config("duplicate-encodings-yield-one-pin", pins=(PRIMARY, PRIMARY[:-1])))
    add("duplicate-sets", config("first-of-two-unusable-sets").replace(
        "    </domain-config>", pinset("second-of-two-unusable-sets") + "    </domain-config>"))
    add("duplicate-domain", config("duplicate-case-folded-domain").replace(
        "</network-security-config>",
        '    <domain-config>\n        <domain>SERVICES.EXAMPLE.INVALID</domain>\n'
        + pinset("second-case-folded-domain") + '    </domain-config>\n</network-security-config>'))
    add("unlinked", config("changed-resource-is-not-selected", pins=(PRIMARY,)),
        selected="@xml/delivery_security", extras={
            "src/main/res/xml/delivery_security.xml": config("selected-alternative-has-date", expiration="2035-01-01"),
        })
    add("qualified", config("default-resource-has-no-date", pins=(PRIMARY,)), extras={
        "src/main/res/xml-v28/network_security_config.xml": config("qualifying-resource-has-date", expiration="2035-01-01", pins=(PRIMARY,)),
    })
    add("debug-overlay", config("main-resource-has-no-date"), extras={
        "src/debug/res/xml/network_security_config.xml": config("build-type-overlay-has-date", expiration="2035-01-01"),
    })
    add("manifest-overlay", config("unproved-merged-manifest-route"), extras={
        "src/debug/AndroidManifest.xml": manifest("@xml/delivery_security"),
        "src/debug/res/xml/delivery_security.xml": config("debug-manifest-selects-other-resource", expiration="2035-01-01"),
    })
    add("external", config("manifest-ref-does-not-prove-local-ownership"),
        selected="@com.example.policy:xml/network_security_config")
    add("low-minimum", config("min-api-before-network-security-config"), floor=23)
    add("duplicate-app", config("duplicate-application-nodes"), manifest_override=manifest().replace(
        "</manifest>", '    <application />\n</manifest>'))
    add("nested", config("parent-expiration-inherited", expiration="2035-01-01").replace(
        "    </domain-config>",
        '        <domain-config>\n            <domain>derived.services.example.invalid</domain>\n'
        '        </domain-config>\n        <domain-config>\n'
        '            <domain>sibling.services.example.invalid</domain>\n'
        + pinset("child-declares-its-own-pin-set") + '        </domain-config>\n    </domain-config>'))
    add("comment", config("commented-pin-set-not-operative").replace(
        "        <pin-set>", "        <!-- <pin-set>").replace(
        " <!-- control: commented-pin-set-not-operative -->", "").replace(
        "</pin-set>", "</pin-set> -->\n        <!-- control: commented-pin-set-not-operative -->"))
    return before, after
