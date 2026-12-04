"""Verify and extract rule option keys from exact upstream CE ATD blobs."""

import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
import re

MANIFESTS = {
    "1.100.0": (
        "fbb38fd93fd6b0863a4e72d97fdf3b9b8d1ee7a3",
        "3119761d00567a4e44db583774987eb17dd28b87b4f8bd5d023fbb10ef7c5a29",
    ),
    "1.150.0": (
        "c5e0b58e7e35d156b9d033f45cf4cfe3c87d455e",
        "5d1106a1f4b055fc843147541987434657b6be37820e2b06b4dcd8112a4ca18c",
    ),
}
SOURCE_PATH = "interfaces/Rule_options.atd"


def remove_comments(source):
    """Strip nested OCaml comments from the selected ATD record."""
    depth = 0
    cursor = 0
    active = []
    for marker in re.finditer(r"\(\*|\*\)", source):
        if marker[0] == "(*":
            if not depth:
                active.append(source[cursor:marker.start()])
            depth += 1
        else:
            depth -= 1
            assert depth >= 0
            if not depth:
                cursor = marker.end()
    assert not depth
    active.append(source[cursor:])
    return "".join(active)


def extract(version, directory):
    tag = f"v{version}"
    blob = (directory / f"{tag}-Rule_options.atd").read_bytes()
    git_blob = sha1(f"blob {len(blob)}\0".encode() + blob).hexdigest()
    digest = sha256(blob).hexdigest()
    assert (git_blob, digest) == MANIFESTS[version], version
    record = re.search(r"^type t = \{\n(.*?)^\}$", blob.decode(), re.M | re.S)
    assert record, version
    keys = []
    for declaration in remove_comments(record[1]).split(";"):
        if not declaration.strip():
            continue
        match = re.fullmatch(r"\s*[~?]?([a-z][a-z0-9_]*)(?:\s*<[^>]*>)*\s*:[^;]+",
                             declaration)
        assert match and not re.search(r"<json\s+name\s*=", declaration), declaration
        keys.append(match[1])
    assert keys and len(set(keys)) == len(keys), version
    return {
        "edition": "Semgrep Community Edition",
        "version": version,
        "tag": tag,
        "source": f"https://github.com/semgrep/semgrep/blob/{tag}/{SOURCE_PATH}",
        "source_blob_git_sha": git_blob,
        "source_sha256": digest,
        "selection": "Direct fields of the type t record, excluding commented declarations and enum types.",
        "option_keys": sorted(keys),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", choices=MANIFESTS)
    parser.add_argument("atd_directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(extract(args.version, args.atd_directory), indent=2))


if __name__ == "__main__":
    main()
