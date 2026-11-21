"""Build an offline SBOM license catalog from an administrator's Maven repository.

Usage: python deploy/build_maven_license_catalog.py ~/.m2/repository catalog.json
Reads only published POMs in Maven repository layout. No network or project build.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def read_pom(repository, file):
    content = file.read_bytes()
    root = ET.fromstring(content)
    ns = root.tag.removesuffix("project")
    if root.tag not in ("project", "{http://maven.apache.org/POM/4.0.0}project"):
        return None

    def field(node, name):
        return (node.findtext(ns + name) or "").strip() if node is not None else ""

    parent = root.find(ns + "parent")
    pg, pa, pv = (field(parent, key) for key in ("groupId", "artifactId", "version"))
    group = field(root, "groupId") or pg
    artifact = field(root, "artifactId")
    version = field(root, "version") or pv
    parts = [*group.split("."), artifact, version]
    if (not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", item) for item in parts[:-1])
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+-]*", version)
            or version.upper().endswith("-SNAPSHOT")):
        return None
    if file.relative_to(repository) != Path(*parts, f"{artifact}-{version}.pom"):
        return None
    declared = root.findall(f"{ns}licenses/{ns}license")
    licenses = [field(item, "name") or field(item, "url") or "UNKNOWN" for item in declared]
    comments = [field(item, "comments") for item in declared]
    coordinate = f"{group}:{artifact}:{version}"
    return coordinate, (f"{pg}:{pa}:{pv}", licenses, comments, hashlib.sha256(content).hexdigest())


def build_catalog(repository):
    poms = {}
    for file in repository.rglob("*.pom"):
        try:
            entry = read_pom(repository, file)
        except ET.ParseError as error:
            print(f"Skipping {file}: {error}", file=sys.stderr)
            continue
        if entry:
            poms[entry[0]] = entry[1]
    catalog = {}
    for coordinate in sorted(poms):
        current = coordinate
        seen = set()
        while current in poms and current not in seen:
            seen.add(current)
            parent, licenses, comments, digest = poms[current]
            if licenses:
                catalog[coordinate] = dict(licenses=licenses, declared_in=current, sha256=digest)
                if any(comments):
                    catalog[coordinate]["comments"] = comments
                break
            current = parent
    return catalog


def write_catalog(output, catalog):
    # Readers see either complete revision when a mirror refreshes the file.
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temp:
        staging = Path(temp.name)
    try:
        with staging.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write("{")
            for i, (key, entry) in enumerate(catalog.items()):
                stream.write((",\n  " if i else "\n  ") + json.dumps(key) + ": ")
                json.dump(entry, stream, ensure_ascii=False)
            stream.write("\n}\n")
        if output.exists():
            staging.chmod(stat.S_IMODE(output.stat().st_mode))
        os.replace(staging, output)
    finally:
        staging.unlink(missing_ok=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("repository", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    if not args.repository.is_dir():
        cli.error("Maven repository directory does not exist")
    catalog = build_catalog(args.repository)
    if not catalog:
        cli.error("No versioned POMs with license declarations found")
    write_catalog(args.output, catalog)
