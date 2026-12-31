#!/usr/bin/env python3
"""Collect third-party npm licence notices from installed node_modules trees.

Usage: generate-npm-notices.py OUTPUT ROOT [ROOT ...]

Walks each ROOT looking for node_modules directories (npm flat trees, nested
node_modules and pnpm's .pnpm store) and records the package name, version,
declared licence and bundled licence text for every installed package.
"""
import json
import os
import sys
from pathlib import Path

LICENSE_NAMES = ("license", "licence", "copying", "notice", "copyright")
SKIP_DIRS = {".git", "target", "dist", "build", ".next", ".svelte-kit", ".cache"}


def read_license(meta, pkg_dir):
    license_value = meta.get("license")
    if isinstance(license_value, dict):
        license_value = license_value.get("type")
    licenses = meta.get("licenses")
    if not license_value and isinstance(licenses, list):
        names = [x.get("type") if isinstance(x, dict) else str(x) for x in licenses]
        license_value = " OR ".join(n for n in names if n)
    texts = []
    try:
        entries = sorted(pkg_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        entries = []
    for entry in entries:
        stem = entry.name.lower().split(".")[0]
        if stem in LICENSE_NAMES and entry.is_file():
            try:
                text = entry.read_text(errors="replace").strip()
            except OSError:
                continue
            if text:
                texts.append((entry.name, text))
    return license_value or "UNKNOWN", texts


def add_package(pkg_dir, seen):
    pj = pkg_dir / "package.json"
    if not pj.is_file():
        return
    try:
        meta = json.loads(pj.read_text(errors="replace"))
    except (OSError, json.JSONDecodeError):
        return
    name = meta.get("name")
    version = meta.get("version", "")
    if not name:
        return
    key = (name, version)
    if key in seen:
        return
    license_value, texts = read_license(meta, pkg_dir)
    seen[key] = (license_value, texts)


def scan_node_modules(nm, seen):
    try:
        children = list(nm.iterdir())
    except OSError:
        return
    for child in children:
        if not child.is_dir():
            continue
        if child.name == ".pnpm":
            # pnpm's virtual store: each package lives under
            # .pnpm/<id>/node_modules/<pkg>.
            for store_child in sorted(child.iterdir()):
                if not store_child.is_dir():
                    continue
                inner = store_child / "node_modules"
                if inner.is_dir():
                    scan_node_modules(inner, seen)
            continue
        if child.name.startswith("."):
            continue
        if child.name.startswith("@"):
            try:
                scoped = list(child.iterdir())
            except OSError:
                scoped = []
            for pkg in scoped:
                if pkg.is_dir():
                    add_package(pkg, seen)
        else:
            add_package(child, seen)


def walk(root, seen):
    base_depth = len(root.parts)
    for dirpath, dirnames, _filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        # Keep walks bounded and out of build/vendor output.
        if here == root:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        else:
            depth = len(here.parts) - base_depth
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            if depth > 5:
                dirnames[:] = [d for d in dirnames if d == "node_modules"]
        if here.name == "node_modules":
            scan_node_modules(here, seen)
            dirnames[:] = []


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: generate-npm-notices.py OUTPUT ROOT [ROOT ...]")
    output = Path(sys.argv[1])
    seen = {}
    for arg in sys.argv[2:]:
        root = Path(arg).resolve()
        if not root.is_dir():
            continue
        walk(root, seen)
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = ["Third-party npm packages", ""]
    for (name, version), (license_value, texts) in sorted(seen.items()):
        lines.append(f"- {name} {version}: {license_value}")
    lines.append("")
    for (name, version), (_license_value, texts) in sorted(seen.items()):
        lines.append("=" * 70)
        lines.append(f"{name} {version}")
        lines.append("=" * 70)
        if not texts:
            lines.append("(No bundled licence file; see the package metadata.)")
            lines.append("")
            continue
        for filename, text in texts:
            lines.append(f"--- {filename} ---")
            lines.append(text)
            lines.append("")
    output.write_text("\n".join(lines))
    print(f"npm notices: {len(seen)} packages -> {output}")


if __name__ == "__main__":
    main()
