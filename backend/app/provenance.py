"""Pinned input identities and complete, verified file inventories."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

UPSTREAM_META_SHA256 = "36d0bde3ca842094c904c8753f78b4486d99dff2220432da8ff121cb9a992446"
SEALED_MANIFEST_SHA256 = "64a1ae0767b30569735df7f7451a9de5b41aa74c031d872f384bf510ade5e846"


def source_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((root / "backend" / "app").rglob("*.py"))
    }


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate manifest key")
    return result


def verified_inventory(root: Path, *, upstream: bool) -> tuple[dict[str, Any], dict[Path, bytes]]:
    """Use only local directory entries, never paths supplied by the manifest."""
    name = "UPSTREAM_META.json" if upstream else "MANIFEST.json"
    field = "meta_sha256" if upstream else "manifest_sha256"
    root = root.resolve(strict=True)
    actual: dict[str, Path] = {}
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            if path.is_symlink() or path.resolve(strict=True) != path:
                raise ValueError("Linked inventory entry")
            if path.is_dir():
                pending.append(path)
            elif path.is_file():
                actual[path.relative_to(root).as_posix()] = path
            else:
                raise ValueError("Invalid inventory entry")
    raw = actual.pop(name).read_bytes()
    if upstream and hashlib.sha256(raw).hexdigest() != UPSTREAM_META_SHA256:
        raise ValueError("Upstream metadata drift")
    meta: dict[str, Any] = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    core = {k: v for k, v in meta.items() if k != field}
    computed = hashlib.sha256(json.dumps(core, indent=2, sort_keys=True).encode()).hexdigest()
    if meta[field] != computed or (not upstream and computed != SEALED_MANIFEST_SHA256):
        raise ValueError("Manifest identity mismatch")
    entries = meta["files"]
    names = {entry["path"] for entry in entries}
    if not names or len(names) != len(entries) or names != actual.keys():
        raise ValueError("Inventory mismatch")
    snapshot: dict[Path, bytes] = {}
    for entry in entries:
        target = actual[entry["path"]]
        if target.stat().st_size != entry["bytes"]:
            raise ValueError("File size drift")
        data = target.read_bytes()
        if len(data) != entry["bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("File content drift")
        if upstream:
            blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()  # noqa: S324
            if b"\r" in data or blob != entry["git_blob_sha1"]:
                raise ValueError("Noncanonical Git blob")
        snapshot[target.relative_to(root)] = data
    if not upstream and (
        len(snapshot) != meta["file_count"]
        or sum(map(len, snapshot.values())) != meta["total_bytes"]
    ):
        raise ValueError("Invalid inventory totals")
    return meta, snapshot
