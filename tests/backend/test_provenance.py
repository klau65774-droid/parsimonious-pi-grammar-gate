"""Negative controls use only disposable inventories."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from backend.app import provenance
from backend.app.governor import verify_upstream_baseline
from benchmarks.run_sealed_benchmarks import _verify_sealed_manifest


def test_sealed_inventory_closed_world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = tmp_path / "sample"
    fixture.write_bytes(b"test")
    manifest = tmp_path / "MANIFEST.json"
    entry: dict[str, object] = {
        "path": fixture.name,
        "sha256": hashlib.sha256(b"test").hexdigest(),
        "bytes": 4,
    }

    def save(entries: list[dict[str, object]]) -> str:
        meta = {"files": entries, "file_count": len(entries), "total_bytes": len(entries) * 4}
        digest = hashlib.sha256(json.dumps(meta, indent=2, sort_keys=True).encode()).hexdigest()
        manifest.write_text(json.dumps(dict(meta, manifest_sha256=digest)), encoding="utf8")
        return digest

    with pytest.raises(RuntimeError):
        _verify_sealed_manifest(tmp_path)
    digest = save([entry])
    with pytest.raises(RuntimeError):
        _verify_sealed_manifest(tmp_path)
    monkeypatch.setattr(provenance, "SEALED_MANIFEST_SHA256", digest)
    _, snapshot = _verify_sealed_manifest(tmp_path)
    fixture.write_bytes(b"edit")
    assert snapshot[Path("sample")] == b"test"
    with pytest.raises(RuntimeError):
        _verify_sealed_manifest(tmp_path)
    fixture.write_bytes(b"test")
    other = tmp_path / "other"
    other.write_bytes(b"test")
    with pytest.raises(RuntimeError):
        _verify_sealed_manifest(tmp_path)
    other.unlink()
    for entries in [[], [entry, entry], [dict(entry, path="../sample")]]:
        monkeypatch.setattr(provenance, "SEALED_MANIFEST_SHA256", save(entries))
        with pytest.raises(RuntimeError):
            _verify_sealed_manifest(tmp_path)


def test_upstream_self_signed_empty_inventory_is_rejected(tmp_path: Path) -> None:
    core = {"files": [], "upstream_version": "test", "upstream_commit_sha": "test"}
    digest = hashlib.sha256(json.dumps(core, indent=2, sort_keys=True).encode()).hexdigest()
    (tmp_path / "UPSTREAM_META.json").write_text(
        json.dumps(dict(core, meta_sha256=digest)), encoding="utf8"
    )
    assert not verify_upstream_baseline(tmp_path).verified
