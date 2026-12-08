"""Tests for optional pre-seal scope binding in evaluation bundles and attestations."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from howlproof import attestation
from howlproof.cli import main as cli_main
from howlproof.config import read_config
from howlproof.engine import EvaluationError, evaluate
from howlproof.evaluators import build_registry
from howlproof.evidence import MAX_SCOPE_BYTES, Bundle, BundleError
from howlproof.model import EXIT_CODES, EXIT_USAGE, Verdict, digest_bytes


def _minimal_target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("# Example\n", encoding="utf-8")
    (target / "howlproof.yaml").write_text(
        "schema_version: 1\nartifact: example-app\nprofiles:\n  - documentation\n",
        encoding="utf-8",
    )
    return target


def _write_keypair(tmp_path: Path, identity: str = "verifier@howl") -> tuple[Path, Path]:
    if not shutil.which("ssh-keygen"):
        pytest.skip("ssh-keygen is unavailable")
    key = tmp_path / "verifier_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    pub = key.with_suffix(".pub").read_text(encoding="utf-8").strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"{identity} {pub}\n", encoding="utf-8")
    return key, allowed


def _run_eval(
    target: Path,
    evidence_root: Path,
    scope_file: Path | None = None,
) -> dict[str, Any]:
    config = read_config(target / "howlproof.yaml")
    return evaluate(
        target_root=target,
        config=config,
        registry=build_registry(),
        evidence_root=evidence_root,
        config_source=str(target / "howlproof.yaml"),
        scope_file=scope_file,
    )


def test_cli_evaluate_with_scope_file_and_attestation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    scope_path = tmp_path / "scope.json"
    scope_payload = {
        "schema": "howlproject.proof_scope/v1",
        "workspace_revision": "a" * 40,
        "project": "app",
        "task": "first",
        "factory_run_id": "run-123",
        "session_id": "0" * 32,
        "candidate_revision": "b" * 40,
    }
    scope_path.write_text(json.dumps(scope_payload), encoding="utf-8")

    code = cli_main(
        [
            "evaluate",
            str(target),
            "--evidence-root",
            str(evidence_root),
            "--scope-file",
            str(scope_path),
            "--json",
        ]
    )
    assert code == EXIT_CODES[Verdict.INSUFFICIENT_EVIDENCE]
    result = json.loads(capsys.readouterr().out)
    bundle_dir = Path(result["path"])
    sealed_scope = (bundle_dir / "scope.json").read_bytes()
    expected_sha = digest_bytes(sealed_scope)

    assert result["manifest"]["scope_sha256"] == expected_sha
    assert result["manifest"]["file_hashes"]["scope.json"] == expected_sha

    loaded = Bundle.load(bundle_dir)
    assert loaded["scope"] == scope_payload

    key, allowed = _write_keypair(tmp_path)
    sig = tmp_path / "bundle.sig"
    attestation.sign(bundle_dir, key, sig)
    verified = attestation.verify(bundle_dir, sig, allowed, "verifier@howl")
    assert verified["authenticated"] is True
    assert verified["scope_sha256"] == expected_sha
    assert verified["scope"] == scope_payload


def test_unscoped_bundle_preserves_legacy_shape(tmp_path: Path) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    result = _run_eval(target, evidence_root)
    bundle_dir = Path(result["path"])

    assert "scope_sha256" not in result["manifest"]
    loaded = Bundle.load(bundle_dir)
    assert "scope" not in loaded

    key, allowed = _write_keypair(tmp_path)
    sig = tmp_path / "bundle.sig"
    attestation.sign(bundle_dir, key, sig)
    verified = attestation.verify(bundle_dir, sig, allowed, "verifier@howl")
    assert "scope" not in verified
    assert "scope_sha256" not in verified


@pytest.mark.parametrize(
    "case",
    [
        "symlink",
        "fifo",
        "directory",
        "inside_target",
        "duplicate_key",
        "secret_key",
        "empty_object",
        "list_root",
        "bad_utf8",
        "oversized",
        "nan_constant",
        "infinity_constant",
        "overflow_float",
        "negative_overflow_float",
        "exceeds_depth",
        "deep_nesting",
        "compact_overflow",
        "redacted_secret_key",
    ],
)
def test_scope_file_rejects_untrusted_inputs_before_creating_bundle(
    tmp_path: Path, case: str
) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    scope_path = tmp_path / "scope.json"
    if case == "symlink":
        real_scope = tmp_path / "real_scope.json"
        real_scope.write_text('{"project": "app"}', encoding="utf-8")
        scope_path.symlink_to(real_scope)
    elif case == "fifo":
        os.mkfifo(scope_path)
    elif case == "directory":
        scope_path.mkdir()
    elif case == "inside_target":
        scope_path = target / "scope.json"
        scope_path.write_text('{"project": "app"}', encoding="utf-8")
    elif case == "duplicate_key":
        scope_path.write_text('{"project": "app", "project": "evil"}', encoding="utf-8")
    elif case == "secret_key":
        scope_path.write_text('{"project": "app", "token": "secret-val"}', encoding="utf-8")
    elif case == "empty_object":
        scope_path.write_text("{}", encoding="utf-8")
    elif case == "list_root":
        scope_path.write_text('["not-an-object"]', encoding="utf-8")
    elif case == "bad_utf8":
        scope_path.write_bytes(b"\xff\xfe")
    elif case == "oversized":
        scope_path.write_bytes(b'{"blob": "' + (b"x" * (MAX_SCOPE_BYTES + 16)) + b'"}')
    elif case == "nan_constant":
        scope_path.write_text('{"count": NaN}', encoding="utf-8")
    elif case == "infinity_constant":
        scope_path.write_text('{"count": Infinity}', encoding="utf-8")
    elif case == "overflow_float":
        scope_path.write_text('{"count": 1e400}', encoding="utf-8")
    elif case == "negative_overflow_float":
        scope_path.write_text('{"count": -1e400}', encoding="utf-8")
    elif case == "exceeds_depth":
        scope_path.write_text(
            '{"a":' + ("[" * 16) + "1" + ("]" * 16) + "}",
            encoding="utf-8",
        )
    elif case == "deep_nesting":
        scope_path.write_text(
            '{"a":' + ("[" * 5000) + "1" + ("]" * 5000) + "}",
            encoding="utf-8",
        )
    elif case == "compact_overflow":
        scope_path.write_text(
            json.dumps({"items": ["x"] * 60000}, separators=(",", ":")),
            encoding="utf-8",
        )
    elif case == "redacted_secret_key":
        scope_path.write_text('{"token": "[REDACTED]"}', encoding="utf-8")

    with pytest.raises(EvaluationError):
        _run_eval(target, evidence_root, scope_file=scope_path)
    assert not evidence_root.exists()


def test_cli_returns_exit_usage_on_invalid_scope_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    bad_scope = tmp_path / "bad.json"
    bad_scope.write_text("[]", encoding="utf-8")
    code = cli_main(
        [
            "evaluate",
            str(target),
            "--evidence-root",
            str(evidence_root),
            "--scope-file",
            str(bad_scope),
        ]
    )
    assert code == EXIT_USAGE
    assert "scope file" in capsys.readouterr().err


@pytest.mark.parametrize(
    "mutation",
    [
        "tamper_scope",
        "drop_manifest_digest",
        "mismatch_digest",
        "malformed_digest",
        "missing_scope_file",
    ],
)
def test_bundle_load_rejects_scope_integrity_mismatches(tmp_path: Path, mutation: str) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    scope_path = tmp_path / "scope.json"
    scope_path.write_text('{"project": "app", "task": "t1"}', encoding="utf-8")
    result = _run_eval(target, evidence_root, scope_file=scope_path)
    bundle_dir = Path(result["path"])
    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if mutation == "tamper_scope":
        (bundle_dir / "scope.json").write_text(
            '{"project": "app", "task": "t2"}\n',
            encoding="utf-8",
        )
    elif mutation == "drop_manifest_digest":
        manifest.pop("scope_sha256")
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    elif mutation == "mismatch_digest":
        manifest["scope_sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    elif mutation == "malformed_digest":
        manifest["scope_sha256"] = "not-a-sha256"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    elif mutation == "missing_scope_file":
        manifest["file_hashes"].pop("scope.json")
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        (bundle_dir / "scope.json").unlink()

    with pytest.raises(BundleError):
        Bundle.load(bundle_dir)


def test_bundle_load_rejects_swapped_scope_and_unscoped_seal_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _minimal_target(tmp_path)
    evidence_root = tmp_path / "evidence"
    scope_path = tmp_path / "scope.json"
    scope_path.write_text('{"project": "app", "task": "t1"}', encoding="utf-8")
    result = _run_eval(target, evidence_root, scope_file=scope_path)
    bundle_dir = Path(result["path"])

    key, allowed = _write_keypair(tmp_path)
    sig = tmp_path / "bundle.sig"
    attestation.sign(bundle_dir, key, sig)

    real_digest = digest_bytes
    calls = 0

    def swap_after_index_check(data: bytes) -> str:
        nonlocal calls
        digest = real_digest(data)
        if b'"task": "t1"' in data:
            calls += 1
            if calls == 1:
                (bundle_dir / "scope.json").write_text(
                    '{"project": "app", "task": "swapped"}\n',
                    encoding="utf-8",
                )
        return digest

    monkeypatch.setattr("howlproof.evidence.digest_bytes", swap_after_index_check)
    with pytest.raises(BundleError, match="changed during bundle verification"):
        Bundle.load(bundle_dir)
    monkeypatch.undo()

    with pytest.raises(BundleError):
        attestation.verify(bundle_dir, sig, allowed, "verifier@howl")

    unscoped = Bundle.create(tmp_path / "other_ev", target)
    unscoped.write_json("scope.json", {"project": "sneaky"})
    with pytest.raises(BundleError, match="unscoped bundle cannot contain scope.json"):
        unscoped.seal({})

    scoped_missing = Bundle.create(tmp_path / "missing_scope_ev", target)
    with pytest.raises(BundleError, match="scoped bundle is missing scope.json"):
        scoped_missing.seal({}, scoped=True)


def test_scope_depth_boundary_utf8_and_realistic_howlproject_payload(tmp_path: Path) -> None:
    target = _minimal_target(tmp_path)
    scope_path = tmp_path / "realistic_scope.json"
    nested: Any = 1
    for _ in range(15):
        nested = [nested]
    scope_payload = {
        "schema": "howlproject.proof_scope/v1",
        "workspace": "howl_workspace",
        "workspace_revision": secrets.token_hex(20),
        "project": "howlproject",
        "task": "bind_acceptance_evidence",
        "envelope_id": f"env_{secrets.token_hex(6)}",
        "task_context_sha256": secrets.token_hex(32),
        "queue_sha256": secrets.token_hex(32),
        "task_fingerprint": secrets.token_hex(32),
        "target_repo": str(target.resolve()),
        "factory_run_id": f"run_{secrets.token_hex(8)}",
        "session_id": secrets.token_hex(16),
        "candidate_revision": secrets.token_hex(20),
        "note": "UTF-8 checkmark: ✓",
        "depth_edge": nested,
    }
    scope_path.write_text(json.dumps(scope_payload, ensure_ascii=False), encoding="utf-8")
    result = _run_eval(target, tmp_path / "ev_real", scope_file=scope_path)
    loaded = Bundle.load(Path(result["path"]))
    assert loaded["scope"] == scope_payload
