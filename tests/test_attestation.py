"""Authenticity requires an explicit trusted signer as well as intact evidence."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from howlproof import attestation
from howlproof.attestation import SignatureError, sign, verify
from howlproof.cli import main
from howlproof.config import ProofConfig
from howlproof.engine import evaluate
from howlproof.evaluators import build_registry
from howlproof.evidence import Bundle, BundleError


@pytest.fixture
def bundle_only(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("fixture", encoding="utf-8")
    evaluate(
        target,
        ProofConfig(schema_version=1, artifact="signed-fixture", profiles=["secrets.scan"]),
        build_registry(),
        tmp_path / "evidence",
    )
    bundle = next(p.parent for p in (tmp_path / "evidence").glob("*/manifest.json"))
    return bundle, target


@pytest.fixture
def signed_setup(tmp_path, bundle_only):
    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH signing is an optional runtime capability")
    bundle, _ = bundle_only
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    allowed = tmp_path / "allowed-signers"
    allowed.write_text(
        "test-signer " + key.with_suffix(".pub").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return bundle, key, allowed, tmp_path / "signature"


def _reindex_bundle_file(bundle: Path, filename: str, content: str) -> None:
    target_file = bundle / filename
    target_file.write_text(content, encoding="utf-8")
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["file_hashes"][filename] = hashlib.sha256(target_file.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


def _run_child(code: str, *args: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_sign_verify_and_identity_rejection(signed_setup):
    bundle, key, allowed, signature = signed_setup
    sign(bundle, key, signature)
    result = verify(bundle, signature, allowed, "test-signer")
    assert result["authenticated"] is True
    assert result["authority"] == "ADVISORY"
    with pytest.raises(SignatureError):
        verify(bundle, signature, allowed, "someone-else")
    with pytest.raises(FileExistsError):
        sign(bundle, key, signature)


def test_tampered_signature_is_rejected(signed_setup):
    bundle, key, allowed, signature = signed_setup
    sign(bundle, key, signature)
    signature.write_text("invalid signature")
    with pytest.raises(SignatureError):
        verify(bundle, signature, allowed, "test-signer")


def test_tampered_evidence_is_rejected_even_with_valid_signature(signed_setup):
    bundle, key, allowed, signature = signed_setup
    sign(bundle, key, signature)
    (bundle / "result.json").write_text("{}")
    with pytest.raises(BundleError):
        verify(bundle, signature, allowed, "test-signer")


def test_signature_cannot_be_written_into_bundle(signed_setup):
    bundle, key, _, _ = signed_setup
    with pytest.raises(SignatureError, match="outside"):
        sign(bundle, key, bundle / "signature")
    assert not (bundle / "signature").exists()


def test_reindexed_forgery_is_not_authenticated(signed_setup):
    import hashlib
    import json

    bundle, key, allowed, signature = signed_setup
    sign(bundle, key, signature)
    result_path = bundle / "result.json"
    result = json.loads(result_path.read_text())
    result["verdict"] = "PROVEN"
    result_path.write_text(json.dumps(result))
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["file_hashes"]["result.json"] = hashlib.sha256(result_path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest))
    # An attacker can rebuild the unkeyed integrity index, but cannot reuse the signature.
    with pytest.raises(SignatureError):
        verify(bundle, signature, allowed, "test-signer")


def test_cli_authentication_does_not_clear_advisory_verdict(signed_setup, capsys):
    import json

    from howlproof.cli import main

    bundle, key, allowed, signature = signed_setup
    assert main(["attest", str(bundle), "--key", str(key), "--output", str(signature)]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "verify-attestation",
                str(bundle),
                "--signature",
                str(signature),
                "--allowed-signers",
                str(allowed),
                "--identity",
                "test-signer",
            ]
        )
        == 0
    )
    authenticated = json.loads(capsys.readouterr().out)
    assert authenticated["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert authenticated["authority"] == "ADVISORY"
    assert (
        main(
            [
                "verify-attestation",
                str(bundle),
                "--signature",
                str(signature),
                "--allowed-signers",
                str(allowed),
                "--identity",
                "untrusted",
            ]
        )
        == 4
    )


def test_signed_ingestion_refuses_unknown_identity_before_plane(signed_setup):
    from howlproof.cli import main

    bundle, key, allowed, signature = signed_setup
    sign(bundle, key, signature)
    run_dir = signature.parent / "ingestion"
    assert (
        main(
            [
                "plane",
                str(bundle),
                "--signature",
                str(signature),
                "--allowed-signers",
                str(allowed),
                "--identity",
                "untrusted",
                "--run-dir",
                str(run_dir),
                "--executable",
                "/absent/plane",
            ]
        )
        == 4
    )
    assert not run_dir.exists()


@pytest.mark.parametrize(
    ("kind", "expected_match"),
    [
        ("symlink", "manifest must not be a symlink"),
        ("missing", "manifest does not exist"),
        ("directory", "manifest must be a regular file"),
        ("oversized", "manifest exceeds the supported size"),
    ],
)
@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_manifest_validation_rejects_unsafe_manifests(
    tmp_path, bundle_only, kind, expected_match, operation
):
    bundle, _ = bundle_only
    manifest_path = bundle / "manifest.json"
    if kind == "symlink":
        copied = tmp_path / "copied-manifest.json"
        copied.write_bytes(manifest_path.read_bytes())
        manifest_path.unlink()
        manifest_path.symlink_to(copied)
    elif kind == "missing":
        manifest_path.unlink()
    elif kind == "directory":
        manifest_path.unlink()
        manifest_path.mkdir()
    elif kind == "oversized":
        with manifest_path.open("wb") as stream:
            stream.truncate(attestation.MAX_MANIFEST_BYTES + 1)

    key = tmp_path / "placeholder-key"
    key.write_text("placeholder", encoding="utf-8")
    sig = tmp_path / "placeholder-sig"
    allowed = tmp_path / "placeholder-allowed"
    allowed.write_text("placeholder", encoding="utf-8")

    if operation == "sign":
        with pytest.raises(BundleError, match=expected_match):
            sign(bundle, key, sig)
        assert not sig.exists()
    else:
        sig.write_text("placeholder", encoding="utf-8")
        with pytest.raises(BundleError, match=expected_match):
            verify(bundle, sig, allowed, "test-signer")


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_manifest_unreadable_is_rejected(tmp_path, bundle_only, operation):
    if os.geteuid() == 0:
        pytest.skip("root can read mode 000 files")
    bundle, _ = bundle_only
    manifest_path = bundle / "manifest.json"
    manifest_path.chmod(0o000)
    try:
        key = tmp_path / "placeholder-key"
        key.write_text("placeholder", encoding="utf-8")
        sig = tmp_path / "placeholder-sig"
        allowed = tmp_path / "placeholder-allowed"
        allowed.write_text("placeholder", encoding="utf-8")
        if operation == "sign":
            with pytest.raises(BundleError, match="manifest could not be opened"):
                sign(bundle, key, sig)
            assert not sig.exists()
        else:
            sig.write_text("placeholder", encoding="utf-8")
            with pytest.raises(BundleError, match="manifest could not be opened"):
                verify(bundle, sig, allowed, "test-signer")
    finally:
        manifest_path.chmod(0o600)


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_manifest_fifo_raises_bundle_error_without_hanging(tmp_path, bundle_only, operation):
    bundle, _ = bundle_only
    manifest_path = bundle / "manifest.json"
    manifest_path.unlink()
    os.mkfifo(manifest_path)

    key = tmp_path / "placeholder-key"
    key.write_text("placeholder", encoding="utf-8")
    sig = tmp_path / "placeholder-sig"
    allowed = tmp_path / "placeholder-allowed"
    allowed.write_text("placeholder", encoding="utf-8")
    if operation == "verify":
        sig.write_text("placeholder", encoding="utf-8")

    code = (
        "from pathlib import Path\n"
        "import sys\n"
        "from howlproof.attestation import sign, verify\n"
        "from howlproof.evidence import BundleError\n"
        "op, b, k, s, a = sys.argv[1:]\n"
        "try:\n"
        "    if op == 'sign':\n"
        "        sign(Path(b), Path(k), Path(s))\n"
        "    else:\n"
        "        verify(Path(b), Path(s), Path(a), 'test-signer')\n"
        "except BundleError as err:\n"
        "    print(str(err))\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    completed = _run_child(code, operation, str(bundle), str(key), str(sig), str(allowed))
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "manifest must be a regular file" in completed.stdout
    if operation == "sign":
        assert not sig.exists()


def test_manifest_exact_size_boundary(tmp_path, bundle_only, monkeypatch):
    bundle, _ = bundle_only
    manifest_len = len((bundle / "manifest.json").read_bytes())
    missing_key = tmp_path / "missing-key"
    output = tmp_path / "out.sig"

    monkeypatch.setattr(attestation, "MAX_MANIFEST_BYTES", manifest_len)
    with pytest.raises(SignatureError, match="signing key does not exist"):
        sign(bundle, missing_key, output)
    assert not output.exists()

    monkeypatch.setattr(attestation, "MAX_MANIFEST_BYTES", manifest_len - 1)
    with pytest.raises(BundleError, match="manifest exceeds the supported size"):
        sign(bundle, missing_key, output)
    assert not output.exists()


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_manifest_changed_during_load_raises_bundle_error(
    tmp_path, bundle_only, monkeypatch, operation
):
    bundle, _ = bundle_only
    manifest_path = bundle / "manifest.json"
    real_load = Bundle.load

    def mutating_load(path: Path):
        loaded = real_load(path)
        manifest_path.write_bytes(manifest_path.read_bytes() + b"\n")
        return loaded

    monkeypatch.setattr(Bundle, "load", classmethod(lambda cls, path: mutating_load(path)))

    key = tmp_path / "placeholder-key"
    key.write_text("placeholder", encoding="utf-8")
    sig = tmp_path / "placeholder-sig"
    allowed = tmp_path / "placeholder-allowed"
    allowed.write_text("placeholder", encoding="utf-8")
    if operation == "sign":
        with pytest.raises(BundleError, match="manifest changed while verifying evidence"):
            sign(bundle, key, sig)
        assert not sig.exists()
    else:
        sig.write_text("placeholder", encoding="utf-8")
        with pytest.raises(BundleError, match="manifest changed while verifying evidence"):
            verify(bundle, sig, allowed, "test-signer")


@pytest.mark.parametrize(
    ("kind", "problem_fragment"),
    [
        ("missing", "does not exist"),
        ("directory", "must be a regular file"),
        ("unreadable", "could not be opened"),
    ],
)
def test_sign_refuses_invalid_key_with_signature_error(
    tmp_path, bundle_only, kind, problem_fragment
):
    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root can read mode 000 files")
    bundle, _ = bundle_only
    key = tmp_path / "key-input"
    if kind == "directory":
        key.mkdir()
    elif kind == "unreadable":
        key.write_text("secret", encoding="utf-8")
        key.chmod(0o000)
    output = tmp_path / "out.sig"
    try:
        with pytest.raises(SignatureError, match=f"signing key {problem_fragment}"):
            sign(bundle, key, output)
        assert not output.exists()
    finally:
        if kind == "unreadable":
            key.chmod(0o600)


def test_sign_refuses_fifo_key_without_hanging(tmp_path, bundle_only):
    bundle, _ = bundle_only
    key_fifo = tmp_path / "key.fifo"
    os.mkfifo(key_fifo)
    output = tmp_path / "out.sig"
    code = (
        "from pathlib import Path\n"
        "import sys\n"
        "from howlproof.attestation import SignatureError, sign\n"
        "b, k, o = sys.argv[1:]\n"
        "try:\n"
        "    sign(Path(b), Path(k), Path(o))\n"
        "except SignatureError as err:\n"
        "    print(str(err))\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    completed = _run_child(code, str(bundle), str(key_fifo), str(output))
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "signing key must be a regular file" in completed.stdout
    assert not output.exists()


@pytest.mark.parametrize(
    "case",
    [
        "only_result_root",
        "only_target_root",
        "result_not_object",
        "result_target_not_object",
        "target_not_object",
        "result_root_not_string",
        "target_root_not_string",
    ],
)
def test_sign_enforces_both_target_roots_and_rejects_malformed_metadata(
    tmp_path, bundle_only, case
):
    bundle, target = bundle_only
    result_doc = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    target_doc = json.loads((bundle / "target.json").read_text(encoding="utf-8"))
    output = target / "inside.sig"
    expected_match = "outside the evaluated target"

    if case == "only_result_root":
        target_doc.pop("root", None)
        _reindex_bundle_file(bundle, "target.json", json.dumps(target_doc))
    elif case == "only_target_root":
        result_doc.pop("target", None)
        _reindex_bundle_file(bundle, "result.json", json.dumps(result_doc))
    elif case == "result_not_object":
        _reindex_bundle_file(bundle, "result.json", json.dumps(["not-a-dict"]))
        output = tmp_path / "outside.sig"
        expected_match = "malformed"
    elif case == "result_target_not_object":
        result_doc["target"] = "not-a-dict"
        _reindex_bundle_file(bundle, "result.json", json.dumps(result_doc))
        output = tmp_path / "outside.sig"
        expected_match = "malformed"
    elif case == "target_not_object":
        _reindex_bundle_file(bundle, "target.json", json.dumps(["not-a-dict"]))
        output = tmp_path / "outside.sig"
        expected_match = "malformed"
    elif case == "result_root_not_string":
        result_doc["target"]["root"] = 123
        _reindex_bundle_file(bundle, "result.json", json.dumps(result_doc))
        output = tmp_path / "outside.sig"
        expected_match = "must be a string"
    elif case == "target_root_not_string":
        target_doc["root"] = None
        _reindex_bundle_file(bundle, "target.json", json.dumps(target_doc))
        output = tmp_path / "outside.sig"
        expected_match = "must be a string"

    key = tmp_path / "placeholder-key"
    key.write_text("placeholder", encoding="utf-8")
    with pytest.raises(SignatureError, match=expected_match):
        sign(bundle, key, output)
    assert not output.exists()


def test_sign_refuses_existing_file_and_dangling_symlink_output(tmp_path, bundle_only):
    bundle, _ = bundle_only
    key = tmp_path / "placeholder-key"
    key.write_text("placeholder", encoding="utf-8")

    existing = tmp_path / "existing.sig"
    existing.write_text("already here", encoding="utf-8")
    with pytest.raises(FileExistsError):
        sign(bundle, key, existing)

    dangling = tmp_path / "dangling.sig"
    dangling.symlink_to(tmp_path / "nonexistent-target.sig")
    with pytest.raises(FileExistsError):
        sign(bundle, key, dangling)


@pytest.mark.parametrize("target_input", ["signature", "allowed_signers"])
@pytest.mark.parametrize(
    ("kind", "problem_fragment"),
    [
        ("missing", "does not exist"),
        ("directory", "must be a regular file"),
        ("unreadable", "could not be opened"),
    ],
)
def test_verify_refuses_invalid_file_inputs(
    tmp_path, bundle_only, target_input, kind, problem_fragment
):
    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root can read mode 000 files")
    bundle, _ = bundle_only
    sig = tmp_path / "sig"
    allowed = tmp_path / "allowed"
    sig.write_text("placeholder", encoding="utf-8")
    allowed.write_text("placeholder", encoding="utf-8")

    bad_path = sig if target_input == "signature" else allowed
    bad_path.unlink()
    if kind == "directory":
        bad_path.mkdir()
    elif kind == "unreadable":
        bad_path.write_text("placeholder", encoding="utf-8")
        bad_path.chmod(0o000)

    expected_label = "signature" if target_input == "signature" else "allowed signers file"
    try:
        with pytest.raises(SignatureError, match=f"{expected_label} {problem_fragment}"):
            verify(bundle, sig, allowed, "test-signer")
    finally:
        if kind == "unreadable":
            bad_path.chmod(0o600)


@pytest.mark.parametrize("target_input", ["signature", "allowed_signers"])
def test_verify_refuses_fifo_inputs_without_hanging(tmp_path, bundle_only, target_input):
    bundle, _ = bundle_only
    sig = tmp_path / "sig"
    allowed = tmp_path / "allowed"
    if target_input == "signature":
        os.mkfifo(sig)
        allowed.write_text("placeholder", encoding="utf-8")
        expected_label = "signature"
    else:
        sig.write_text("placeholder", encoding="utf-8")
        os.mkfifo(allowed)
        expected_label = "allowed signers file"

    code = (
        "from pathlib import Path\n"
        "import sys\n"
        "from howlproof.attestation import SignatureError, verify\n"
        "b, s, a = sys.argv[1:]\n"
        "try:\n"
        "    verify(Path(b), Path(s), Path(a), 'test-signer')\n"
        "except SignatureError as err:\n"
        "    print(str(err))\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    completed = _run_child(code, str(bundle), str(sig), str(allowed))
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert f"{expected_label} must be a regular file" in completed.stdout


def test_verify_signature_size_boundary(tmp_path, bundle_only):
    bundle, _ = bundle_only
    missing_allowed = tmp_path / "missing-allowed"

    oversized = tmp_path / "oversized.sig"
    oversized.write_bytes(b"a" * (attestation.MAX_SIGNATURE_BYTES + 1))
    with pytest.raises(SignatureError, match="exceeds the supported size"):
        verify(bundle, oversized, missing_allowed, "test-signer")

    at_limit = tmp_path / "at-limit.sig"
    at_limit.write_bytes(b"a" * attestation.MAX_SIGNATURE_BYTES)
    with pytest.raises(SignatureError, match="allowed signers"):
        verify(bundle, at_limit, missing_allowed, "test-signer")


@pytest.mark.parametrize(
    "bad_identity",
    [
        "",
        "   ",
        "-x",
        "test\x00signer",
        "test\nsigner",
        "test\rsigner",
    ],
)
def test_verify_rejects_invalid_identities_before_file_access(tmp_path, bad_identity):
    missing_bundle = tmp_path / "no-such-bundle"
    with pytest.raises(SignatureError, match="identity"):
        verify(
            missing_bundle,
            tmp_path / "missing.sig",
            tmp_path / "missing-allowed",
            bad_identity,
        )


def test_sign_and_verify_work_through_symlinked_parents_and_file_symlinks(tmp_path, signed_setup):
    bundle, key, allowed, _ = signed_setup
    link_root = tmp_path / "linked-parent"
    link_root.symlink_to(tmp_path)

    linked_bundle = link_root / bundle.relative_to(tmp_path)
    linked_key_via_parent = link_root / key.relative_to(tmp_path)
    linked_allowed_via_parent = link_root / allowed.relative_to(tmp_path)
    sig_via_parent = link_root / "parent-linked.sig"

    signed = sign(linked_bundle, linked_key_via_parent, sig_via_parent)
    assert signed["signed"] is True
    assert signed["authority"] == "ADVISORY"
    verified = verify(linked_bundle, sig_via_parent, linked_allowed_via_parent, "test-signer")
    assert verified["authenticated"] is True
    assert verified["authority"] == "ADVISORY"

    key_link = tmp_path / "key-link"
    key_link.symlink_to(key)
    allowed_link = tmp_path / "allowed-link"
    allowed_link.symlink_to(allowed)
    real_sig = tmp_path / "real-sig"
    sig_link = tmp_path / "sig-link"

    sign(bundle, key_link, real_sig)
    sig_link.symlink_to(real_sig)
    verified_links = verify(bundle, sig_link, allowed_link, "test-signer")
    assert verified_links["authenticated"] is True
    assert verified_links["authority"] == "ADVISORY"


def test_cli_exit_codes_for_missing_signature_and_bad_manifest(tmp_path, bundle_only, capsys):
    bundle, _ = bundle_only
    allowed = tmp_path / "allowed"
    allowed.write_text("placeholder", encoding="utf-8")

    # Missing signature file exits 4 (integrity), not 2.
    assert (
        main(
            [
                "verify-attestation",
                str(bundle),
                "--signature",
                str(tmp_path / "missing.sig"),
                "--allowed-signers",
                str(allowed),
                "--identity",
                "test-signer",
            ]
        )
        == 4
    )
    capsys.readouterr()

    # Symlinked manifest exits 2 (usage / BundleError).
    manifest_path = bundle / "manifest.json"
    copied = tmp_path / "manifest-copy.json"
    copied.write_bytes(manifest_path.read_bytes())
    manifest_path.unlink()
    manifest_path.symlink_to(copied)
    sig = tmp_path / "sig"
    sig.write_text("placeholder", encoding="utf-8")
    assert (
        main(
            [
                "verify-attestation",
                str(bundle),
                "--signature",
                str(sig),
                "--allowed-signers",
                str(allowed),
                "--identity",
                "test-signer",
            ]
        )
        == 2
    )
