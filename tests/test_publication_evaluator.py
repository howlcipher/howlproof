"""Tests for publication package integrity and manifest consistency evaluators."""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from howlproof.config import ProofConfig
from howlproof.evaluators import publication as publication_mod
from howlproof.evaluators.publication import (
    PublicationManifestConsistency,
    PublicationPackageIntegrity,
    _parse_image_dimensions,
)
from howlproof.evidence import Bundle
from howlproof.model import CheckStatus, Severity
from howlproof.registry import Context
from howlproof.target import Target


def _create_synthetic_png(width: int = 1200, height: int = 675) -> bytes:
    """Create a minimal valid PNG with exact width and height."""
    header = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + ihdr_crc
    iend_chunk = b"\x00\x00\x00\x00IEND\xaeB`\x82"
    return header + ihdr_chunk + iend_chunk


def _setup_publication_target(
    root: Path, *, modify_manifest: bool = False, bad_image: bool = False, missing_alt: bool = False
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    posts_dir = root / "POSTS" / "POST_01"
    posts_dir.mkdir(parents=True, exist_ok=True)

    summary_content = "# Season 3 Summary\n\nPublication ready."
    readme_content = "# Season 3 Campaign\n\nInstructions."
    post_content = "This is a valid technical publication post with zero fabricated claims."

    (root / "SUMMARY.md").write_text(summary_content, encoding="utf-8")
    (root / "README.md").write_text(readme_content, encoding="utf-8")
    (posts_dir / "post.txt").write_text(post_content, encoding="utf-8")

    if not missing_alt:
        (posts_dir / "alt_text.txt").write_text(
            "Detailed architectural diagram showing components.", encoding="utf-8"
        )

    img_data = b"NOT_A_VALID_PNG" if bad_image else _create_synthetic_png(1200, 675)
    (posts_dir / "image.png").write_bytes(img_data)

    files_to_track = [
        "SUMMARY.md",
        "README.md",
        "POSTS/POST_01/post.txt",
        "POSTS/POST_01/image.png",
    ]
    if not missing_alt:
        files_to_track.append("POSTS/POST_01/alt_text.txt")

    manifest_entries = []
    for rel_path in files_to_track:
        content = (root / rel_path).read_bytes()
        sha = hashlib.sha256(content).hexdigest()
        if modify_manifest and rel_path.endswith("post.txt"):
            sha = "0000000000000000000000000000000000000000000000000000000000000000"
        manifest_entries.append(
            {
                "path": rel_path,
                "size_bytes": len(content),
                "sha256": sha,
            }
        )

    manifest = {
        "campaign": "LINKEDIN_SEASON_03",
        "files_count": len(manifest_entries),
        "files": manifest_entries,
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def test_publication_evaluator_clean_package(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _setup_publication_target(root)

    target = Target.prepare(root, tmp_path / "workspace")
    context = Context(
        target,
        ProofConfig(schema_version=1, artifact="test_campaign"),
        Bundle.create(tmp_path / "proof", root),
    )

    integrity_eval = PublicationPackageIntegrity()
    app, _ = integrity_eval.applicable(context)
    assert app is True
    outcome = integrity_eval.evaluate(context)
    assert outcome.checks[0].status == CheckStatus.VERIFIED
    assert len(outcome.findings) == 0

    consistency_eval = PublicationManifestConsistency()
    app2, _ = consistency_eval.applicable(context)
    assert app2 is True
    outcome2 = consistency_eval.evaluate(context)
    assert outcome2.checks[0].status == CheckStatus.VERIFIED
    assert len(outcome2.findings) == 0


def test_publication_evaluator_corrupted_image(tmp_path: Path) -> None:
    root = tmp_path / "target_corrupt"
    _setup_publication_target(root, bad_image=True)

    target = Target.prepare(root, tmp_path / "workspace")
    context = Context(
        target,
        ProofConfig(schema_version=1, artifact="test_campaign"),
        Bundle.create(tmp_path / "proof", root),
    )

    integrity_eval = PublicationPackageIntegrity()
    outcome = integrity_eval.evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any("corrupt image format" in f.summary for f in outcome.findings)


def test_publication_evaluator_missing_alt_text(tmp_path: Path) -> None:
    root = tmp_path / "target_missing_alt"
    _setup_publication_target(root, missing_alt=True)

    target = Target.prepare(root, tmp_path / "workspace")
    context = Context(
        target,
        ProofConfig(schema_version=1, artifact="test_campaign"),
        Bundle.create(tmp_path / "proof", root),
    )

    integrity_eval = PublicationPackageIntegrity()
    outcome = integrity_eval.evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any("missing alt_text.txt" in f.summary for f in outcome.findings)


def test_publication_evaluator_manifest_sha_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "target_mismatch"
    _setup_publication_target(root, modify_manifest=True)

    target = Target.prepare(root, tmp_path / "workspace")
    context = Context(
        target,
        ProofConfig(schema_version=1, artifact="test_campaign"),
        Bundle.create(tmp_path / "proof", root),
    )

    consistency_eval = PublicationManifestConsistency()
    outcome = consistency_eval.evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert outcome.findings[0].severity == Severity.BLOCKER
    assert any("sha256 mismatch" in disc for disc in outcome.checks[0].detail["discrepancies"])


def test_publication_profile_loading_and_resolution() -> None:
    from howlproof.evaluators import build_registry
    from howlproof.model import Adversary
    from howlproof.registry import load_profiles, select

    profiles = load_profiles()
    assert "publication" in profiles
    assert profiles["publication"]["evaluators"] == [
        "publication.package.integrity",
        "publication.manifest.consistency",
    ]

    registry = build_registry()
    evaluators = select(registry, ["publication"], [Adversary.OPERATOR])
    eval_ids = [e.id for e in evaluators]
    assert "publication.package.integrity" in eval_ids
    assert "publication.manifest.consistency" in eval_ids


def _make_context(tmp_path: Path, root: Path, name: str = "case") -> Context:
    target = Target.prepare(root, tmp_path / f"workspace_{name}")
    return Context(
        target,
        ProofConfig(schema_version=1, artifact="test_campaign"),
        Bundle.create(tmp_path / f"proof_{name}", root),
    )


def _sof0_segment(width: int, height: int, *, length: int | None = None) -> bytes:
    payload = struct.pack(">BHH", 8, height, width)
    seg_len = 2 + len(payload) if length is None else length
    return b"\xff\xc0" + struct.pack(">H", seg_len) + payload


# -- Image dimension parsing tests -------------------------------------------


def test_parse_image_dimensions_jpeg_fill_bytes_and_standalone_markers() -> None:
    # Fill 0xFF bytes before APP0 and SOF0, plus standalone TEM (0x01) and RST0..RST7 (0xD0..0xD7)
    app0 = b"\xff\xff\xe0\x00\x04AB"
    standalone = b"\xff\x01" + b"".join(bytes([0xFF, m]) for m in range(0xD0, 0xD8))
    sof = b"\xff\xff\xff" + _sof0_segment(1280, 720)[1:]
    jpeg = b"\xff\xd8" + app0 + standalone + sof
    assert _parse_image_dimensions(jpeg) == (1280, 720)


def test_parse_image_dimensions_jpeg_minimal_sof_at_eof() -> None:
    # Exact SOF0 segment ending right at EOF (exercises removal of len(data) - 9 bound).
    jpeg = b"\xff\xd8" + _sof0_segment(1200, 675)
    assert _parse_image_dimensions(jpeg) == (1200, 675)


@pytest.mark.parametrize(
    "jpeg",
    [
        # Segment length < 2 (0 and 1) followed by a valid-looking SOF0
        b"\xff\xd8\xff\xe0\x00\x00" + _sof0_segment(1200, 675),
        b"\xff\xd8\xff\xe0\x00\x01" + _sof0_segment(1200, 675),
        # Segment length extending past EOF
        b"\xff\xd8\xff\xe0\x00\x20ABCD",
        # SOF segment with length < 7 (trailing EOI ensures old loop enters)
        b"\xff\xd8\xff\xc0\x00\x05\x08\x02\xa3\x04\xb0\xff\xd9",
        # Disallowed markers before SOF: 0x00, 0xD8, 0xD9, 0xDA
        b"\xff\xd8\xff\x00" + _sof0_segment(1200, 675) + b"\xff\xd9",
        b"\xff\xd8\xff\xd8" + _sof0_segment(1200, 675) + b"\xff\xd9",
        b"\xff\xd8\xff\xd9" + _sof0_segment(1200, 675) + b"\xff\xd9",
        b"\xff\xd8\xff\xda" + _sof0_segment(1200, 675) + b"\xff\xd9",
        # Trailing fill bytes / truncated length
        b"\xff\xd8\xff\xff",
        b"\xff\xd8\xff\xe0\x00",
        # Zero width or zero height in JPEG SOF (trailing EOI ensures old loop enters)
        b"\xff\xd8" + _sof0_segment(0, 675) + b"\xff\xd9",
        b"\xff\xd8" + _sof0_segment(1200, 0) + b"\xff\xd9",
    ],
)
def test_parse_image_dimensions_rejects_malformed_jpeg(jpeg: bytes) -> None:
    assert _parse_image_dimensions(jpeg) is None


@pytest.mark.parametrize("dims", [(0, 675), (1200, 0), (0, 0)])
def test_parse_image_dimensions_rejects_zero_png(dims: tuple[int, int]) -> None:
    assert _parse_image_dimensions(_create_synthetic_png(*dims)) is None


def test_package_integrity_rejects_zero_dimension_png(tmp_path: Path) -> None:
    root = tmp_path / "zero_png"
    _setup_publication_target(root)
    (root / "POSTS" / "POST_01" / "image.png").write_bytes(_create_synthetic_png(0, 675))

    context = _make_context(tmp_path, root)
    outcome = PublicationPackageIntegrity().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any("corrupt image format" in f.summary for f in outcome.findings)


# -- Strict JSON and unparseable manifest tests ------------------------------


@pytest.mark.parametrize(
    "raw_json",
    [
        '{"files": [], "score": NaN}',
        '{"files": [], "score": Infinity}',
        '{"files": [], "score": -Infinity}',
        '{"files": [], "score": 1e309}',
        '{"files": [], "score": -1e309}',
    ],
)
def test_manifest_rejects_non_finite_json_numbers(tmp_path: Path, raw_json: str) -> None:
    with pytest.raises(ValueError):
        publication_mod._loads_strict_json(raw_json)

    root = tmp_path / "non_finite"
    _setup_publication_target(root)
    (root / "MANIFEST.json").write_text(raw_json, encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert len(outcome.findings) == 1
    assert outcome.findings[0].severity == Severity.BLOCKER
    assert outcome.findings[0].rule == "publication.manifest.invalid_json"


def test_manifest_handles_recursion_error_deterministically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(publication_mod.json, "loads", _boom)

    with pytest.raises(ValueError):
        publication_mod._loads_strict_json("{}")

    root = tmp_path / "deep"
    _setup_publication_target(root)
    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert len(outcome.findings) == 1
    assert outcome.findings[0].rule == "publication.manifest.invalid_json"


def test_manifest_handles_unreadable_manifest_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "unreadable"
    _setup_publication_target(root)
    context = _make_context(tmp_path, root)

    def _fail_read_text(self: Target, relative: str, limit: int = 4_000_000) -> str:
        raise OSError("permission denied")

    monkeypatch.setattr(Target, "read_text", _fail_read_text)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert len(outcome.findings) == 1
    assert outcome.findings[0].rule == "publication.manifest.invalid_json"
    assert "permission denied" in outcome.findings[0].evidence


@pytest.mark.parametrize("raw_json", ["[]", "123", '"x"', "null", "true"])
def test_manifest_rejects_non_object_top_level_json(tmp_path: Path, raw_json: str) -> None:
    root = tmp_path / "non_object"
    _setup_publication_target(root)
    (root / "MANIFEST.json").write_text(raw_json, encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert len(outcome.findings) == 1
    assert outcome.findings[0].rule == "publication.manifest.invalid_json"


# -- Manifest `files` shape tests --------------------------------------------


@pytest.mark.parametrize(
    "files_payload",
    [
        None,
        "x",
        5,
        ["a"],
        [None],
        [{}],
        [{"path": 123}],
        {"SUMMARY.md": None},
        {"SUMMARY.md": 5},
    ],
)
def test_manifest_rejects_malformed_files_shapes(tmp_path: Path, files_payload: Any) -> None:
    root = tmp_path / "bad_files"
    root.mkdir(parents=True, exist_ok=True)
    (root / "MANIFEST.json").write_text(json.dumps({"files": files_payload}), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert outcome.findings[0].rule == "publication.manifest.mismatch"
    discrepancies = outcome.checks[0].detail["discrepancies"]
    assert discrepancies
    assert any("malformed" in d.lower() or "files" in d.lower() for d in discrepancies)


# -- Path validation, no rewriting, normalization, and overlong paths --------


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        ".",
        "./",
        "/etc/passwd",
        "../secret",
        "a/../b",
        "a\\b",
        "a\x00b",
        "\ud800",
    ],
)
def test_manifest_rejects_unsafe_paths_before_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_path: str
) -> None:
    root = tmp_path / "unsafe_path"
    root.mkdir(parents=True, exist_ok=True)
    (root / "SUMMARY.md").write_text("ok", encoding="utf-8")
    # json.dumps escapes surrogates like \ud800 as ASCII \ud800 so the file is valid UTF-8.
    (root / "MANIFEST.json").write_text(
        json.dumps({"files": [{"path": bad_path}]}), encoding="utf-8"
    )

    context = _make_context(tmp_path, root)
    seen_exists: list[str] = []
    real_exists = Target.exists

    def _spy_exists(self: Target, relative: str) -> bool:
        seen_exists.append(relative)
        return real_exists(self, relative)

    monkeypatch.setattr(Target, "exists", _spy_exists)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert bad_path not in seen_exists
    assert seen_exists == []
    assert any("unsafe" in d.lower() for d in outcome.checks[0].detail["discrepancies"])


def test_manifest_does_not_rewrite_parent_escape_to_sibling_file(tmp_path: Path) -> None:
    root = tmp_path / "no_rewrite_secret"
    root.mkdir(parents=True, exist_ok=True)
    content = b"top secret"
    (root / "secret").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "../secret",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    discrepancies = outcome.checks[0].detail["discrepancies"]
    assert any("unsafe" in d.lower() for d in discrepancies)
    assert any("omitted from manifest" in d and "secret" in d for d in discrepancies)


def test_manifest_does_not_strip_leading_dot_from_dotfile(tmp_path: Path) -> None:
    root = tmp_path / "no_rewrite_env"
    root.mkdir(parents=True, exist_ok=True)
    content = b"KEY=1\n"
    (root / "env").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "./.env",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    discrepancies = outcome.checks[0].detail["discrepancies"]
    assert any("declared file missing on disk: .env" in d for d in discrepancies)


def test_manifest_valid_normalization_and_real_dotfile(tmp_path: Path) -> None:
    root = tmp_path / "valid_norm"
    _setup_publication_target(root)
    env_bytes = b"MODE=release\n"
    (root / ".env").write_bytes(env_bytes)

    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"] == "SUMMARY.md":
            entry["path"] = "./SUMMARY.md"
        elif entry["path"] == "POSTS/POST_01/post.txt":
            entry["path"] = "POSTS//POST_01/./post.txt"
    manifest["files"].append(
        {
            "path": "./.env",
            "size_bytes": len(env_bytes),
            "sha256": hashlib.sha256(env_bytes).hexdigest(),
        }
    )
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.VERIFIED
    assert outcome.findings == []


def test_manifest_overlong_path_reports_discrepancy_not_exception(tmp_path: Path) -> None:
    root = tmp_path / "overlong"
    root.mkdir(parents=True, exist_ok=True)
    (root / "MANIFEST.json").write_text(
        json.dumps({"files": [{"path": "x" * 5000}]}), encoding="utf-8"
    )

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert outcome.checks[0].detail["discrepancies"]


# -- Size, SHA, and verified_count validation tests --------------------------


@pytest.mark.parametrize("bad_size", [True, "1", "12", 1.0, -1, []])
def test_manifest_rejects_invalid_size_values(tmp_path: Path, bad_size: Any) -> None:
    root = tmp_path / "bad_size"
    root.mkdir(parents=True, exist_ok=True)
    content = b"a"
    (root / "a.txt").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "a.txt",
                "size_bytes": bad_size,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any("invalid declared size" in d for d in outcome.checks[0].detail["discrepancies"])


def test_manifest_accepts_zero_size_empty_file(tmp_path: Path) -> None:
    root = tmp_path / "empty_file"
    root.mkdir(parents=True, exist_ok=True)
    (root / "empty.txt").write_bytes(b"")
    manifest = {
        "files": [
            {
                "path": "empty.txt",
                "size_bytes": 0,
                "sha256": hashlib.sha256(b"").hexdigest(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.VERIFIED
    assert outcome.findings == []


@pytest.mark.parametrize(
    "bad_sha",
    [
        123,
        True,
        [],
        "",
        "a" * 63,
        "g" * 64,
        "a" * 64 + "\n",
    ],
)
def test_manifest_rejects_invalid_sha_values(tmp_path: Path, bad_sha: Any) -> None:
    root = tmp_path / "bad_sha"
    root.mkdir(parents=True, exist_ok=True)
    content = b"hello"
    (root / "a.txt").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "a.txt",
                "size_bytes": len(content),
                "sha256": bad_sha,
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any("invalid declared sha256" in d for d in outcome.checks[0].detail["discrepancies"])


def test_manifest_accepts_uppercase_valid_sha(tmp_path: Path) -> None:
    root = tmp_path / "upper_sha"
    root.mkdir(parents=True, exist_ok=True)
    content = b"hello"
    (root / "a.txt").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "a.txt",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest().upper(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.VERIFIED
    assert outcome.findings == []


def test_manifest_verified_count_tracks_each_file_independently(tmp_path: Path) -> None:
    root = tmp_path / "count_check"
    (root / "notes").mkdir(parents=True, exist_ok=True)
    bad_bytes = b"note body"
    good_bytes = b"root body"
    (root / "notes" / "a.md").write_bytes(bad_bytes)
    (root / "a.md").write_bytes(good_bytes)
    manifest = {
        "files": [
            {
                "path": "notes/a.md",
                "size_bytes": len(bad_bytes),
                "sha256": "0" * 64,
            },
            {
                "path": "a.md",
                "size_bytes": len(good_bytes),
                "sha256": hashlib.sha256(good_bytes).hexdigest(),
            },
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    evidence_path = context.bundle.path / outcome.checks[0].evidence_refs[0]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["declared_count"] == 2
    assert evidence["verified_count"] == 1


def test_manifest_checks_duplicate_normalized_entries_without_overwrite(tmp_path: Path) -> None:
    root = tmp_path / "dup_norm"
    root.mkdir(parents=True, exist_ok=True)
    content = b"duplicate entry"
    (root / "a.txt").write_bytes(content)
    manifest = {
        "files": [
            {"path": "a.txt", "size_bytes": len(content), "sha256": "0" * 64},
            {
                "path": "./a.txt",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            },
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    evidence_path = context.bundle.path / outcome.checks[0].evidence_refs[0]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["declared_count"] == 2
    assert evidence["verified_count"] == 1


def test_manifest_handles_unreadable_declared_file_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "read_err"
    root.mkdir(parents=True, exist_ok=True)
    content = b"hello"
    (root / "a.txt").write_bytes(content)
    manifest = {
        "files": [
            {
                "path": "a.txt",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        ]
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    context = _make_context(tmp_path, root)

    def _fail_read_bytes(self: Target, relative: str, limit: int = 4_000_000) -> bytes:
        raise OSError("input/output error")

    monkeypatch.setattr(Target, "read_bytes", _fail_read_bytes)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    assert any(
        "declared file cannot be read" in d for d in outcome.checks[0].detail["discrepancies"]
    )


def test_manifest_dict_form_and_explicit_null_metadata_fields(tmp_path: Path) -> None:
    root = tmp_path / "dict_form"
    root.mkdir(parents=True, exist_ok=True)
    a_bytes = b"alpha"
    b_bytes = b"beta"
    (root / "a.txt").write_bytes(a_bytes)
    (root / "b.txt").write_bytes(b_bytes)
    manifest = {
        "files": {
            "./a.txt": hashlib.sha256(a_bytes).hexdigest(),
            "b.txt": {"size_bytes": None, "sha256": None},
        }
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.VERIFIED
    assert outcome.findings == []


def test_manifest_absent_files_key_behaves_as_empty_list(tmp_path: Path) -> None:
    root = tmp_path / "absent_files"
    root.mkdir(parents=True, exist_ok=True)
    (root / "SUMMARY.md").write_text("ok", encoding="utf-8")
    (root / "MANIFEST.json").write_text("{}", encoding="utf-8")

    context = _make_context(tmp_path, root)
    outcome = PublicationManifestConsistency().evaluate(context)
    assert outcome.checks[0].status == CheckStatus.FAILED
    discrepancies = outcome.checks[0].detail["discrepancies"]
    assert len(discrepancies) == 1
    assert "omitted from manifest" in discrepancies[0]
