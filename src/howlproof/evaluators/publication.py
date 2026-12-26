"""Publication package integrity and manifest consistency verification."""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
from pathlib import Path, PurePosixPath
from typing import Any

from howlproof.model import (
    Adversary,
    Confidence,
    Reproduction,
    ReproductionStep,
    Severity,
)
from howlproof.registry import Context, Evaluator, Outcome

REQUIRED_ROOT_FILES = ("MANIFEST.json", "SUMMARY.md", "README.md")
MIN_IMAGE_WIDTH = 1200
MIN_IMAGE_HEIGHT = 675
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7})
_SHA256_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")


def _parse_image_dimensions(data: bytes) -> tuple[int, int] | None:
    """Deterministically parse image width and height from PNG or JPEG headers."""
    if len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n"):
        if data[12:16] == b"IHDR":
            width, height = struct.unpack(">II", data[16:24])
            if width == 0 or height == 0:
                return None
            return width, height
        return None
    if len(data) >= 4 and data.startswith(b"\xff\xd8"):
        offset = 2
        total = len(data)
        while offset < total:
            if data[offset] != 0xFF:
                return None
            while offset < total and data[offset] == 0xFF:
                offset += 1
            if offset >= total:
                return None
            marker = data[offset]
            offset += 1
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                continue
            if marker in (0x00, 0xD8, 0xD9, 0xDA):
                return None
            if offset + 2 > total:
                return None
            (length,) = struct.unpack(">H", data[offset : offset + 2])
            if length < 2 or offset + length > total:
                return None
            if marker in _JPEG_SOF_MARKERS:
                if length < 7:
                    return None
                _, height, width = struct.unpack(">BHH", data[offset + 2 : offset + 7])
                if width == 0 or height == 0:
                    return None
                return width, height
            offset += length
    return None


def _loads_strict_json(raw: str) -> Any:
    """Parse JSON while rejecting non-finite numbers and excessive nesting."""

    def no_special_float(token: str) -> Any:
        raise ValueError(f"unsupported JSON number token: {token}")

    def finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"non-finite JSON float: {token}")
        return value

    try:
        return json.loads(
            raw,
            parse_constant=no_special_float,
            parse_float=finite_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON exceeds maximum nesting depth") from exc


def _normalize_manifest_path(raw: str) -> str | None:
    """Normalize a manifest-declared relative POSIX path, or return None if unsafe."""
    if "\\" in raw or "\x00" in raw:
        return None
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        return None
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return None
    return str(path)


def _shown(value: Any, limit: int = 120) -> str:
    """Format a manifest value concisely for discrepancy messages."""
    if isinstance(value, (dict, list, tuple, set)):
        return type(value).__name__
    rendered = repr(value)
    if len(rendered) > limit:
        return rendered[: limit - 3] + "..."
    return rendered


class PublicationPackageIntegrity(Evaluator):
    """Check structural integrity of publication packages.

    Verifies:
    1. Required root files (MANIFEST.json, SUMMARY.md, README.md).
    2. Safe relative paths (no directory traversal or absolute escapes).
    3. Valid UTF-8 encoding across text artifacts.
    4. Valid image decode, magic signatures, and publication-ready dimensions.
    5. Alt-text presence for every illustrated post.
    """

    id = "publication.package.integrity"
    version = "1"
    adversary = Adversary.OPERATOR

    def applicable(self, context: Context) -> tuple[bool, str]:
        if context.target.exists("MANIFEST.json") or context.target.exists("SUMMARY.md"):
            return True, ""
        posts = [n for n in context.target.names if n.startswith("POSTS/")]
        if posts:
            return True, ""
        return False, "no publication manifest, summary, or POSTS directory present"

    def evaluate(self, context: Context) -> Outcome:
        problems: list[str] = []
        observed: dict[str, Any] = {"files_checked": len(context.target.names)}

        # 1. Required root files
        missing_root = [req for req in REQUIRED_ROOT_FILES if not context.target.exists(req)]
        if missing_root:
            problems.append(f"missing required root files: {', '.join(missing_root)}")

        # 2. Safe relative paths
        for name in context.target.names:
            p = Path(name)
            if p.is_absolute() or ".." in p.parts:
                problems.append(f"unsafe path detected: {name}")

        # 3. UTF-8 encoding check
        text_extensions = (".txt", ".md", ".json", ".csv", ".yaml", ".yml")
        encoding_errors: list[str] = []
        for name in context.target.names:
            if any(name.endswith(ext) for ext in text_extensions):
                try:
                    raw = context.target.read_bytes(name)
                    raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    encoding_errors.append(f"{name}: {exc}")
        if encoding_errors:
            err_summary = ", ".join(encoding_errors[:3])
            problems.append(
                f"{len(encoding_errors)} text files contain invalid UTF-8: {err_summary}"
            )

        # 4. Image decoding, dimensions, and magic headers
        image_extensions = (".png", ".jpg", ".jpeg")
        images = [
            n
            for n in context.target.names
            if any(n.lower().endswith(ext) for ext in image_extensions)
        ]
        observed["image_count"] = len(images)
        image_details: list[dict[str, Any]] = []

        for img_name in images:
            img_bytes = context.target.read_bytes(img_name)
            if not img_bytes:
                problems.append(f"empty image file: {img_name}")
                continue

            dims = _parse_image_dimensions(img_bytes)
            if dims is None:
                problems.append(f"invalid or corrupt image format: {img_name}")
                continue

            width, height = dims
            image_details.append({"path": img_name, "width": width, "height": height})
            if width < MIN_IMAGE_WIDTH or height < MIN_IMAGE_HEIGHT:
                problems.append(
                    f"image {img_name} dimensions ({width}x{height}) "
                    f"below required minimum ({MIN_IMAGE_WIDTH}x{MIN_IMAGE_HEIGHT})"
                )

        observed["images"] = image_details

        # 5. Alt-text presence for illustrated posts
        post_dirs: set[str] = set()
        for img in images:
            if "/" in img:
                parent = str(Path(img).parent)
                post_dirs.add(parent)

        missing_alt: list[str] = []
        for pdir in sorted(post_dirs):
            alt_candidates = [f"{pdir}/alt_text.txt", f"{pdir}/image_alt.txt"]
            alt_found = next((c for c in alt_candidates if context.target.exists(c)), None)
            if not alt_found:
                missing_alt.append(pdir)
            else:
                alt_content = context.target.read_text(alt_found).strip()
                if len(alt_content) < 10:
                    problems.append(f"alt text in {alt_found} is trivially short (< 10 chars)")

        if missing_alt:
            missing_dirs = ", ".join(missing_alt)
            problems.append(
                f"missing alt_text.txt or image_alt.txt in illustrated posts: {missing_dirs}"
            )

        ref = context.save_evidence_json(self.id, "package_integrity.json", observed)
        limitation = (
            "validates required package layout, path safety, text encoding, image headers,"
            " dimensions, and accessibility metadata on disk; does not evaluate stylistic prose."
        )

        if problems:
            return Outcome(
                checks=[
                    self.failed(
                        f"{len(problems)} publication package integrity issues detected",
                        limitation,
                        evidence_refs=[ref],
                        detail={"problems": problems},
                    )
                ],
                findings=[
                    self.finding(
                        title="Publication package contains integrity or accessibility defects",
                        category="correctness",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        summary="; ".join(problems),
                        evidence=json.dumps({"problems": problems, "observed": observed}, indent=2),
                        remediation=(
                            "Ensure required files exist, images are valid (width>=1200, "
                            "height>=675), text files use valid UTF-8, and alt text is supplied."
                        ),
                        rule="publication.package.defect",
                        reproduction=Reproduction(
                            summary="Inspect package root and post folders.",
                            steps=[
                                ReproductionStep(
                                    description="Check required root files and image integrity",
                                    kind="file_probe",
                                    payload={"paths": list(REQUIRED_ROOT_FILES)},
                                    expect={"exists": True},
                                )
                            ],
                        ),
                    )
                ],
            )

        return Outcome(
            checks=[
                self.verified(
                    f"publication package layout verified ({len(context.target.names)} files, "
                    f"{len(images)} images)",
                    limitation,
                    evidence_refs=[ref],
                    detail=observed,
                )
            ]
        )


class PublicationManifestConsistency(Evaluator):
    """Check consistency between MANIFEST.json and disk files.

    Verifies:
    1. MANIFEST.json exists and contains valid JSON.
    2. Every declared file exists on disk.
    3. File size matches declared size.
    4. SHA-256 matches declared digest.
    5. No extraneous untracked content files exist outside manifest.
    """

    id = "publication.manifest.consistency"
    version = "1"
    adversary = Adversary.OPERATOR

    def applicable(self, context: Context) -> tuple[bool, str]:
        if context.target.exists("MANIFEST.json"):
            return True, ""
        return False, "MANIFEST.json is absent"

    def _invalid_manifest_outcome(self, reason: str, raw_manifest: str) -> Outcome:
        return Outcome(
            checks=[
                self.failed(
                    f"MANIFEST.json cannot be parsed: {reason}",
                    "requires valid JSON MANIFEST.json",
                )
            ],
            findings=[
                self.finding(
                    title="MANIFEST.json is unparseable",
                    category="correctness",
                    severity=Severity.BLOCKER,
                    confidence=Confidence.CONFIRMED,
                    summary=reason,
                    evidence=raw_manifest[:1000] or reason,
                    remediation="Generate a valid JSON manifest.",
                    rule="publication.manifest.invalid_json",
                    reproduction=Reproduction(
                        summary="Parse MANIFEST.json.",
                        steps=[
                            ReproductionStep(
                                description="Parse MANIFEST.json as JSON",
                                kind="file_probe",
                                payload={"path": "MANIFEST.json"},
                                expect={"valid_json": False},
                            )
                        ],
                    ),
                )
            ],
        )

    def evaluate(self, context: Context) -> Outcome:
        raw_manifest = ""
        try:
            raw_manifest = context.target.read_text("MANIFEST.json")
            manifest_data = _loads_strict_json(raw_manifest)
        except (ValueError, UnicodeDecodeError, OSError) as exc:
            return self._invalid_manifest_outcome(str(exc), raw_manifest)
        if not isinstance(manifest_data, dict):
            return self._invalid_manifest_outcome(
                f"MANIFEST.json must be a JSON object, got {type(manifest_data).__name__}",
                raw_manifest,
            )

        discrepancies: list[str] = []
        declared_entries: list[tuple[str, dict[str, Any]]] = []
        declared_count = 0

        if "files" not in manifest_data:
            files_entry: Any = []
        else:
            files_entry = manifest_data["files"]

        if isinstance(files_entry, list):
            declared_count = len(files_entry)
            for index, item in enumerate(files_entry):
                if not isinstance(item, dict):
                    discrepancies.append(
                        f"malformed manifest entry at index {index}: "
                        f"expected object, got {_shown(item)}"
                    )
                    continue
                raw_path = item.get("path")
                if not isinstance(raw_path, str):
                    discrepancies.append(
                        f"malformed manifest entry at index {index}: "
                        f"missing or non-string path ({_shown(raw_path)})"
                    )
                    continue
                norm_path = _normalize_manifest_path(raw_path)
                if norm_path is None:
                    discrepancies.append(
                        f"unsafe manifest path at index {index}: {_shown(raw_path)}"
                    )
                    continue
                declared_entries.append((norm_path, item))
        elif isinstance(files_entry, dict):
            declared_count = len(files_entry)
            for path_key, item in files_entry.items():
                norm_path = (
                    _normalize_manifest_path(path_key) if isinstance(path_key, str) else None
                )
                if norm_path is None:
                    discrepancies.append(f"unsafe manifest path: {_shown(path_key)}")
                    continue
                if isinstance(item, dict):
                    declared_entries.append((norm_path, item))
                elif isinstance(item, str):
                    declared_entries.append((norm_path, {"sha256": item}))
                else:
                    discrepancies.append(
                        f"malformed manifest entry for {norm_path}: "
                        f"expected object or sha256 string, got {_shown(item)}"
                    )
        else:
            discrepancies.append(
                f"manifest 'files' field must be a list or object, got {_shown(files_entry)}"
            )

        observed_results: dict[str, Any] = {
            "declared_count": declared_count,
            "verified_count": 0,
            "mismatches": [],
        }

        # Check declared files
        for norm_path, meta in declared_entries:
            file_ok = True
            display_path = norm_path if len(norm_path) <= 200 else _shown(norm_path)
            try:
                if not context.target.exists(norm_path):
                    discrepancies.append(f"declared file missing on disk: {display_path}")
                    continue
                content = context.target.read_bytes(norm_path)
            except OSError as exc:
                discrepancies.append(f"declared file cannot be read: {display_path} ({exc})")
                continue

            actual_size = len(content)
            actual_sha = hashlib.sha256(content).hexdigest()

            expected_size = meta.get("size_bytes", meta.get("size"))
            expected_sha = meta.get("sha256")

            if expected_size is not None:
                if type(expected_size) is not int or expected_size < 0:
                    discrepancies.append(
                        f"invalid declared size for {display_path}: {_shown(expected_size)}"
                    )
                    file_ok = False
                elif expected_size != actual_size:
                    discrepancies.append(
                        f"size mismatch for {display_path}: "
                        f"expected {expected_size}, got {actual_size}"
                    )
                    file_ok = False

            if expected_sha is not None:
                if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.fullmatch(expected_sha):
                    discrepancies.append(
                        f"invalid declared sha256 for {display_path}: {_shown(expected_sha)}"
                    )
                    file_ok = False
                elif expected_sha.lower() != actual_sha.lower():
                    discrepancies.append(
                        f"sha256 mismatch for {display_path}: "
                        f"expected {expected_sha}, got {actual_sha}"
                    )
                    file_ok = False

            if file_ok:
                observed_results["verified_count"] += 1

        # Check for untracked content files
        declared_paths = {norm_path for norm_path, _ in declared_entries}
        ignored_names = {
            "MANIFEST.json",
            ".howlproof.json",
            "proof.json",
            "evidence.json",
        }
        untracked = [
            n
            for n in context.target.names
            if str(PurePosixPath(n)) not in declared_paths
            and Path(n).name not in ignored_names
            and not n.startswith(".")
        ]
        if untracked:
            omitted = ", ".join(untracked[:5])
            discrepancies.append(
                f"{len(untracked)} files exist on disk but are omitted from manifest: {omitted}"
            )

        ref = context.save_evidence_json(self.id, "manifest_consistency.json", observed_results)
        limitation = (
            "verifies cryptographic digest (SHA-256) and exact byte lengths of files declared "
            "in MANIFEST.json against disk copies; does not attest to external publication status."
        )

        if discrepancies:
            observed_results["mismatches"] = discrepancies
            return Outcome(
                checks=[
                    self.failed(
                        f"manifest check failed with {len(discrepancies)} discrepancies",
                        limitation,
                        evidence_refs=[ref],
                        detail={"discrepancies": discrepancies},
                    )
                ],
                findings=[
                    self.finding(
                        title="Publication manifest does not match disk contents",
                        category="correctness",
                        severity=Severity.BLOCKER,
                        confidence=Confidence.CONFIRMED,
                        summary="; ".join(discrepancies),
                        evidence=json.dumps({"discrepancies": discrepancies}, indent=2),
                        remediation=(
                            "Re-run manifest generation to record accurate hashes and file sizes."
                        ),
                        rule="publication.manifest.mismatch",
                        reproduction=Reproduction(
                            summary="Verify disk files against manifest digests.",
                            steps=[
                                ReproductionStep(
                                    description="Check file hashes against manifest",
                                    kind="file_probe",
                                    payload={"manifest": "MANIFEST.json"},
                                    expect={"matches": False},
                                )
                            ],
                        ),
                    )
                ],
            )

        return Outcome(
            checks=[
                self.verified(
                    f"all {declared_count} manifest entries match disk files and "
                    "SHA-256 digests exactly",
                    limitation,
                    evidence_refs=[ref],
                    detail=observed_results,
                )
            ]
        )


EVALUATORS: list[Evaluator] = [
    PublicationPackageIntegrity(),
    PublicationManifestConsistency(),
]
