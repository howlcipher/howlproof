"""A claimed fix requires a successful rerun of the original check."""

import hashlib
import json
from pathlib import Path

import pytest

from howlproof.config import ProofConfig
from howlproof.engine import evaluate
from howlproof.evaluators import build_registry
from howlproof.evidence import Bundle
from howlproof.model import FindingState
from howlproof.registry import Context, Evaluator, Outcome, Registry
from howlproof.reproduce import _evaluator_of, verify_fix


@pytest.mark.parametrize(
    "checks,mutated",
    [
        ([], False),
        ([{"check_id": "secrets.scan", "status": "FAILED"}], False),
        ([{"check_id": "secrets.scanner", "status": "VERIFIED"}], False),
        ([{"check_id": "secrets.scan.other", "status": "VERIFIED"}], False),
        ([{"check_id": "secrets.scan", "status": "VERIFIED"}], True),
    ],
)
def test_fix_cannot_be_verified_without_valid_original_check(
    tmp_path, monkeypatch, checks, mutated
):
    target = tmp_path / "target"
    target.mkdir()
    (target / "file.txt").write_text("changed")
    config = ProofConfig(schema_version=1, artifact="fixture")
    registry = Registry()
    monkeypatch.setattr("howlproof.reproduce.registry_has", lambda *_: True)
    monkeypatch.setattr(
        "howlproof.engine.evaluate",
        lambda **_: {
            "run_id": "new-run",
            "path": "proof",
            "findings": [],
            "checks": checks,
            "target": {
                "tree_digest_before": "new",
                "tree_digest_after": "other" if mutated else "new",
            },
        },
    )
    result = verify_fix(
        {
            "id": "HP-SEC-0001",
            "check_id": "secrets.scan",
            "fingerprint": "old",
            "adversary": "SECURITY",
        },
        "old-digest",
        target,
        config,
        registry,
        tmp_path / "proof",
    )
    assert result.outcome == FindingState.RETESTED.value


def secret_bundle(tmp_path):
    from howlproof.config import read_config
    from howlproof.engine import evaluate
    from howlproof.evaluators import build_registry

    target = tmp_path / "artifact"
    target.mkdir()
    (target / "howlproof.yaml").write_text(
        "schema_version: 1\nartifact: fixture\nprofiles: [secrets.scan]\n"
    )
    (target / "config.py").write_text("value = '" + "ghp_" + "A" * 40 + "'\n")
    result = evaluate(
        target,
        read_config(target / "howlproof.yaml"),
        build_registry(),
        tmp_path / "original-proof",
    )
    return target, result


def test_verify_cli_refuses_unchanged_target_without_original_ledger(tmp_path, capsys):
    import json

    from howlproof.cli import main

    target, bundle = secret_bundle(tmp_path)
    code = main(
        [
            "verify-fix",
            bundle["findings"][0]["id"],
            "--bundle",
            bundle["path"],
            "--target",
            str(target),
            "--evidence-root",
            str(tmp_path / "fresh-proof"),
        ]
    )
    assert code == 2
    assert "identical" in json.loads(capsys.readouterr().err)["error"]


def test_verify_cli_refuses_a_different_artifact_identity(tmp_path, capsys):
    import json

    from howlproof.cli import main

    _, bundle = secret_bundle(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    (other / "howlproof.yaml").write_text(
        "schema_version: 1\nartifact: other\nprofiles: [secrets.scan]\n"
    )
    code = main(
        [
            "verify-fix",
            bundle["findings"][0]["id"],
            "--bundle",
            bundle["path"],
            "--target",
            str(other),
            "--evidence-root",
            str(tmp_path / "fresh-proof"),
        ]
    )
    assert code == 2
    assert "artifact" in json.loads(capsys.readouterr().err)["error"]


def test_replay_cannot_confirm_evidence_after_mutating_the_original(tmp_path):
    import sys

    from howlproof.reproduce import NOT_SUPPORTED, replay

    root = tmp_path / "artifact"
    root.mkdir()
    original = root / "file.txt"
    original.write_text("before")
    command = "from pathlib import Path; " + f"Path({str(original)!r}).write_text('after')"
    finding = {
        "reproduction": {
            "steps": [
                {
                    "kind": "command",
                    "description": "unauthorized original mutation",
                    "payload": {
                        "argv": [
                            sys.executable,
                            "-c",
                            command,
                        ]
                    },
                    "expect": {"exit_code": 0},
                }
            ]
        }
    }
    result = replay(finding, root, ProofConfig(schema_version=1, artifact="fixture"))
    assert result.outcome == NOT_SUPPORTED
    assert "changed" in result.reason


def test_imported_bundle_cannot_close_an_unrelated_ledger_finding(tmp_path, capsys):
    import json

    from howlproof.cli import main
    from howlproof.ledger import Ledger
    from howlproof.model import Adversary, Confidence, Finding, Severity

    target, bundle = secret_bundle(tmp_path)
    (target / "config.py").write_text("value = None\n")
    evidence = tmp_path / "new-root"
    ledger = Ledger.open(evidence)
    unrelated = ledger.assign(
        "fixture",
        Finding(
            check_id="secrets.scan",
            adversary=Adversary.SECURITY,
            category="security",
            title="Unrelated observation",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            summary="A different fingerprint",
            evidence="fixture observation",
            rule="unrelated",
            recommended_remediation="Investigate independently",
        ),
        "other-run",
        "sha",
    )
    assert unrelated.id == bundle["findings"][0]["id"]
    code = main(
        [
            "verify-fix",
            bundle["findings"][0]["id"],
            "--bundle",
            bundle["path"],
            "--target",
            str(target),
            "--evidence-root",
            str(evidence),
            "--json",
        ]
    )
    assert code == 0
    assert not json.loads(capsys.readouterr().out)["lifecycle_recorded"]
    assert Ledger.open(evidence).get("fixture", unrelated.id)["state"] == "FOUND"


def test_verify_api_requires_an_original_tree_digest(tmp_path):
    from howlproof.reproduce import FixRefused

    with pytest.raises(FixRefused, match="digest"):
        verify_fix(
            {},
            "",
            tmp_path,
            ProofConfig(schema_version=1, artifact="fixture"),
            Registry(),
            tmp_path / "proof",
        )


class _StubEvaluator(Evaluator):
    def __init__(self, evaluator_id: str) -> None:
        self.id = evaluator_id

    def evaluate(self, context: Context) -> Outcome:
        return Outcome()


def _registry_with(*evaluator_ids: str) -> Registry:
    registry = Registry()
    for evaluator_id in evaluator_ids:
        registry.register(_StubEvaluator(evaluator_id))
    return registry


@pytest.mark.parametrize(
    "registered,check_id,expected",
    [
        (["secrets.scan"], "secrets.scan", "secrets.scan"),
        (["secrets.scan"], "secrets.scan.token", "secrets.scan"),
        (
            ["publication.manifest.consistency"],
            "publication.manifest.consistency",
            "publication.manifest.consistency",
        ),
        (
            ["publication.manifest.consistency"],
            "publication.manifest.consistency.sha256",
            "publication.manifest.consistency",
        ),
        (
            ["publication.manifest", "publication.manifest.consistency"],
            "publication.manifest.consistency",
            "publication.manifest.consistency",
        ),
        (
            ["publication.manifest.consistency", "publication.manifest"],
            "publication.manifest.consistency",
            "publication.manifest.consistency",
        ),
        (
            ["publication.manifest", "publication.manifest.consistency"],
            "publication.manifest.consistency.sha256",
            "publication.manifest.consistency",
        ),
        (
            ["publication.manifest.consistency", "publication.manifest"],
            "publication.manifest.other",
            "publication.manifest",
        ),
        (
            ["a.b", "a.b.c", "a.b.c.d"],
            "a.b.c.d.leaf",
            "a.b.c.d",
        ),
        (
            ["secrets.scan"],
            "secrets.scanner",
            "secrets.scanner",
        ),
        (
            ["publication.manifest", "publication.manifest.consist"],
            "publication.manifest.consistency",
            "publication.manifest",
        ),
        (
            ["publication.manifest.check"],
            "publication.manifest.checker",
            "publication.manifest",
        ),
        (
            ["secrets.scan"],
            "unknown.multi.segment.check",
            "unknown.multi",
        ),
        (
            [],
            "publication.manifest.consistency",
            "publication.manifest",
        ),
    ],
)
def test_evaluator_of_resolves_longest_registered_prefix(registered, check_id, expected):
    registry = _registry_with(*registered)
    assert _evaluator_of({"check_id": check_id}, registry) == expected


def test_evaluator_of_ignores_registration_order_for_unsorted_names():
    class _OrderedNamesRegistry(Registry):
        def __init__(self, names: list[str]) -> None:
            super().__init__()
            self._names = names

        def names(self) -> list[str]:
            return list(self._names)

    short_first = _OrderedNamesRegistry(
        ["publication.manifest", "publication.manifest.consistency"]
    )
    long_first = _OrderedNamesRegistry(["publication.manifest.consistency", "publication.manifest"])
    finding = {"check_id": "publication.manifest.consistency.sha256"}
    assert _evaluator_of(finding, short_first) == "publication.manifest.consistency"
    assert _evaluator_of(finding, long_first) == "publication.manifest.consistency"


@pytest.mark.parametrize(
    "finding,expected",
    [
        ({"check_id": "secrets.scan"}, "secrets.scan"),
        ({"check_id": "secrets.scan.token"}, "secrets.scan"),
        ({"check_id": "publication.manifest.consistency"}, "publication.manifest"),
        ({"check_id": None}, ""),
        ({}, ""),
    ],
)
def test_evaluator_of_falls_back_to_two_segments_without_registry(finding, expected):
    assert _evaluator_of(finding) == expected
    assert _evaluator_of(finding, None) == expected


@pytest.mark.parametrize(
    "finding",
    [
        {"check_id": ""},
        {"check_id": None},
        {},
        {"check_id": 123},
        {"check_id": True},
        {"check_id": ["a.b.c"]},
    ],
)
def test_evaluator_of_returns_empty_for_missing_or_non_string_check_id(finding):
    registry = _registry_with("secrets.scan", "publication.manifest.consistency")
    assert _evaluator_of(finding, registry) == ""
    assert _evaluator_of(finding) == ""


@pytest.mark.parametrize(
    "payload,expect,note",
    [
        ({"manifest": "MANIFEST.json"}, {"matches": False}, "no path"),
        ({"paths": ["MANIFEST.json", "README.md"]}, {"exists": True}, "no path"),
        ({"path": "", "pattern": "x"}, {"matches": False}, "no path"),
        ({"path": "seed.json", "pointer": "/a", "value": "marker"}, {"matches": True}, "write"),
        ({"path": "absent.json", "pointer": "/a", "value": "x"}, {"matches": False}, "write"),
    ],
)
def test_replay_step_without_something_to_observe_asserts_nothing(tmp_path, payload, expect, note):
    from howlproof.reproduce import NOT_SUPPORTED, replay

    (tmp_path / "seed.json").write_text('{"a": "marker"}', encoding="utf-8")
    finding = {
        "reproduction": {
            "steps": [
                {"kind": "file_probe", "description": "probe", "payload": payload, "expect": expect}
            ]
        }
    }
    result = replay(finding, tmp_path, ProofConfig(schema_version=1, artifact="fixture"))
    assert result.outcome == NOT_SUPPORTED
    [step] = result.steps
    assert step.matched is None
    assert note in step.detail["note"]


def _write_publication_fixture(root: Path, *, bad_checksum: bool) -> None:
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "SUMMARY.md": b"# Fixture Summary\n\nMinimal publication fixture.\n",
        "README.md": b"# Fixture Readme\n\nInstructions.\n",
        "post.txt": b"Verified publication post body.\n",
    }
    entries = []
    for rel_path, content in files.items():
        (root / rel_path).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        if bad_checksum and rel_path == "post.txt":
            digest = "0" * 64
        entries.append(
            {
                "path": rel_path,
                "size_bytes": len(content),
                "sha256": digest,
            }
        )
    manifest = {
        "campaign": "FIXTURE_PUBLICATION",
        "files_count": len(entries),
        "files": entries,
    }
    (root / "MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def test_verify_fix_resolves_three_segment_publication_evaluator(tmp_path):
    target = tmp_path / "publication-target"
    _write_publication_fixture(target, bad_checksum=True)

    config = ProofConfig(
        schema_version=1,
        artifact="publication-fixture",
        profiles=["publication"],
    )
    registry = build_registry()
    initial = evaluate(
        target_root=target,
        config=config,
        registry=registry,
        evidence_root=tmp_path / "initial-proof",
    )

    initial_checks = {c["check_id"]: c for c in initial["checks"]}
    assert initial_checks["publication.manifest.consistency"]["status"] == "FAILED"
    matching_findings = [
        f for f in initial["findings"] if f["check_id"] == "publication.manifest.consistency"
    ]
    assert len(matching_findings) == 1
    finding = matching_findings[0]
    original_digest = initial["target"]["tree_digest_before"]
    assert original_digest

    _write_publication_fixture(target, bad_checksum=False)

    fix_result = verify_fix(
        finding=finding,
        recorded_tree_digest=original_digest,
        target_root=target,
        config=config,
        registry=registry,
        evidence_root=tmp_path / "verify-proof",
    )

    assert fix_result.outcome == FindingState.VERIFIED_FIXED.value
    assert fix_result.still_present is False
    assert fix_result.detail["evaluator"] == "publication.manifest.consistency"
    assert fix_result.detail["checks"] == ["publication.manifest.consistency"]

    rerun_bundle = Bundle.load(Path(fix_result.detail["path"]))
    rerun_checks = {c["check_id"]: c for c in rerun_bundle["result"]["checks"]}
    assert list(rerun_checks) == ["publication.manifest.consistency"]
    assert rerun_checks["publication.manifest.consistency"]["status"] == "VERIFIED"


def test_verify_fix_reports_retested_when_three_segment_publication_defect_remains(tmp_path):
    target = tmp_path / "publication-target-unfixed"
    _write_publication_fixture(target, bad_checksum=True)

    config = ProofConfig(
        schema_version=1,
        artifact="publication-fixture",
        profiles=["publication"],
    )
    registry = build_registry()
    initial = evaluate(
        target_root=target,
        config=config,
        registry=registry,
        evidence_root=tmp_path / "initial-proof",
    )

    initial_checks = {c["check_id"]: c for c in initial["checks"]}
    assert initial_checks["publication.manifest.consistency"]["status"] == "FAILED"
    matching_findings = [
        f for f in initial["findings"] if f["check_id"] == "publication.manifest.consistency"
    ]
    assert len(matching_findings) == 1
    finding = matching_findings[0]
    original_digest = initial["target"]["tree_digest_before"]
    assert original_digest

    manifest_path = target / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["campaign"] = "FIXTURE_PUBLICATION_UPDATED"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    fix_result = verify_fix(
        finding=finding,
        recorded_tree_digest=original_digest,
        target_root=target,
        config=config,
        registry=registry,
        evidence_root=tmp_path / "verify-proof",
    )

    assert fix_result.detail["current_tree_digest"] != original_digest
    assert fix_result.outcome == FindingState.RETESTED.value
    assert fix_result.still_present is True
    assert fix_result.detail["evaluator"] == "publication.manifest.consistency"
    assert fix_result.detail["checks"] == ["publication.manifest.consistency"]

    rerun_bundle = Bundle.load(Path(fix_result.detail["path"]))
    rerun_checks = {c["check_id"]: c for c in rerun_bundle["result"]["checks"]}
    assert list(rerun_checks) == ["publication.manifest.consistency"]
    assert rerun_checks["publication.manifest.consistency"]["status"] == "FAILED"
