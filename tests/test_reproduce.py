"""A claimed fix requires a successful rerun of the original check."""

import hashlib
import json
from pathlib import Path
from typing import Any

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


def _replay(tmp_path: Path, *steps: Any, requires_service: bool = False):
    from howlproof.reproduce import replay

    root = tmp_path / "target"
    root.mkdir(exist_ok=True)
    if not any(root.iterdir()):
        (root / "sample.txt").write_text("alpha\nbeta\n", encoding="utf-8")
    finding = {
        "reproduction": {
            "requires_service": requires_service,
            "steps": list(steps),
        }
    }
    return replay(finding, root, ProofConfig(schema_version=1, artifact="fixture"))


class _StubService:
    def __init__(self, _context, *, base_url: str = "http://127.0.0.1:18080") -> None:
        self.running = True
        self.note = ""
        self.base_url = base_url

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None


@pytest.mark.parametrize(
    "finding",
    [
        None,
        [],
        "not-a-finding",
        123,
        {"reproduction": []},
        {"reproduction": "not-a-dict"},
        {"reproduction": 42},
        {"reproduction": True},
        {"reproduction": {"steps": {}}},
        {"reproduction": {"steps": "not-a-list"}},
        {"reproduction": {"steps": None}},
        {"reproduction": {"summary": "missing steps key"}},
        {"reproduction": {"steps": ["not-a-dict"]}},
        {"reproduction": {"steps": [123]}},
        {"reproduction": {"steps": [None]}},
        {"reproduction": {"steps": [{}]}},
        {"reproduction": {"steps": [{"kind": None}]}},
        {"reproduction": {"steps": [{"kind": 123}]}},
        {"reproduction": {"steps": [{"kind": ""}]}},
        {"reproduction": {"steps": [{"kind": ["command"]}]}},
        {"reproduction": {"steps": [{"kind": "command", "payload": []}]}},
        {"reproduction": {"steps": [{"kind": "command", "payload": "echo hi"}]}},
        {
            "reproduction": {
                "steps": [{"kind": "command", "payload": {"argv": ["x"]}, "expect": []}]
            }
        },
        {
            "reproduction": {
                "steps": [{"kind": "command", "payload": {"argv": ["x"]}, "expect": "bad"}]
            }
        },
    ],
)
def test_replay_rejects_malformed_structures(tmp_path, finding):
    from howlproof.reproduce import NOT_SUPPORTED, replay

    result = replay(finding, tmp_path, ProofConfig(schema_version=1, artifact="fixture"))
    assert result.outcome == NOT_SUPPORTED
    assert result.steps == []


@pytest.mark.parametrize(
    "payload,expect",
    [
        ({"argv": "echo hi"}, {"exit_code": 0}),
        ({"argv": []}, {"exit_code": 0}),
        ({}, {"exit_code": 0}),
        ({"argv": None}, {"exit_code": 0}),
        ({"argv": ["echo", 1]}, {"exit_code": 0}),
        ({"argv": [True]}, {"exit_code": 0}),
        ({"argv": ["echo", "hi"]}, {"exit_code": True}),
        ({"argv": ["echo", "hi"]}, {"exit_code": False}),
        ({"argv": ["echo", "hi"]}, {"exit_code": "0"}),
        ({"argv": ["echo", "hi"]}, {"stdout_contains": 123}),
        ({"argv": ["echo", "hi"]}, {"stdout_contains": ["hi"]}),
        ({"argv": ["echo", "hi"]}, {"stdout_not_contains": 123}),
        ({"argv": ["echo", "hi"]}, {"stdout_not_contains": None}),
        ({"argv": ["echo", "hi"]}, {"unknown_key": 0}),
    ],
)
def test_replay_rejects_malformed_command_fields(tmp_path, payload, expect):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {"kind": "command", "description": "cmd", "payload": payload, "expect": expect},
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")
    assert "step 1" in result.reason.lower()


def test_replay_preflight_prevents_side_effects_from_earlier_steps(tmp_path):
    import sys

    from howlproof.reproduce import NOT_SUPPORTED

    marker = tmp_path / "side-effect-marker.txt"
    write_cmd = f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')"
    result = _replay(
        tmp_path,
        {
            "kind": "command",
            "description": "would write marker",
            "payload": {"argv": [sys.executable, "-c", write_cmd]},
            "expect": {"exit_code": 0},
        },
        {
            "kind": "command",
            "description": "malformed bare string argv",
            "payload": {"argv": "echo hi"},
            "expect": {"exit_code": 0},
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert not marker.exists()
    assert any(step.detail.get("error") for step in result.steps)


@pytest.mark.parametrize(
    "payload,expect",
    [
        ({"method": 123, "path": "/"}, {"status": 200}),
        ({"method": None, "path": "/"}, {"status": 200}),
        ({"method": "GET", "path": 123}, {"status": 200}),
        ({"method": "GET", "path": None}, {"status": 200}),
        ({"method": "POST", "path": "/", "raw_body": 123}, {"status": 200}),
        ({"method": "POST", "path": "/", "raw_body": None}, {"status": 200}),
        ({"method": "POST", "path": "/", "raw_body": {"a": 1}}, {"status": 200}),
        ({"method": "GET", "path": "/"}, {"status": True}),
        ({"method": "GET", "path": "/"}, {"status": False}),
        ({"method": "GET", "path": "/"}, {"status": "200"}),
        ({"method": "GET", "path": "/"}, {"status_not": True}),
        ({"method": "GET", "path": "/"}, {"status_not": False}),
        ({"method": "GET", "path": "/"}, {"status_not": "403"}),
        ({"method": "GET", "path": "/"}, {"status_gte": True}),
        ({"method": "GET", "path": "/"}, {"status_gte": False}),
        ({"method": "GET", "path": "/"}, {"status_gte": "500"}),
        ({"method": "GET", "path": "/"}, {"body_contains": 123}),
        ({"method": "GET", "path": "/"}, {"body_contains": b"ok"}),
        ({"method": "GET", "path": "/"}, {"status_lte": 500}),
    ],
)
def test_replay_rejects_malformed_http_fields_without_service(tmp_path, payload, expect):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {"kind": "http_request", "description": "http", "payload": payload, "expect": expect},
        requires_service=True,
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")


@pytest.mark.parametrize(
    "status,error,expect",
    [
        (None, "", {"status_gte": 500}),
        (0, "", {"status_not": 403}),
        (0, "URLError: connection refused", {"status_not": 403}),
        (0, "URLError: connection refused", {"status_gte": 500}),
    ],
)
def test_replay_http_unanswered_or_none_status_is_not_supported(
    tmp_path, monkeypatch, status, error, expect
):
    from howlproof.reproduce import NOT_SUPPORTED
    from howlproof.service import HttpResponse

    monkeypatch.setattr("howlproof.reproduce.ServiceRunner", _StubService)
    monkeypatch.setattr(
        "howlproof.reproduce.request",
        lambda *_, **__: HttpResponse(
            status=status, body="", headers={}, elapsed_ms=1, error=error
        ),
    )

    result = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": None,
            "payload": {"method": "POST", "path": "/api/test"},
            "expect": expect,
        },
        requires_service=True,
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].description == "http_request"
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")


def test_replay_http_request_value_error_is_not_supported(tmp_path, monkeypatch):
    from howlproof.reproduce import NOT_SUPPORTED

    monkeypatch.setattr("howlproof.reproduce.ServiceRunner", _StubService)

    def _reject(*_, **__):
        raise ValueError("refusing to send an evaluation request outside this machine")

    monkeypatch.setattr("howlproof.reproduce.request", _reject)

    result = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": "host escape",
            "payload": {"method": "GET", "path": "@example.com/"},
            "expect": {"status": 200},
        },
        requires_service=True,
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert "outside this machine" in result.steps[0].detail["error"]


@pytest.mark.parametrize("raw_body", ["{not json", b"{not json"])
def test_replay_http_raw_body_str_and_bytes_reach_request_as_bytes(tmp_path, monkeypatch, raw_body):
    from howlproof.reproduce import CONFIRMED
    from howlproof.service import HttpResponse

    seen: list[bytes | None] = []
    monkeypatch.setattr("howlproof.reproduce.ServiceRunner", _StubService)

    def _capture(*_, **kwargs):
        seen.append(kwargs.get("raw_body"))
        return HttpResponse(status=500, body="boom", headers={}, elapsed_ms=1)

    monkeypatch.setattr("howlproof.reproduce.request", _capture)

    result = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": "send raw body",
            "payload": {"method": "POST", "path": "/api/items", "raw_body": raw_body},
            "expect": {"status_gte": 500, "body_contains": "boom"},
        },
        requires_service=True,
    )
    assert result.outcome == CONFIRMED
    assert seen == [b"{not json"]


@pytest.mark.parametrize(
    "payload,expect",
    [
        ({"path": "sample.txt", "pattern": "[unclosed"}, {"matches": True}),
        ({"path": "absent.txt", "pattern": "[unclosed"}, {"matches": True}),
        ({"path": "sample.txt", "pattern": "a{99999999999}"}, {"matches": True}),
        ({"path": "../outside", "pattern": "alpha"}, {"matches": True}),
        ({"path": "sample\x00.txt", "pattern": "alpha"}, {"matches": True}),
        ({"path": "sample.txt", "compare_with": "../outside"}, {"identical": False}),
        ({"path": "absent.txt", "compare_with": "../outside"}, {"identical": False}),
        ({"path": "sample.txt", "compare_with": ""}, {"identical": False}),
        ({"path": "sample.txt", "compare_with": "other\x00.txt"}, {"identical": False}),
        ({"path": "sample.txt"}, {"matches": True}),
        ({"path": "absent.txt"}, {"matches": False}),
        ({"path": "sample.txt", "pattern": ""}, {"matches": True}),
        ({"path": 123, "pattern": "alpha"}, {"matches": True}),
        ({"path": None, "pattern": "alpha"}, {"matches": True}),
        ({"path": "sample.txt", "compare_with": 123}, {"identical": True}),
        ({"path": "sample.txt", "pattern": 123}, {"matches": True}),
        ({"path": "sample.txt", "pattern": "alpha"}, {"matches": "yes"}),
        ({"path": "sample.txt", "pattern": "alpha"}, {"matches": 1}),
        ({"path": "sample.txt", "compare_with": "sample.txt"}, {"identical": "no"}),
        ({"path": "sample.txt", "compare_with": "sample.txt"}, {"identical": 0}),
    ],
)
def test_replay_file_probe_rejects_malformed_escape_and_invalid_regex(tmp_path, payload, expect):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {"kind": "file_probe", "description": "probe", "payload": payload, "expect": expect},
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")


def test_replay_file_probe_absent_compared_file_without_identical_asserts_nothing(tmp_path):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "compare absent",
            "payload": {"path": "sample.txt", "compare_with": "missing.txt"},
            "expect": {},
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None


@pytest.mark.parametrize("pattern", ["alpha", "not-in-file"])
def test_replay_step_error_is_never_masked_by_matching_or_nonmatching_step(tmp_path, pattern):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "first probe",
            "payload": {"path": "sample.txt", "pattern": pattern},
            "expect": {"matches": True},
        },
        {
            "kind": "file_probe",
            "description": "escape probe",
            "payload": {"path": "../outside", "pattern": "x"},
            "expect": {"matches": True},
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 2
    assert result.steps[1].matched is None
    assert result.steps[1].detail.get("error")
    assert "step 2" in result.reason.lower()


def test_replay_missing_command_gives_not_supported_with_error(tmp_path):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {
            "kind": "command",
            "description": "missing binary",
            "payload": {"argv": ["howlproof-nonexistent-binary-9f8e7d6c"]},
            "expect": {"exit_code": 0},
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert "command not found" in result.steps[0].detail["error"]


def test_replay_integrity_violation_takes_precedence_over_step_error(tmp_path):
    import sys

    from howlproof.reproduce import NOT_SUPPORTED, replay

    root = tmp_path / "artifact"
    root.mkdir()
    original = root / "file.txt"
    original.write_text("before", encoding="utf-8")
    mutate = f"from pathlib import Path; Path({str(original)!r}).write_text('after')"
    finding = {
        "reproduction": {
            "steps": [
                {
                    "kind": "command",
                    "description": "mutate original",
                    "payload": {"argv": [sys.executable, "-c", mutate]},
                    "expect": {"exit_code": 0},
                },
                {
                    "kind": "file_probe",
                    "description": "escape",
                    "payload": {"path": "../outside", "pattern": "x"},
                    "expect": {"matches": True},
                },
            ]
        }
    }
    result = replay(finding, root, ProofConfig(schema_version=1, artifact="fixture"))
    assert result.outcome == NOT_SUPPORTED
    assert result.integrity_violation is True
    assert "changed" in result.reason


def test_replay_clean_controls_confirm_and_refute(tmp_path, monkeypatch):
    import sys

    from howlproof.reproduce import CONFIRMED, NOT_REPRODUCED
    from howlproof.service import HttpResponse

    # Command controls
    cmd_confirm = _replay(
        tmp_path,
        {
            "kind": "command",
            "description": "echo ok",
            "payload": {"argv": [sys.executable, "-c", "print('hello')"]},
            "expect": {"exit_code": 0, "stdout_contains": "hello", "stdout_not_contains": "err"},
        },
    )
    assert cmd_confirm.outcome == CONFIRMED

    cmd_refute = _replay(
        tmp_path,
        {
            "kind": "command",
            "description": "echo mismatch",
            "payload": {"argv": [sys.executable, "-c", "print('hello')"]},
            "expect": {"exit_code": 1},
        },
    )
    assert cmd_refute.outcome == NOT_REPRODUCED

    # File probe controls (pattern and compare_with)
    root = tmp_path / "target"
    (root / "same.txt").write_text("alpha\nbeta\n", encoding="utf-8")
    (root / "diff.txt").write_text("other\n", encoding="utf-8")

    probe_confirm = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "match pattern",
            "payload": {"path": "sample.txt", "pattern": "alpha"},
            "expect": {"matches": True},
        },
        {
            "kind": "file_probe",
            "description": "compare diff",
            "payload": {"path": "sample.txt", "compare_with": "diff.txt"},
            "expect": {"identical": False},
        },
    )
    assert probe_confirm.outcome == CONFIRMED

    probe_refute = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "pattern absent",
            "payload": {"path": "sample.txt", "pattern": "gamma"},
            "expect": {"matches": True},
        },
        {
            "kind": "file_probe",
            "description": "compare same",
            "payload": {"path": "sample.txt", "compare_with": "same.txt"},
            "expect": {"identical": False},
        },
    )
    assert probe_refute.outcome == NOT_REPRODUCED

    # HTTP controls
    monkeypatch.setattr("howlproof.reproduce.ServiceRunner", _StubService)
    monkeypatch.setattr(
        "howlproof.reproduce.request",
        lambda *_, **__: HttpResponse(status=200, body="ok", headers={}, elapsed_ms=1),
    )

    http_confirm = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": "authz bypass",
            "payload": {"method": "POST", "path": "/api/admin"},
            "expect": {"status": 200, "status_not": 403, "status_gte": 200, "body_contains": "ok"},
        },
        requires_service=True,
    )
    assert http_confirm.outcome == CONFIRMED

    http_refute = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": "authz enforced",
            "payload": {"method": "POST", "path": "/api/admin"},
            "expect": {"status_gte": 500},
        },
        requires_service=True,
    )
    assert http_refute.outcome == NOT_REPRODUCED


@pytest.mark.parametrize(
    "finding",
    [
        None,
        [],
        "not-a-dict",
        123,
        {"id": "HP-SEC-0001", "check_id": "secrets.scan"},
        {"id": "HP-SEC-0001", "check_id": "secrets.scan", "fingerprint": None},
        {"id": "HP-SEC-0001", "check_id": "secrets.scan", "fingerprint": 123},
        {"id": "HP-SEC-0001", "check_id": "secrets.scan", "fingerprint": ""},
        {"id": "HP-SEC-0001", "check_id": "secrets.scan", "fingerprint": "   "},
    ],
)
def test_verify_fix_refuses_malformed_finding_or_missing_fingerprint(
    tmp_path, monkeypatch, finding
):
    from howlproof.reproduce import FixRefused

    called = False

    def _never_evaluate(**_):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("howlproof.engine.evaluate", _never_evaluate)

    with pytest.raises(FixRefused, match="fingerprint"):
        verify_fix(
            finding,
            "original-digest",
            tmp_path,
            ProofConfig(schema_version=1, artifact="fixture"),
            Registry(),
            tmp_path / "proof",
        )
    assert not called


def _serve_once(raw_response: bytes):
    import socket
    from contextlib import contextmanager
    from threading import Event, Thread

    @contextmanager
    def _server():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(0.05)
        port = sock.getsockname()[1]
        done = Event()

        def _handle() -> None:
            while not done.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                with conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(4096)
                    except OSError:
                        pass
                    if raw_response:
                        try:
                            conn.sendall(raw_response)
                        except OSError:
                            pass
                return

        thread = Thread(target=_handle, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            done.set()
            sock.close()
            thread.join(timeout=2.0)

    return _server()


@pytest.mark.parametrize(
    "raw_response,payload",
    [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", {"method": "GET", "path": "/a b"}),
        (b"NOT_HTTP\r\n\r\n", {"method": "GET", "path": "/broken"}),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhi",
            {"method": "GET", "path": "/truncated"},
        ),
        (b"", {"method": "GET", "path": "@example.com/"}),
        (b"", {"method": "POST", "path": "/bad-body", "body": object()}),
        (b"", {"method": "POST", "path": "/surrogate", "raw_body": "\ud800"}),
    ],
)
def test_replay_real_http_request_catches_http_exceptions_and_bad_payloads(
    tmp_path, monkeypatch, raw_response, payload
):
    from howlproof.reproduce import NOT_SUPPORTED

    with _serve_once(raw_response) as base_url:
        monkeypatch.setattr(
            "howlproof.reproduce.ServiceRunner",
            lambda context: _StubService(context, base_url=base_url),
        )
        result = _replay(
            tmp_path,
            {
                "kind": "http_request",
                "description": "real http failure",
                "payload": payload,
                "expect": {"status": 200},
            },
            requires_service=True,
        )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")
    assert "step 1" in result.reason.lower()


@pytest.mark.parametrize("pattern", ["alpha", "not-in-file"])
@pytest.mark.parametrize("http_expect", [{"status": 200}, {}])
def test_replay_http_step_without_running_service_is_never_masked(tmp_path, pattern, http_expect):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "probe",
            "payload": {"path": "sample.txt", "pattern": pattern},
            "expect": {"matches": True},
        },
        {
            "kind": "http_request",
            "description": "unrunnable http",
            "payload": {"method": "GET", "path": "/api/check"},
            "expect": http_expect,
        },
        requires_service=False,
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 2
    assert result.steps[1].matched is None
    assert result.steps[1].detail.get("error")
    assert "step 2" in result.reason.lower()


@pytest.mark.parametrize(
    "step",
    [
        {"kind": "command", "payload": {"argv": ["echo", "hi"]}, "expect": {1: 0}},
        {"kind": "command", "payload": {"argv": ["echo", "hi"]}, "expect": {1: 0, "bad": 1}},
        {"kind": "http_request", "payload": {"method": "GET", "path": "/"}, "expect": {1: 200}},
        {"kind": "file_probe", "payload": {"path": "sample.txt", "pattern": "a"}, "expect": {1: 1}},
    ],
)
def test_replay_rejects_non_string_expect_keys(tmp_path, step):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(tmp_path, step)
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert result.steps[0].detail.get("error")


@pytest.mark.parametrize("pattern", ["alpha", "not-in-file"])
def test_replay_file_probe_matches_without_pattern_is_not_masked(tmp_path, pattern):
    from howlproof.reproduce import NOT_SUPPORTED

    result = _replay(
        tmp_path,
        {
            "kind": "file_probe",
            "description": "first probe",
            "payload": {"path": "sample.txt", "pattern": pattern},
            "expect": {"matches": True},
        },
        {
            "kind": "file_probe",
            "description": "missing pattern",
            "payload": {"path": "sample.txt"},
            "expect": {"matches": True},
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 2
    assert result.steps[1].matched is None
    assert result.steps[1].detail.get("error")
    assert "step 2" in result.reason.lower()


@pytest.mark.parametrize(
    "expect",
    [
        {"stdout_not_contains": "ok"},
        {"exit_code": 0},
    ],
)
def test_replay_timed_out_command_is_not_supported(tmp_path, monkeypatch, expect):
    from howlproof.reproduce import NOT_SUPPORTED
    from howlproof.target import CommandResult, Target

    monkeypatch.setattr(
        Target,
        "run",
        lambda self, argv, **_: CommandResult(
            argv=list(argv),
            exit_code=124,
            stdout="partial output",
            stderr="",
            duration_ms=300_000,
            timed_out=True,
        ),
    )
    result = _replay(
        tmp_path,
        {
            "kind": "command",
            "description": "slow cmd",
            "payload": {"argv": ["slow-tool"]},
            "expect": expect,
        },
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert "timed out" in result.steps[0].detail.get("error", "")


def test_replay_empty_exception_message_still_records_error(tmp_path, monkeypatch):
    import http.client

    from howlproof.reproduce import NOT_SUPPORTED

    monkeypatch.setattr("howlproof.reproduce.ServiceRunner", _StubService)

    def _silent_error(*_, **__):
        raise http.client.HTTPException()

    monkeypatch.setattr("howlproof.reproduce.request", _silent_error)

    result = _replay(
        tmp_path,
        {
            "kind": "http_request",
            "description": "silent exception",
            "payload": {"method": "GET", "path": "/api/test"},
            "expect": {"status": 200},
        },
        requires_service=True,
    )
    assert result.outcome == NOT_SUPPORTED
    assert len(result.steps) == 1
    assert result.steps[0].matched is None
    assert "HTTPException" in result.steps[0].detail.get("error", "")
    assert "HTTPException" in result.reason
