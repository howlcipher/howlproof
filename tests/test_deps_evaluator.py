"""Regression tests for strict JSON parsing and fail-closed behavior in deps evaluators."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from howlproof.config import ProofConfig
from howlproof.evaluators import deps, pyenv
from howlproof.evaluators.deps import DependencyAudit, StaticAnalysis, _loads_strict_json
from howlproof.evidence import Bundle
from howlproof.model import CheckStatus, Severity
from howlproof.registry import Context, Evaluator, Outcome
from howlproof.target import CommandResult, Target

_PYTHON_FILES = {"app.py": "x = 1\n"}
_REQUIREMENT_FILES = {"requirements.txt": "requests==2.19.0\n"}


def _run_evaluator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    evaluator: Evaluator,
    files: dict[str, str],
    *,
    stdout: str = "",
    stderr: str = "",
    exit_code: int = 0,
    timed_out: bool = False,
) -> tuple[Outcome, Context]:
    root = tmp_path / "artifact"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    context = Context(
        Target.prepare(root, tmp_path / "workspace"),
        ProofConfig.model_validate({"schema_version": 1, "artifact": "a"}),
        Bundle.create(tmp_path / "proof", root),
        allow_network=True,
    )

    def fake_run(argv: list[str], **_: Any) -> CommandResult:
        if "-c" in argv:
            return CommandResult(list(argv), 0, "", "", 1)
        return CommandResult(list(argv), exit_code, stdout, stderr, 1, timed_out)

    monkeypatch.setattr(context.target, "run", fake_run)
    monkeypatch.setattr(pyenv, "provision", lambda _: pyenv.PythonEnv("python", ""))
    return evaluator.evaluate(context), context


def _assert_single_evidence_file(context: Context, evidence_refs: list[str]) -> None:
    assert len(evidence_refs) == 1
    assert (context.bundle.path / evidence_refs[0]).is_file()


# -- _loads_strict_json ----------------------------------------------------


def test_loads_strict_json_accepts_valid_rfc8259_values() -> None:
    payload = '{"results": [], "score": 1.5, "neg_zero": -0.0, "ok": true, "empty": null}'
    assert _loads_strict_json(payload) == {
        "results": [],
        "score": 1.5,
        "neg_zero": -0.0,
        "ok": True,
        "empty": None,
    }


@pytest.mark.parametrize(
    "raw",
    [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e309",
        "-1e309",
        '{"results": [NaN]}',
        '{"results": [Infinity]}',
        '{"results": [-Infinity]}',
        '{"results": [1e309]}',
        '{"results": [-1e309]}',
        "",
        "   ",
        "not json",
    ],
)
def test_loads_strict_json_rejects_non_strict_and_invalid_json(raw: str) -> None:
    with pytest.raises(ValueError):
        _loads_strict_json(raw)


def test_loads_strict_json_converts_recursion_error_to_value_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(deps.json, "loads", boom)
    with pytest.raises(ValueError, match="depth"):
        _loads_strict_json('{"results": []}')


# -- StaticAnalysis (sast.bandit) ------------------------------------------


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    [
        (124, ""),
        (0, '{"results": []}'),
    ],
)
def test_bandit_timeout_is_unavailable_with_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int, stdout: str
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout=stdout,
        exit_code=exit_code,
        timed_out=True,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert "bandit did not finish within 900s" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize("exit_code", [2, 127, -9])
def test_bandit_unexpected_exit_code_is_unavailable_with_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout='{"results": []}',
        stderr="bandit internal crash",
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert f"status {exit_code}" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "   \n\t  ",
        "not json",
        '{"results": [NaN]}',
        '{"results": [Infinity]}',
        '{"results": [-Infinity]}',
        '{"results": [1e309]}',
        '{"results": [-1e309]}',
        "[]",
        '"str"',
        "null",
        "{}",
        '{"results": {}}',
        '{"results": ["bad"]}',
        '{"results": [{"test_id": "B307"}, 42]}',
    ],
)
def test_bandit_malformed_or_non_strict_output_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stdout: str
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout=stdout,
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_bandit_recursion_error_is_unavailable_with_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(deps.json, "loads", boom)
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout='{"results": []}',
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_bandit_exit_one_with_empty_results_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout='{"results": [], "errors": []}',
        exit_code=1,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_bandit_clean_control_is_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout='{"results": [], "errors": []}',
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.VERIFIED
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_bandit_finding_control_is_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = {
        "results": [
            {
                "test_id": "B307",
                "issue_severity": "HIGH",
                "issue_text": "Use of possibly insecure function - consider using literal_eval.",
                "filename": "app.py",
                "line_number": 12,
                "code": "eval(user_input)",
            }
        ],
        "errors": [],
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout=json.dumps(report),
        exit_code=1,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.FAILED
    _assert_single_evidence_file(context, check.evidence_refs)
    [finding] = outcome.findings
    assert finding.severity is Severity.HIGH
    assert finding.rule == "sast.bandit.B307"
    assert finding.location == "app.py:12"


def test_bandit_exit_zero_with_results_is_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "results": [
            {
                "test_id": "B307",
                "issue_severity": "HIGH",
                "issue_text": "Use of possibly insecure function - consider using literal_eval.",
                "filename": "app.py",
                "line_number": 12,
                "code": "eval(user_input)",
            }
        ],
        "errors": [],
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        StaticAnalysis(),
        _PYTHON_FILES,
        stdout=json.dumps(report),
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.FAILED
    _assert_single_evidence_file(context, check.evidence_refs)
    [finding] = outcome.findings
    assert finding.severity is Severity.HIGH
    assert finding.rule == "sast.bandit.B307"
    assert finding.location == "app.py:12"


# -- DependencyAudit (deps.audit) ------------------------------------------


def test_pip_audit_timeout_is_unavailable_with_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout="",
        exit_code=124,
        timed_out=True,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert "pip-audit did not finish within 900s" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize("exit_code", [1, 2])
def test_pip_audit_network_or_cli_error_with_empty_stdout_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout="",
        stderr="connection error",
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize("exit_code", [1, 2])
def test_pip_audit_nonzero_exit_with_empty_dependencies_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout='{"dependencies": []}',
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "   \n\t  ",
        "not json",
        '{"dependencies": [NaN]}',
        '{"dependencies": [Infinity]}',
        '{"dependencies": [-Infinity]}',
        '{"dependencies": [1e309]}',
        '{"dependencies": [-1e309]}',
        "[]",
        '"str"',
        "null",
        "{}",
        '{"dependencies": {}}',
        '{"dependencies": ["bad"]}',
        '{"dependencies": [{"name": "ok", "vulns": []}, 42]}',
    ],
)
def test_pip_audit_malformed_or_non_strict_output_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stdout: str, exit_code: int
) -> None:
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=stdout,
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_recursion_error_is_unavailable_with_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(deps.json, "loads", boom)
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout='{"dependencies": []}',
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_clean_control_is_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {"dependencies": [{"name": "pydantic", "version": "2.10.0", "vulns": []}]}
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.VERIFIED
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_vulnerable_control_is_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": [{"id": "PYSEC-2018-28"}],
            }
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=1,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.FAILED
    _assert_single_evidence_file(context, check.evidence_refs)
    [finding] = outcome.findings
    assert finding.severity is Severity.HIGH
    assert finding.rule == "deps.audit.known_advisory"
    assert "requests" in finding.summary


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize(
    "malformed_vulns",
    [
        "none",
        True,
        {"a": 1},
        False,
        "",
        {},
        None,
        ["bad"],
        [{"id": "PYSEC-2018-28"}, "bad"],
        [{"id": "PYSEC-2018-28"}, 42],
    ],
)
def test_pip_audit_malformed_vulns_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    malformed_vulns: Any,
    exit_code: int,
) -> None:
    report = {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": malformed_vulns,
            }
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert "malformed vulns" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize("malformed_vulns", ["none", None, ["bad"]])
def test_pip_audit_malformed_vulns_alongside_vulnerable_entry_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    malformed_vulns: Any,
    exit_code: int,
) -> None:
    report = {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": [{"id": "PYSEC-2018-28"}],
            },
            {
                "name": "urllib3",
                "version": "1.26.0",
                "vulns": malformed_vulns,
            },
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=exit_code,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert "malformed vulns" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_editable_entry_without_vulns_is_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "dependencies": [
            {"name": "me", "skip_reason": "distribution marked as editable"},
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.VERIFIED
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_skipped_entry_without_vulns_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "dependencies": [
            {"name": "private", "skip_reason": "not found on PyPI"},
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=0,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert "not found on PyPI" in check.reason
    assert outcome.findings == []
    _assert_single_evidence_file(context, check.evidence_refs)


def test_pip_audit_skipped_entry_with_vulnerable_entry_is_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "dependencies": [
            {"name": "private", "skip_reason": "not found on PyPI"},
            {
                "name": "requests",
                "version": "2.19.0",
                "vulns": [{"id": "PYSEC-2018-28"}],
            },
        ]
    }
    outcome, context = _run_evaluator(
        tmp_path,
        monkeypatch,
        DependencyAudit(),
        _REQUIREMENT_FILES,
        stdout=json.dumps(report),
        exit_code=1,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.FAILED
    assert len(outcome.findings) == 1
    assert len(check.detail["unread"]) == 1
    _assert_single_evidence_file(context, check.evidence_refs)
