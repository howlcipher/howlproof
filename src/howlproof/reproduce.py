"""Replaying a recorded reproduction, and independently re-verifying a claimed fix.

Two separate mechanisms, deliberately.

`replay` re-executes the steps stored with a finding. It answers "is the defect still
observable the way it was observed before?"

`verify_fix` re-runs the evaluator that produced the finding against a changed artifact.
It answers "is the defect gone?" and it refuses to answer at all when the artifact has
not changed, because an unchanged artifact cannot have been fixed. Nothing here accepts
an assertion that a defect was repaired: only a re-execution moves a finding forward.
"""

from __future__ import annotations

import http.client
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from howlproof.config import ProofConfig
from howlproof.evidence import Bundle
from howlproof.model import FindingState
from howlproof.registry import Context, Registry
from howlproof.service import ServiceRunner, request
from howlproof.target import Target, TargetError, TargetMutatedError

SUPPORTED_KINDS = frozenset({"file_probe", "command", "http_request"})
_COMMAND_EXPECT_KEYS = frozenset({"exit_code", "stdout_contains", "stdout_not_contains"})
_HTTP_EXPECT_KEYS = frozenset({"status", "status_not", "status_gte", "body_contains"})
_FILE_COMPARE_EXPECT_KEYS = frozenset({"identical"})
_FILE_MATCH_EXPECT_KEYS = frozenset({"matches"})

CONFIRMED = "CONFIRMED"
NOT_REPRODUCED = "NOT_REPRODUCED"
NOT_SUPPORTED = "NOT_SUPPORTED"


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _step_description(step: dict[str, Any], kind: str) -> str:
    raw = step.get("description")
    return raw if isinstance(raw, str) else kind


def _error_message(error: BaseException) -> str:
    text = str(error).strip()
    return text if text else type(error).__name__


def _step_error(outcome: StepOutcome) -> str:
    raw = outcome.detail.get("error")
    return str(raw).strip() if raw else ""


def _format_step_errors(errors: list[tuple[int, str]]) -> str:
    joined = "; ".join(f"step {index}: {message}" for index, message in errors)
    return f"reproduction could not be evaluated ({joined})"


def _validate_step(kind: str, payload: dict[str, Any], expect: dict[str, Any]) -> str | None:
    if not all(isinstance(key, str) for key in expect):
        return f"{kind} expect keys must be strings"
    if kind == "command":
        argv = payload.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(item, str) for item in argv)
        ):
            return "command payload 'argv' must be a non-empty list of strings"
        unknown = sorted(set(expect) - _COMMAND_EXPECT_KEYS)
        if unknown:
            return f"unknown command expect key(s): {', '.join(unknown)}"
        if "exit_code" in expect and not _is_strict_int(expect["exit_code"]):
            return "command expect 'exit_code' must be an integer"
        for key in ("stdout_contains", "stdout_not_contains"):
            if key in expect and not isinstance(expect[key], str):
                return f"command expect {key!r} must be a string"
        return None
    if kind == "http_request":
        for key in ("method", "path"):
            if key in payload and not isinstance(payload[key], str):
                return f"http_request payload {key!r} must be a string"
        if "raw_body" in payload and not isinstance(payload["raw_body"], (str, bytes)):
            return "http_request payload 'raw_body' must be a string or bytes"
        unknown = sorted(set(expect) - _HTTP_EXPECT_KEYS)
        if unknown:
            return f"unknown http_request expect key(s): {', '.join(unknown)}"
        for key in ("status", "status_not", "status_gte"):
            if key in expect and not _is_strict_int(expect[key]):
                return f"http_request expect {key!r} must be an integer"
        if "body_contains" in expect and not isinstance(expect["body_contains"], str):
            return "http_request expect 'body_contains' must be a string"
        return None
    if kind == "file_probe":
        for key in ("path", "compare_with", "pattern"):
            if key in payload and not isinstance(payload[key], str):
                return f"file_probe payload {key!r} must be a string"
        if "compare_with" in payload and not payload["compare_with"]:
            return "file_probe payload 'compare_with' must be a non-empty string"
        for key in ("path", "compare_with"):
            value = payload.get(key)
            if isinstance(value, str) and "\x00" in value:
                return f"file_probe payload {key!r} must not contain NUL bytes"
        for key in ("identical", "matches"):
            if key in expect and not isinstance(expect[key], bool):
                return f"file_probe expect {key!r} must be a boolean"
        pattern = payload.get("pattern")
        if pattern:
            try:
                re.compile(pattern)
            except (re.error, OverflowError) as error:
                return (
                    "file_probe payload 'pattern' is not a valid regular expression: "
                    f"{_error_message(error)}"
                )
        if payload.get("path") and "pointer" not in payload:
            allowed = (
                _FILE_COMPARE_EXPECT_KEYS if "compare_with" in payload else _FILE_MATCH_EXPECT_KEYS
            )
            unknown = sorted(set(expect) - allowed)
            if unknown:
                return f"unknown file_probe expect key(s): {', '.join(unknown)}"
            if (
                "compare_with" not in payload
                and "matches" in expect
                and not payload.get("pattern")
                and "value" not in payload
            ):
                return "file_probe expect 'matches' requires a non-empty 'pattern' or 'value'"
        return None
    return f"unsupported step kind: {kind}"


@dataclass
class StepOutcome:
    description: str
    kind: str
    matched: bool | None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "kind": self.kind,
            "matched": self.matched,
            "detail": self.detail,
        }


@dataclass
class ReplayResult:
    outcome: str
    reason: str
    steps: list[StepOutcome]
    integrity_violation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "steps": [step.to_dict() for step in self.steps],
            "integrity_violation": self.integrity_violation,
        }


def replay(finding: dict[str, Any], target_root: Path, config: ProofConfig) -> ReplayResult:
    """Re-execute a stored reproduction against the artifact as it is now."""
    if not isinstance(finding, dict):
        return ReplayResult(
            NOT_SUPPORTED,
            "finding record is malformed; expected a mapping",
            [],
        )
    reproduction = finding.get("reproduction")
    if reproduction is None or reproduction == {}:
        return ReplayResult(
            NOT_SUPPORTED,
            "this finding carries no recorded reproduction; re-verify it with verify-fix",
            [],
        )
    if not isinstance(reproduction, dict):
        return ReplayResult(
            NOT_SUPPORTED,
            "recorded reproduction is malformed; expected a mapping",
            [],
        )
    steps = reproduction.get("steps")
    if not isinstance(steps, list):
        return ReplayResult(
            NOT_SUPPORTED,
            "recorded reproduction steps are malformed; expected a list",
            [],
        )
    for index, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            return ReplayResult(
                NOT_SUPPORTED,
                f"reproduction step {index} is malformed; expected a mapping",
                [],
            )
        kind = step.get("kind")
        if not isinstance(kind, str) or not kind:
            return ReplayResult(
                NOT_SUPPORTED,
                f"reproduction step {index} is missing a string kind",
                [],
            )
        payload = step.get("payload")
        if payload is not None and not isinstance(payload, dict):
            return ReplayResult(
                NOT_SUPPORTED,
                f"reproduction step {index} payload is malformed; expected a mapping",
                [],
            )
        expect = step.get("expect")
        if expect is not None and not isinstance(expect, dict):
            return ReplayResult(
                NOT_SUPPORTED,
                f"reproduction step {index} expect is malformed; expected a mapping",
                [],
            )

    unsupported = sorted({s["kind"] for s in steps if s["kind"] not in SUPPORTED_KINDS})
    if unsupported:
        return ReplayResult(
            NOT_SUPPORTED,
            f"the reproduction uses step kinds replay cannot execute ({', '.join(unsupported)}); "
            "re-verify it with verify-fix, which re-runs the evaluator itself",
            [],
        )

    preflight_errors: list[tuple[int, str]] = []
    preflight_outcomes: list[StepOutcome] = []
    for index, step in enumerate(steps, start=1):
        kind = step["kind"]
        description = _step_description(step, kind)
        payload = step.get("payload") or {}
        expect = step.get("expect") or {}
        error = _validate_step(kind, payload, expect)
        if error is not None:
            preflight_errors.append((index, error))
            preflight_outcomes.append(StepOutcome(description, kind, None, {"error": error}))
        else:
            preflight_outcomes.append(
                StepOutcome(description, kind, None, {"note": "not executed due to invalid step"})
            )
    if preflight_errors:
        return ReplayResult(
            NOT_SUPPORTED,
            _format_step_errors(preflight_errors),
            preflight_outcomes,
        )

    outcomes: list[StepOutcome] = []
    with tempfile.TemporaryDirectory(prefix="howlproof-replay-") as scratch:
        target = Target.prepare(target_root, Path(scratch) / "workspace", config.include_ignored)
        needs_service = bool(reproduction.get("requires_service"))
        # Replay writes no bundle; the discard target satisfies the evaluator contract.
        bundle = cast(Bundle, _NoBundle())
        context = Context(target=target, config=config, bundle=bundle)
        if needs_service:
            with ServiceRunner(context) as service:
                if not service.running:
                    return ReplayResult(
                        NOT_SUPPORTED,
                        "the reproduction needs the artifact's service and it did not start: "
                        + (service.note or "no reason recorded"),
                        [],
                    )
                base_url = service.base_url
                for step in steps:
                    outcomes.append(_run_step(step, target, base_url))
        else:
            for step in steps:
                outcomes.append(_run_step(step, target, ""))
        try:
            target.verify_unchanged()
        except TargetMutatedError as error:
            return ReplayResult(NOT_SUPPORTED, str(error), outcomes, integrity_violation=True)

    step_errors = [
        (index, err)
        for index, outcome in enumerate(outcomes, start=1)
        if (err := _step_error(outcome))
    ]
    if step_errors:
        return ReplayResult(
            NOT_SUPPORTED,
            _format_step_errors(step_errors),
            outcomes,
        )

    asserted = [step for step in outcomes if step.matched is not None]
    if not asserted:
        return ReplayResult(
            NOT_SUPPORTED,
            "the reproduction asserts nothing that replay can check",
            outcomes,
        )
    if all(step.matched for step in asserted):
        return ReplayResult(
            CONFIRMED,
            f"all {len(asserted)} asserted steps still observe the defect",
            outcomes,
        )
    return ReplayResult(
        NOT_REPRODUCED,
        "at least one asserted step no longer observes the defect; this is not by itself proof "
        "of a fix, because the reproduction may have become inapplicable",
        outcomes,
    )


def _run_step(step: dict[str, Any], target: Target, base_url: str) -> StepOutcome:
    kind = step["kind"]
    payload = step.get("payload") or {}
    expect = step.get("expect") or {}
    description = _step_description(step, kind)

    validation_error = _validate_step(kind, payload, expect)
    if validation_error is not None:
        return StepOutcome(description, kind, None, {"error": validation_error})

    if kind == "file_probe":
        return _file_probe(description, payload, expect, target)
    if kind == "command":
        argv = payload["argv"]
        try:
            result = target.run(list(argv), timeout=300)
        except (TargetError, OSError, ValueError) as error:
            return StepOutcome(description, kind, None, {"error": _error_message(error)})
        detail = result.to_dict()
        if result.timed_out:
            detail["error"] = f"command timed out after {result.duration_ms}ms"
            return StepOutcome(description, kind, None, detail)
        if not expect:
            return StepOutcome(description, kind, None, detail)
        matched = True
        if "exit_code" in expect:
            matched = matched and result.exit_code == expect["exit_code"]
        if "stdout_contains" in expect:
            matched = matched and expect["stdout_contains"] in (result.stdout + result.stderr)
        if "stdout_not_contains" in expect:
            matched = matched and expect["stdout_not_contains"] not in (
                result.stdout + result.stderr
            )
        return StepOutcome(description, kind, matched, detail)
    if kind == "http_request":
        if not base_url:
            return StepOutcome(
                description,
                kind,
                None,
                {"error": "no service was running for this HTTP step"},
            )
        try:
            raw_body: bytes | None = None
            if "raw_body" in payload:
                raw = payload["raw_body"]
                raw_body = raw.encode("utf-8") if isinstance(raw, str) else raw
            response = request(
                base_url,
                payload.get("method", "POST"),
                payload.get("path", "/"),
                body=payload.get("body"),
                raw_body=raw_body,
            )
        except (http.client.HTTPException, ValueError, TypeError, OSError) as error:
            return StepOutcome(description, kind, None, {"error": _error_message(error)})
        detail = response.to_dict()
        err_text = str(response.error).strip() if response.error else ""
        if err_text or not _is_strict_int(response.status) or response.status <= 0:
            detail["error"] = (
                err_text or f"HTTP request returned no usable status ({response.status!r})"
            )
            return StepOutcome(description, kind, None, detail)
        if not expect:
            return StepOutcome(description, kind, None, detail)
        if "body_contains" in expect and not isinstance(response.body, str):
            detail["error"] = "HTTP response body is not text"
            return StepOutcome(description, kind, None, detail)
        matched = True
        if "status" in expect:
            matched = matched and response.status == expect["status"]
        if "status_not" in expect:
            matched = matched and response.status != expect["status_not"]
        if "status_gte" in expect:
            matched = matched and response.status >= expect["status_gte"]
        if "body_contains" in expect:
            matched = matched and expect["body_contains"] in response.body
        return StepOutcome(description, kind, matched, detail)
    return StepOutcome(description, kind, None, {"error": f"unsupported step kind: {kind}"})


def _file_probe(
    description: str, payload: dict[str, Any], expect: dict[str, Any], target: Target
) -> StepOutcome:
    raw_path = payload.get("path")
    if raw_path is not None and not isinstance(raw_path, str):
        return StepOutcome(
            description,
            "file_probe",
            None,
            {"error": "file_probe payload 'path' must be a string"},
        )
    path = raw_path or ""
    if "\x00" in path:
        return StepOutcome(
            description,
            "file_probe",
            None,
            {"error": "file_probe payload 'path' must not contain NUL bytes"},
        )
    # An empty path is absent everywhere, so it must never count as an observation.
    if not path:
        return StepOutcome(
            description,
            "file_probe",
            None,
            {"note": "no path recorded, so replay has no file to observe"},
        )
    if "pointer" in payload:
        return StepOutcome(
            description,
            "file_probe",
            None,
            {"note": "the step describes a write that replay never performs"},
        )
    if "compare_with" in payload:
        other = payload["compare_with"]
        if not isinstance(other, str) or not other:
            return StepOutcome(
                description,
                "file_probe",
                None,
                {"error": "file_probe payload 'compare_with' must be a non-empty string"},
            )
        if "\x00" in other:
            return StepOutcome(
                description,
                "file_probe",
                None,
                {"error": "file_probe payload 'compare_with' must not contain NUL bytes"},
            )
        try:
            left_exists = target.exists(path)
            right_exists = target.exists(other)
        except (TargetError, OSError, ValueError) as error:
            return StepOutcome(description, "file_probe", None, {"error": _error_message(error)})
        if not (left_exists and right_exists):
            matched = expect["identical"] is False if "identical" in expect else None
            return StepOutcome(
                description,
                "file_probe",
                matched,
                {"note": "one of the compared files is absent"},
            )
        try:
            identical = target.read_bytes(path) == target.read_bytes(other)
        except (TargetError, OSError, ValueError) as error:
            return StepOutcome(description, "file_probe", None, {"error": _error_message(error)})
        if "identical" in expect:
            return StepOutcome(
                description,
                "file_probe",
                identical == expect["identical"],
                {"identical": identical},
            )
        return StepOutcome(description, "file_probe", None, {"identical": identical})
    compiled: re.Pattern[str] | None = None
    if "pattern" in payload:
        pattern = payload["pattern"]
        if not isinstance(pattern, str):
            return StepOutcome(
                description,
                "file_probe",
                None,
                {"error": "file_probe payload 'pattern' must be a string"},
            )
        if pattern:
            try:
                compiled = re.compile(pattern)
            except (re.error, OverflowError) as error:
                message = (
                    "file_probe payload 'pattern' is not a valid regular expression: "
                    f"{_error_message(error)}"
                )
                return StepOutcome(description, "file_probe", None, {"error": message})
    try:
        present = target.exists(path)
    except (TargetError, OSError, ValueError) as error:
        return StepOutcome(description, "file_probe", None, {"error": _error_message(error)})
    if not present:
        if compiled is None and "value" not in payload and "matches" in expect:
            return StepOutcome(
                description,
                "file_probe",
                None,
                {"error": "file_probe expect 'matches' requires a non-empty 'pattern' or 'value'"},
            )
        matched = expect["matches"] is False if "matches" in expect else None
        return StepOutcome(description, "file_probe", matched, {"note": f"{path} is absent"})
    try:
        content = target.read_text(path)
    except (TargetError, OSError, ValueError) as error:
        return StepOutcome(description, "file_probe", None, {"error": _error_message(error)})
    if compiled is not None:
        found = compiled.search(content) is not None
    elif "value" in payload:
        found = str(payload["value"]) in content
    elif "matches" in expect:
        return StepOutcome(
            description,
            "file_probe",
            None,
            {"error": "file_probe expect 'matches' requires a non-empty 'pattern' or 'value'"},
        )
    else:
        return StepOutcome(description, "file_probe", None, {"note": "no pattern recorded"})
    if "matches" in expect:
        return StepOutcome(description, "file_probe", found == expect["matches"], {"found": found})
    return StepOutcome(description, "file_probe", None, {"found": found})


@dataclass
class FixResult:
    outcome: str
    reason: str
    still_present: bool
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "still_present": self.still_present,
            "detail": self.detail,
        }


class FixRefused(RuntimeError):
    """The claim of a fix cannot be tested, so no fix is recorded."""


def verify_fix(
    finding: dict[str, Any],
    recorded_tree_digest: str,
    target_root: Path,
    config: ProofConfig,
    registry: Registry,
    evidence_root: Path,
    allow_network: bool = False,
) -> FixResult:
    """Re-run the evaluator that raised the finding, against a genuinely changed artifact."""
    from howlproof.engine import evaluate  # imported here to avoid a module cycle

    if not recorded_tree_digest:
        raise FixRefused("an original tree digest is required to verify a claimed fix")
    if not isinstance(finding, dict):
        raise FixRefused(
            "a finding mapping with a non-empty string fingerprint is required "
            "to verify a claimed fix"
        )
    fingerprint = finding.get("fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint.strip():
        raise FixRefused("a non-empty string fingerprint is required to verify a claimed fix")
    with tempfile.TemporaryDirectory(prefix="howlproof-fixcheck-") as scratch:
        probe = Target.prepare(target_root, Path(scratch) / "probe", config.include_ignored)
        current = probe.digest_before
    if recorded_tree_digest and current == recorded_tree_digest:
        raise FixRefused(
            "the artifact is byte-for-byte identical to the state the finding was raised "
            f"against (tree digest {current[:16]}), so there is nothing to re-verify. "
            "A statement that a defect was fixed is not evidence that it was."
        )

    evaluator_id = _evaluator_of(finding, registry)
    scoped = _scoped_config(
        config, finding, evaluator_id if registry_has(registry, evaluator_id) else ""
    )
    result = evaluate(
        target_root=target_root,
        config=scoped,
        registry=registry,
        evidence_root=evidence_root,
        allow_network=allow_network,
        config_source=f"verify-fix for {finding.get('id')}",
    )
    still = [f for f in result["findings"] if f.get("fingerprint") == fingerprint]
    relevant = [
        c
        for c in result["checks"]
        if c["check_id"] == evaluator_id or c["check_id"].startswith(evaluator_id + ".")
    ]
    detail = {
        "run_id": result["run_id"],
        "path": result["path"],
        "previous_tree_digest": recorded_tree_digest,
        "current_tree_digest": current,
        "evaluator": evaluator_id,
        "checks": [c["check_id"] for c in relevant],
    }
    original = [c for c in relevant if c["check_id"] == finding.get("check_id")]
    target_state = result["target"]
    invalid_target = not target_state.get("tree_digest_after") or target_state.get(
        "tree_digest_before"
    ) != target_state.get("tree_digest_after")
    if still:
        return FixResult(
            FindingState.RETESTED.value,
            "the finding is still present after the change; it is not fixed",
            True,
            detail,
        )
    if invalid_target or not original or any(c["status"] != "VERIFIED" for c in relevant):
        return FixResult(
            FindingState.RETESTED.value,
            "the original check did not complete successfully against an unchanged target; "
            "the finding's absence is not evidence of a fix",
            False,
            detail,
        )
    return FixResult(
        FindingState.VERIFIED_FIXED.value,
        "the evaluator ran against the changed artifact and no longer raises this finding",
        False,
        detail,
    )


def _evaluator_of(finding: dict[str, Any], registry: Registry | None = None) -> str:
    """The evaluator that raised a finding, recovered from its check id."""
    raw = finding.get("check_id")
    check_id = raw if isinstance(raw, str) else ""
    if registry is not None:
        matches = [
            name
            for name in registry.names()
            if name and (check_id == name or check_id.startswith(f"{name}."))
        ]
        if matches:
            return max(matches, key=len)
    return ".".join(check_id.split(".")[:2])


def registry_has(registry: Registry, name: str) -> bool:
    return name in registry.names()


def _scoped_config(config: ProofConfig, finding: dict[str, Any], evaluator: str) -> ProofConfig:
    """Re-run the evaluator that raised the finding, with acceptance criteria removed.

    Criteria are dropped because this run answers one question about one finding, not
    whether the artifact as a whole is acceptable. That remains a job for a full
    evaluation, which is deliberately not what a fix check performs.
    """
    data = config.model_dump()
    data["acceptance"] = []
    data["profiles"] = [evaluator] if evaluator else ["default"]
    data["adversaries"] = [finding.get("adversary", "FUNCTIONAL")]
    return ProofConfig.model_validate(data)


class _NoBundle:
    """Replay writes no evidence bundle; it reports its outcome to the caller instead."""

    def evidence_ref(self, check_id: str, name: str) -> str:
        return f"evidence/{check_id}/{name}"

    def write_text(self, *_: Any, **__: Any) -> None:
        return None

    def write_json(self, *_: Any, **__: Any) -> None:
        return None

    def write_bytes(self, *_: Any, **__: Any) -> None:
        return None
