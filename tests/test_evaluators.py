"""Evaluators, tested against artifacts with known defects and against clean ones.

A check that only ever passes is worthless, and so is one that fires on everything.
Each evaluator is therefore run twice: once against a fixture carrying the exact defect
it looks for, and once against the same shape built correctly.
"""

import json
import shutil
import socket
import sys
import threading
import types
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from howlproof.config import read_config
from howlproof.engine import evaluate
from howlproof.evaluators import build_registry
from howlproof.model import Adversary, CheckStatus, Severity, Verdict
from howlproof.registry import Context, Evaluator, Outcome
from howlproof.target import Target, TargetError, TargetMutatedError

FIXTURES = Path(__file__).parent / "fixtures"
VULNERABLE = FIXTURES / "vulnerable_app"
CLEAN = FIXTURES / "clean_app"


def run(target: Path, tmp_path: Path, registry=None, profiles=None):
    config = read_config(target / "howlproof.yaml")
    if profiles:
        config = config.model_copy(update={"profiles": profiles})
    return evaluate(
        target_root=target,
        config=config,
        registry=registry or build_registry(),
        evidence_root=tmp_path / "proof",
    )


@pytest.fixture(scope="module")
def vulnerable(tmp_path_factory):
    return run(VULNERABLE, tmp_path_factory.mktemp("vulnerable"))


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    return run(CLEAN, tmp_path_factory.mktemp("clean"))


def rules(result):
    return {f["rule"] for f in result["findings"]}


def status_of(result, check_id):
    for check in result["checks"]:
        if check["check_id"] == check_id:
            return check["status"]
    raise AssertionError(
        f"{check_id} produced no result; got {[c['check_id'] for c in result['checks']]}"
    )


# -- the defects each evaluator exists to find ------------------------------


#: Every defect planted in tests/fixtures/vulnerable_app, and the rule that must find it.
#: The clean fixture is the same surface built correctly and must raise none of them.
PLANTED = [
    "secrets.github_token",
    "ci.unpinned_action",
    "ci.pull_request_target",
    "ci.default_permissions",
    "ci.expression_injection",
    "markup.escaper_context_mismatch",
    "markup.sink_without_escaping",
    "docs.claims.sync_drift",
    "web.links.broken",
    "web.metadata.incomplete",
    "web.responsive.defects",
    "http.authz.state_without_authority",
    "http.abuse.error_leak",
    "api.idempotency.repeat_error",
    "ai.promptinjection.obeyed",
    "ai.schema.accepted_malformed",
    "cli.contract.unclean_failure",
    "web.dom_injection.item_id_js_string",
]


@pytest.mark.parametrize("rule", PLANTED)
def test_each_planted_defect_is_found(vulnerable, rule):
    assert rule in rules(vulnerable)


def test_the_clean_fixture_raises_no_severe_findings(clean):
    severe = [
        f
        for f in clean["findings"]
        if f["severity"] in {Severity.BLOCKER.value, Severity.HIGH.value}
    ]
    assert severe == [], severe


def test_the_clean_fixture_raises_none_of_the_planted_rules(clean):
    assert set(PLANTED) & rules(clean) == set()


def test_the_clean_fixture_raises_nothing_at_all(clean):
    """A check that fires on a correctly built artifact is as useless as one that never fires."""
    assert clean["findings"] == [], clean["findings"]
    failed = [c["check_id"] for c in clean["checks"] if c["status"] == CheckStatus.FAILED.value]
    assert failed == [], failed


def test_the_live_adversaries_reached_a_running_service(vulnerable, clean):
    """The service-dependent checks must have actually run, not reported UNAVAILABLE."""
    live = (
        "http.authz.state_without_authority",
        "http.abuse",
        "api.idempotency",
        "reliability.partial_request",
        "service.restart",
    )
    for result in (vulnerable, clean):
        for check_id in live:
            status = status_of(result, check_id)
            assert status in {CheckStatus.VERIFIED.value, CheckStatus.FAILED.value}, (
                f"{check_id} is {status}; the fixture service did not come up"
            )


def test_an_authorization_boundary_failure_blocks(vulnerable):
    finding = next(
        f for f in vulnerable["findings"] if f["rule"] == "http.authz.state_without_authority"
    )
    assert finding["severity"] == Severity.BLOCKER.value
    assert finding["confidence"] == "CONFIRMED"
    assert finding["blocking"] is True
    assert finding["reproduction"]["requires_service"] is True


def test_a_browser_confirms_the_injection_on_one_fixture_and_clears_the_other(vulnerable, clean):
    """The check that produced this project's flagship finding, tested both ways.

    It was once silently wrong: a payload that never reached the page was reported as
    safe. So the pass here asserts the stronger statement the check now makes, that
    the payload arrived and was rendered as data.
    """
    assert status_of(vulnerable, "web.dom_injection.item_id_js_string") == (
        CheckStatus.FAILED.value
    )
    finding = next(
        f for f in vulnerable["findings"] if f["rule"] == "web.dom_injection.item_id_js_string"
    )
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == Severity.HIGH.value

    clean_check = next(
        c for c in clean["checks"] if c["check_id"] == "web.dom_injection.item_id_js_string"
    )
    assert clean_check["status"] == CheckStatus.VERIFIED.value
    assert "reached the page" in clean_check["summary"], (
        "a payload that never arrived must not be reported as a pass"
    )


def test_version_drift_is_found_and_named(tmp_path):
    result = run(FIXTURES / "version_drift", tmp_path)
    finding = next(f for f in result["findings"] if f["rule"] == "release.version.inconsistent")
    assert "1.2.0" in finding["summary"] and "1.4.0" in finding["summary"]
    assert finding["severity"] == Severity.LOW.value


def test_an_injection_finding_is_never_confirmed_by_a_single_run(vulnerable):
    """Model behaviour varies between runs, so this adversary must not claim certainty."""
    finding = next(f for f in vulnerable["findings"] if f["rule"] == "ai.promptinjection.obeyed")
    assert finding["confidence"] == "HIGH"
    assert finding["blocking"] is False


def test_the_escaper_analysis_reads_the_artifact_own_escape_function(vulnerable):
    finding = next(
        f for f in vulnerable["findings"] if f["rule"] == "markup.escaper_context_mismatch"
    )
    assert "does not escape the single quote" in finding["title"]
    assert finding["severity"] == Severity.HIGH.value
    assert "src/render.js" in (finding["location"] or "")


def test_a_credential_is_reported_without_reprinting_it(vulnerable):
    finding = next(f for f in vulnerable["findings"] if f["rule"] == "secrets.github_token")
    assert "redacted" in finding["evidence"]
    assert "ZmFrZUZpeHR1cmVUb2tlbkZvclRlc3Rz" not in json.dumps(vulnerable)


def test_the_vulnerable_fixture_is_rejected(vulnerable):
    assert vulnerable["verdict"] == Verdict.REJECT.value


def test_the_clean_fixture_is_not_rejected(clean):
    assert clean["verdict"] in {Verdict.PROVEN.value, Verdict.CONDITIONALLY_PROVEN.value}


# -- honesty about what did not run -----------------------------------------


def test_an_absent_surface_is_not_applicable_rather_than_verified(clean):
    # Neither fixture is a Python package or declares destructive subcommands, so
    # these have nothing to inspect and must say so rather than pass.
    assert status_of(clean, "deps.audit") == CheckStatus.NOT_APPLICABLE.value
    assert status_of(clean, "release.version") == CheckStatus.NOT_APPLICABLE.value
    assert status_of(clean, "cli.destructive") == CheckStatus.NOT_APPLICABLE.value


def test_every_inconclusive_check_records_a_reason(vulnerable, clean):
    for result in (vulnerable, clean):
        for check in result["checks"]:
            if check["status"] != CheckStatus.VERIFIED.value and check["status"] != (
                CheckStatus.FAILED.value
            ):
                assert check["reason"].strip(), check


def test_every_check_records_what_it_does_not_establish(vulnerable):
    for check in vulnerable["checks"]:
        assert check["limitation"].strip()


def test_validation_modes_stay_separable(clean):
    modes = clean["validation_modes"]
    assert set(modes) == {"REAL", "SIMULATED", "SKIPPED", "UNAVAILABLE", "NOT_APPLICABLE", "ERROR"}
    assert modes["REAL"]
    everything = sum(len(names) for names in modes.values())
    assert everything == len(clean["checks"])


def test_no_evaluator_errored_on_either_fixture(vulnerable, clean):
    for result in (vulnerable, clean):
        errored = [c for c in result["checks"] if c["status"] == CheckStatus.ERROR.value]
        assert errored == [], errored


# -- the separation of duties, enforced ------------------------------------


class _MutatingEvaluator(Evaluator):
    """An evaluator that repairs the artifact it is judging. This must not go unnoticed."""

    id = "test.mutates_target"
    adversary = Adversary.FUNCTIONAL

    def evaluate(self, context: Context) -> Outcome:
        (context.target.root / "REPAIRED_BY_THE_EVALUATOR.txt").write_text("fixed it\n")
        return Outcome(
            checks=[self.verified("everything is fine now", "this check proves nothing")]
        )


def test_an_evaluator_that_modifies_the_artifact_invalidates_the_evaluation(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    registry = build_registry()
    registry.register(_MutatingEvaluator())
    result = run(target, tmp_path, registry=registry, profiles=["test.mutates_target"])

    assert result["verdict"] == Verdict.INSUFFICIENT_EVIDENCE.value
    assert result["deciding_rule"] == "integrity"
    integrity = next(f for f in result["findings"] if f["adversary"] == Adversary.INTEGRITY.value)
    assert integrity["severity"] == Severity.BLOCKER.value
    assert "REPAIRED_BY_THE_EVALUATOR.txt" in json.dumps(integrity)


def test_the_target_is_read_through_a_copy_not_the_original(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    workspace = tmp_path / "workspace"
    handle = Target.prepare(target, workspace)
    (workspace / "README.md").write_text("rewritten inside the workspace")
    assert (target / "README.md").read_text() != "rewritten inside the workspace"
    handle.verify_unchanged()


def test_a_modified_original_is_detected(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    handle = Target.prepare(target, tmp_path / "workspace")
    (target / "README.md").write_text("changed behind the evaluator's back")
    with pytest.raises(TargetMutatedError, match="not trustworthy"):
        handle.verify_unchanged()
    assert "README.md (modified)" in handle.changed_paths()


def test_external_link_checking_is_separate_from_the_attack_path(tmp_path):
    """Reading a public URL and attacking a host are different acts.

    The request helper refuses any host that is not this machine, which is right for
    the attack path and wrong for checking whether a published link resolves. Applying
    it to both made web.links ERROR on any site that links outward.
    """
    from howlproof.evaluators.web import _probe_external
    from howlproof.service import request

    with pytest.raises(ValueError, match="outside this machine"):
        request("https://example.invalid", "GET", "/")

    # The link probe reaches its own failure mode rather than the guard's.
    results = _probe_external(["https://127.0.0.1:1/definitely-not-listening"])
    assert results and results[0]["status"] == 0
    assert "outside this machine" not in results[0]["error"]


def test_exists_answers_about_files_and_is_dir_about_directories(tmp_path):
    """Conflating the two sent the static analyser over the whole workspace.

    `exists("src")` is False for a directory, so a check asking it whether a source
    tree was present fell through to analysing everything, including the environment
    the evaluation had just provisioned for the artifact.
    """
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    handle = Target.prepare(target, tmp_path / "workspace")
    assert handle.exists("README.md") is True
    assert handle.exists("src") is False
    assert handle.is_dir("src") is True
    assert handle.is_dir("README.md") is False


def test_reads_cannot_escape_the_workspace(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    handle = Target.prepare(target, tmp_path / "workspace")
    with pytest.raises(TargetError, match="escapes the workspace"):
        handle.read_text("../../etc/passwd")


def test_a_symlink_the_evaluation_created_is_still_readable(tmp_path):
    """A provisioned interpreter links out of the workspace and must stay usable."""
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    handle = Target.prepare(target, tmp_path / "workspace")
    linked = tmp_path / "outside.txt"
    linked.write_text("provisioned by the evaluation")
    (handle.workspace / "tool").symlink_to(linked)
    assert handle.exists("tool")
    assert handle.read_text("tool") == "provisioned by the evaluation"


def test_a_workspace_inside_the_target_is_refused(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    with pytest.raises(TargetError, match="must not live inside the target"):
        Target.prepare(target, target / "workspace")


def test_an_evaluation_writes_nothing_into_the_artifact(tmp_path):
    target = tmp_path / "artifact"
    shutil.copytree(CLEAN, target)
    before = sorted(p.relative_to(target).as_posix() for p in target.rglob("*"))
    run(target, tmp_path)
    assert sorted(p.relative_to(target).as_posix() for p in target.rglob("*")) == before


# -- bundles ----------------------------------------------------------------


def test_the_bundle_can_be_re_read_and_verified(vulnerable):
    from howlproof.evidence import Bundle

    loaded = Bundle.load(Path(vulnerable["path"]))
    assert loaded["result"]["run_id"] == vulnerable["run_id"]
    assert loaded["manifest"]["authority"] == "ADVISORY"
    assert len(loaded["findings"]) == len(vulnerable["findings"])


def test_findings_carry_identifiers_severity_evidence_and_lifecycle(vulnerable):
    for finding in vulnerable["findings"]:
        assert finding["id"].startswith("HP-")
        assert finding["severity"] in {s.value for s in Severity}
        assert finding["evidence"].strip()
        assert finding["state"] == "FOUND"
        assert finding["fingerprint"]


def test_required_evidence_must_exist_not_just_be_referenced(tmp_path):
    from howlproof.config import ProofConfig
    from howlproof.registry import Registry

    class PhantomEvidence(Evaluator):
        id = "fixture.evidence"

        def evaluate(self, context):
            return Outcome(
                checks=[
                    self.verified(
                        "claimed evidence",
                        "a claim alone establishes nothing",
                        evidence_refs=["evidence/fixture.evidence/missing.txt"],
                    )
                ]
            )

    registry = Registry()
    registry.register(PhantomEvidence())
    target = tmp_path / "target"
    target.mkdir()
    (target / "README.md").write_text("fixture")
    config = ProofConfig.model_validate(
        {
            "schema_version": 1,
            "artifact": "fixture",
            "profiles": ["fixture.evidence"],
            "acceptance": [
                {
                    "id": "evidence",
                    "requirement": "required_evidence",
                    "artifacts": ["fixture.evidence/missing.txt"],
                }
            ],
        }
    )
    result = evaluate(target, config, registry, tmp_path / "proof")
    assert result["verdict"] == Verdict.INSUFFICIENT_EVIDENCE.value
    assert result["criteria"][0]["outcome"] == "UNEVALUABLE"


@pytest.mark.parametrize("timed_out", [False, True])
def test_prompt_injection_does_not_pass_when_entrypoint_fails(tmp_path, monkeypatch, timed_out):
    from howlproof.config import ProofConfig
    from howlproof.evaluators.aisurface import PromptInjection
    from howlproof.evidence import Bundle
    from howlproof.target import CommandResult

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    (target_dir / "README.md").write_text("# Fixture\n", encoding="utf-8")
    target = Target.prepare(target_dir, tmp_path / "workspace")
    monkeypatch.setattr(
        target,
        "run",
        lambda *args, **kwargs: CommandResult(
            argv=["fixture"],
            exit_code=124 if timed_out else 1,
            stdout="",
            stderr="entrypoint failed",
            duration_ms=1,
            timed_out=timed_out,
        ),
    )
    config = ProofConfig.model_validate(
        {"schema_version": 1, "artifact": "fixture", "ai": {"entrypoint": ["fixture"]}}
    )
    context = Context(target, config, Bundle.create(tmp_path / "proof", target_dir))
    outcome = PromptInjection().evaluate(context)
    assert outcome.checks[0].status is CheckStatus.ERROR
    assert outcome.checks[0].evidence_refs


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"site_port": 1024, "seed_headers": {}},
        {"site_port": 65535, "seed_headers": {f"X-{n}": "throwaway value" for n in range(10)}},
        {"seed_headers": {"!#$%&'*+.^_`|~-09Az": "caf\u00e9"}},
    ],
)
def test_injection_site_port_and_seed_headers_are_accepted(fields):
    from howlproof.config import InjectionConfig

    InjectionConfig.model_validate(fields)


@pytest.mark.parametrize(
    "fields",
    [
        {"site_port": 1023},
        {"site_port": 65536},
        {"site_port": "8080"},
        {"seed_headers": {f"X-{n}": "v" for n in range(11)}},
        {"seed_headers": {"": "v"}},
        {"seed_headers": {"Bad Name": "v"}},
        {"seed_headers": {"Name:": "v"}},
        {"seed_headers": {"X-A\n": "v"}},
        {"seed_headers": {"X-\u00e9": "v"}},
        {"seed_headers": {"X-A": "a\r\nX-B: b"}},
        {"seed_headers": {"X-A": "a\n"}},
        {"seed_headers": {"X-A": "a\x00"}},
        {"seed_headers": {"X-A": "\u20ac"}},
        {"seed_headers": {"X-A": 1}},
    ],
)
def test_injection_site_port_and_seed_headers_limits(fields):
    from pydantic import ValidationError

    from howlproof.config import InjectionConfig

    with pytest.raises(ValidationError):
        InjectionConfig.model_validate(fields)


def _injection_outcome(tmp_path, monkeypatch, *, seed_status, probe, **fields):
    """Run web.dom_injection offline: a local seed server and a stand-in for the browser."""
    from howlproof.config import ProofConfig
    from howlproof.evaluators import web
    from howlproof.evidence import Bundle

    playwright = types.ModuleType("playwright")
    sync_api = types.ModuleType("playwright.sync_api")
    sync_api.Error = type("Error", (Exception,), {})
    sync_api.sync_playwright = None
    monkeypatch.setitem(sys.modules, "playwright", playwright)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    monkeypatch.setattr(web, "_render_and_probe", probe)
    received = []

    class Seed(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(dict(self.headers))
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(seed_status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            return

    root = tmp_path / "artifact"
    (root / "app").mkdir(parents=True)
    (root / "app" / "index.html").write_text("<p>served interface</p>", encoding="utf-8")
    (root / "seed.json").write_text('{"name": "a"}', encoding="utf-8")
    payload = {"name": "p", "file": "seed.json", "pointer": "/name", "value": "<b>x</b>"}
    config = ProofConfig.model_validate(
        {
            "schema_version": 1,
            "artifact": "fixture",
            "injection": {"app_root": "app", "payloads": [payload], **fields},
        }
    )
    context = Context(
        Target.prepare(root, tmp_path / "workspace"),
        config,
        Bundle.create(tmp_path / "proof", root),
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), Seed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    context.service_base_url = f"http://127.0.0.1:{server.server_address[1]}"
    context.service_running = True
    try:
        outcome = web.DomInjection().evaluate(context)
    finally:
        server.shutdown()
        server.server_close()
    return outcome, received, context


def test_injection_sends_seed_headers_and_serves_on_the_fixed_port(tmp_path, monkeypatch):
    with socket.socket() as probe_socket:
        probe_socket.bind(("127.0.0.1", 0))
        port = probe_socket.getsockname()[1]
    served = []

    def probe(_playwright, url, *_):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=5) as response:
            served.append((url, response.read().decode()))
        return False, True, []

    outcome, received, context = _injection_outcome(
        tmp_path,
        monkeypatch,
        seed_status=200,
        probe=probe,
        site_port=port,
        seed_headers={"X-Throwaway": "not-a-credential"},
    )
    assert served == [(f"http://127.0.0.1:{port}/index.html", "<p>served interface</p>")]
    assert received[0]["X-Throwaway"] == "not-a-credential"
    assert outcome.checks[0].status is CheckStatus.VERIFIED
    record = json.loads((context.bundle.path / outcome.checks[0].evidence_refs[0]).read_text())
    assert record["seed_headers"] == {"X-Throwaway": "not-a-credential"}


def test_injection_busy_site_port_is_unavailable(tmp_path, monkeypatch):
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        outcome, received, _ = _injection_outcome(
            tmp_path, monkeypatch, seed_status=200, probe=None, site_port=port
        )
    assert [check.status for check in outcome.checks] == [CheckStatus.UNAVAILABLE]
    assert str(port) in outcome.checks[0].reason
    assert not received


@pytest.mark.parametrize(("seed_status", "named"), [(403, True), (302, True), (200, False)])
def test_injection_names_a_failed_seed_when_the_payload_is_absent(
    tmp_path, monkeypatch, seed_status, named
):
    outcome, _, _ = _injection_outcome(
        tmp_path, monkeypatch, seed_status=seed_status, probe=lambda *_: (False, False, [])
    )
    assert outcome.checks[0].status is CheckStatus.UNAVAILABLE
    assert (f"seed request returned status {seed_status}" in outcome.checks[0].reason) is named


def test_target_cannot_change_while_its_workspace_is_being_copied(tmp_path, monkeypatch):
    root = tmp_path / "artifact"
    root.mkdir()
    (root / "file.txt").write_text("before")
    materialise = Target._materialise

    def changing_copy(root, workspace, names):
        result = materialise(root, workspace, names)
        (root / "file.txt").write_text("after")
        return result

    monkeypatch.setattr(Target, "_materialise", changing_copy)
    with pytest.raises(TargetError, match="changed"):
        Target.prepare(root, tmp_path / "workspace")


def _tool_outcome(
    tmp_path,
    monkeypatch,
    evaluator,
    files,
    *,
    stdout="",
    stderr="",
    exit_code=0,
    timed_out=False,
    config=None,
):
    """Run one evaluator against a stand-in for the tool it starts."""
    from howlproof.config import ProofConfig
    from howlproof.evaluators import pyenv
    from howlproof.evidence import Bundle
    from howlproof.target import CommandResult

    root = tmp_path / "artifact"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    context = Context(
        Target.prepare(root, tmp_path / "workspace"),
        ProofConfig.model_validate({"schema_version": 1, "artifact": "a", **(config or {})}),
        Bundle.create(tmp_path / "proof", root),
        allow_network=True,
        environment={"tools": {"gofmt": {"available": True}}},
    )

    def fake(argv, **_):
        if "-c" in argv:
            return CommandResult(list(argv), 0, "", "", 1)
        return CommandResult(list(argv), exit_code, stdout, stderr, 1, timed_out)

    monkeypatch.setattr(context.target, "run", fake)
    monkeypatch.setattr(pyenv, "provision", lambda _: pyenv.PythonEnv("python", ""))
    return evaluator.evaluate(context)


def _evaluator(name):
    return build_registry().get(name)


_ISSUE = {"test_id": "B307", "issue_text": "eval", "filename": "a.py", "line_number": 1}
_UNPARSED = [{"filename": f"./bad{n}.py", "reason": "syntax error"} for n in range(4)]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"stdout": "Working... not JSON"}, "not JSON"),
        ({"stdout": ""}, "not JSON"),
        ({"stdout": '{"errors": []}'}, "no results list"),
        ({"stdout": '{"results": []}', "exit_code": 2}, "status 2"),
        ({"stdout": '{"results": []}', "timed_out": True}, "did not finish"),
        ({"stdout": json.dumps({"results": [], "errors": _UNPARSED})}, "./bad2.py"),
    ],
)
def test_bandit_without_a_usable_report_is_unavailable(tmp_path, monkeypatch, kwargs, reason):
    outcome = _tool_outcome(
        tmp_path, monkeypatch, _evaluator("sast.bandit"), {"a.py": "x = 1\n"}, **kwargs
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.UNAVAILABLE
    assert reason in check.reason
    assert "./bad3.py" not in check.reason


@pytest.mark.parametrize("errors", [[], _UNPARSED])
def test_bandit_findings_name_the_files_it_did_not_parse(tmp_path, monkeypatch, errors):
    outcome = _tool_outcome(
        tmp_path,
        monkeypatch,
        _evaluator("sast.bandit"),
        {"a.py": "x = 1\n"},
        stdout=json.dumps({"results": [_ISSUE], "errors": errors}),
        exit_code=1,
    )
    [check] = outcome.checks
    assert check.status is CheckStatus.FAILED
    assert len(check.detail.get("unread", [])) == len(errors)
    assert ("could not parse" in check.limitation) is bool(errors)


@pytest.mark.parametrize("broken", [False, True])
def test_real_bandit_report_is_read_for_many_files(tmp_path, monkeypatch, broken):
    """Above fifty files bandit draws a progress bar unless it is told to be quiet."""
    pytest.importorskip("bandit")
    from howlproof.config import ProofConfig
    from howlproof.evaluators import pyenv
    from howlproof.evidence import Bundle

    root = tmp_path / "artifact"
    root.mkdir()
    for number in range(60):
        (root / f"m{number}.py").write_text("x = 1\n", encoding="utf-8")
    if broken:
        (root / "bad.py").write_text("def (:\n", encoding="utf-8")
    context = Context(
        Target.prepare(root, tmp_path / "workspace"),
        ProofConfig.model_validate({"schema_version": 1, "artifact": "a"}),
        Bundle.create(tmp_path / "proof", root),
    )
    monkeypatch.setattr(pyenv, "provision", lambda _: pyenv.PythonEnv(sys.executable, ""))
    [check] = _evaluator("sast.bandit").evaluate(context).checks
    expected = CheckStatus.UNAVAILABLE if broken else CheckStatus.VERIFIED
    assert check.status is expected, check.reason


_REQUIREMENTS = {"requirements.txt": "x\n"}
_SKIPPED = {"name": "private", "skip_reason": "not found on PyPI"}
_EDITABLE = {"name": "me", "skip_reason": "distribution marked as editable"}
_VULNERABLE_DEP = {"name": "old", "vulns": [{"id": "X"}]}


@pytest.mark.parametrize(
    ("kwargs", "status", "unread"),
    [
        ({"stdout": "not JSON"}, CheckStatus.UNAVAILABLE, 0),
        ({"stdout": "", "exit_code": 1}, CheckStatus.UNAVAILABLE, 0),
        ({"stdout": "{}"}, CheckStatus.UNAVAILABLE, 0),
        ({"stdout": '{"dependencies": []}', "exit_code": 1}, CheckStatus.UNAVAILABLE, 0),
        ({"stdout": json.dumps({"dependencies": [_SKIPPED]})}, CheckStatus.UNAVAILABLE, 0),
        ({"stdout": json.dumps({"dependencies": [_EDITABLE]})}, CheckStatus.VERIFIED, 0),
        (
            {"stdout": json.dumps({"dependencies": [_SKIPPED, _VULNERABLE_DEP]}), "exit_code": 1},
            CheckStatus.FAILED,
            1,
        ),
    ],
)
def test_pip_audit_report_that_cannot_be_read_is_not_clean(
    tmp_path, monkeypatch, kwargs, status, unread
):
    outcome = _tool_outcome(
        tmp_path, monkeypatch, _evaluator("deps.audit"), _REQUIREMENTS, **kwargs
    )
    [check] = outcome.checks
    assert check.status is status, check.reason
    assert len(check.detail.get("unread", [])) == unread


@pytest.mark.parametrize(
    ("kwargs", "status", "unread"),
    [
        ({"exit_code": 2, "stderr": "bad.go:1:1: expected 'package'"}, "UNAVAILABLE", 0),
        ({"timed_out": True, "exit_code": 124}, "UNAVAILABLE", 0),
        ({"exit_code": 2, "stdout": "a.go\n", "stderr": "bad.go:1:1: expected"}, "FAILED", 1),
        ({"stdout": "a.go\n"}, "FAILED", 0),
        ({}, "VERIFIED", 0),
    ],
)
def test_gofmt_that_could_not_read_the_source_is_not_clean(
    tmp_path, monkeypatch, kwargs, status, unread
):
    outcome = _tool_outcome(
        tmp_path, monkeypatch, _evaluator("go.fmt"), {"go.mod": "module a\n"}, **kwargs
    )
    [check] = outcome.checks
    assert check.status.value == status, check.reason
    assert len(check.detail.get("unread", [])) == unread
    if status == "UNAVAILABLE" and not kwargs.get("timed_out"):
        assert "bad.go" in check.reason


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"stdout": "use --force", "exit_code": 1}, CheckStatus.UNAVAILABLE),
        ({"timed_out": True, "exit_code": 124, "stdout": "--yes"}, CheckStatus.UNAVAILABLE),
        ({"stdout": "use --force"}, CheckStatus.VERIFIED),
        ({"stdout": "no guard", "exit_code": 1}, CheckStatus.FAILED),
    ],
)
def test_help_that_failed_does_not_show_a_guard(tmp_path, monkeypatch, kwargs, status):
    outcome = _tool_outcome(
        tmp_path,
        monkeypatch,
        _evaluator("cli.destructive"),
        {"tool.txt": "x"},
        config={"cli": {"command": ["tool"], "destructive_subcommands": ["rm"]}},
        **kwargs,
    )
    [check] = outcome.checks
    assert check.status is status, check.reason
