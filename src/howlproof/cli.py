"""Command line for HowlProof.

Exit codes carry the verdict so a pipeline can branch without parsing output, and
every failure path prints a single machine-readable JSON object on stderr rather
than a traceback.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from yaml import YAMLError

from howlproof import __version__
from howlproof.attestation import SignatureError
from howlproof.config import ProofConfig, default_config, find_config, read_config
from howlproof.evaluators import build_registry
from howlproof.evidence import Bundle, BundleError, environment_probe, find_bundle
from howlproof.handoff import TARGETS, render, verification_plan
from howlproof.ledger import Ledger, LedgerError
from howlproof.model import (
    EXIT_CODES,
    EXIT_INTEGRITY,
    EXIT_INTERNAL,
    EXIT_USAGE,
    VERDICT_DEFINITIONS,
    VERDICT_RANK,
    FindingState,
    Verdict,
)
from howlproof.registry import load_profiles, select
from howlproof.regression_replay import ReplayIntegrityError
from howlproof.report import render_report, render_terminal
from howlproof.reproduce import FixRefused, replay, verify_fix
from howlproof.target import TargetError

DEFAULT_EVIDENCE_ROOT = Path("proof")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="howlproof",
        description=(
            "Independent red-team QA for the Howl ecosystem. HowlProof judges artifacts and "
            "produces evidence; it never repairs the artifact it is judging."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    improvement = commands.add_parser(
        "verify-improvement", help="Check pinned Writer rendering evidence"
    )
    for name in ("candidate", "baseline", "current", "regression"):
        improvement.add_argument(name, type=Path)
    improvement.add_argument("--sha256", nargs=4, required=True)
    improvement.add_argument(
        "--record-in", type=Path, help="Record a supported verdict in this local store"
    )

    init = commands.add_parser("init", help="create a starter contract without overwriting one")
    init.add_argument("target", type=Path, nargs="?", default=Path("."))
    init.add_argument("--profile", action="append", dest="profiles", default=[])
    init.add_argument("--require-check", action="append", default=[], dest="required_checks")
    init.add_argument(
        "--artifact", help="stable artifact identity; defaults to a sanitized directory name"
    )

    evaluate = commands.add_parser("evaluate", help="challenge an artifact and issue a verdict")
    evaluate.add_argument("target", type=Path)
    evaluate.add_argument(
        "--config",
        type=Path,
        help="evaluation contract; defaults to the artifact's own howlproof.yaml",
    )
    evaluate.add_argument("--profile", action="append", dest="profiles", default=[])
    evaluate.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE_ROOT)
    evaluate.add_argument(
        "--allow-network", action="store_true", help="permit checks that reach outside this machine"
    )
    evaluate.add_argument(
        "--acquisition-store",
        type=Path,
        help="operator-owned store written by `howlproof acquire`; without it no evidence "
        "source can be verified and sourced claims stay INCONCLUSIVE",
    )
    evaluate.add_argument(
        "--allow-evidence-in-target",
        action="store_true",
        help="write the bundle inside the artifact; refused by default",
    )
    evaluate.add_argument(
        "--scope-file",
        type=Path,
        help="optional caller-owned JSON object sealed as scope.json inside the bundle",
    )
    evaluate.add_argument("--json", action="store_true", help="print the result document")
    evaluate.add_argument(
        "--fail-under", choices=[v.value for v in Verdict], help="exit 0 for this verdict or better"
    )

    acquire = commands.add_parser(
        "acquire",
        help="record where an evidence source came from; the only command that may fetch",
    )
    acquire.add_argument("--store", type=Path, required=True, help="acquisition store directory")
    origin = acquire.add_mutually_exclusive_group(required=True)
    origin.add_argument("--url", help="fetch one http(s) URL (public hosts only, bounded)")
    origin.add_argument("--file", type=Path, help="register a file you already hold")
    acquire.add_argument("--source-url", help="with --file: where you attest the file came from")
    acquire.add_argument("--operator", help="with --file: who attests to it")

    calibration = commands.add_parser(
        "calibrate", help="measure a labelled synthetic source corpus"
    )
    calibration.add_argument("corpus", type=Path)
    calibration.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE_ROOT)

    validate = commands.add_parser("validate", help="strictly validate an evaluation contract")
    validate.add_argument("config", type=Path)

    profiles = commands.add_parser("profiles", help="list or show evaluation profiles")
    profiles.add_argument("name", nargs="?")

    commands.add_parser("doctor", help="report which tooling is actually available")

    for name, help_text in (
        ("inspect", "re-verify a bundle's integrity and print its result"),
        ("explain", "show why a bundle reached its verdict"),
        ("report", "print a bundle's report"),
    ):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("bundle", type=Path)
        if name == "report":
            sub.add_argument("--format", choices=["md", "json"], default="md")

    findings = commands.add_parser("findings", help="list findings from a bundle or the ledger")
    findings.add_argument("bundle", type=Path, nargs="?")
    findings.add_argument("--ledger", type=Path, help="read the finding ledger under this root")
    findings.add_argument("--artifact")
    findings.add_argument("--severity")
    findings.add_argument("--state")
    findings.add_argument("--json", action="store_true")

    reproduce = commands.add_parser("reproduce", help="re-execute a finding's recorded steps")
    reproduce.add_argument("finding")
    reproduce.add_argument("--bundle", type=Path, required=True)
    reproduce.add_argument("--target", type=Path, required=True)
    reproduce.add_argument("--config", type=Path)
    reproduce.add_argument("--json", action="store_true")

    verify = commands.add_parser(
        "verify-fix", help="re-run the evaluator that raised a finding against a changed artifact"
    )
    verify.add_argument("finding")
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--target", type=Path, required=True)
    verify.add_argument("--config", type=Path)
    verify.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE_ROOT)
    verify.add_argument("--allow-network", action="store_true")
    verify.add_argument("--json", action="store_true")

    replay_fixed_cmd = commands.add_parser(
        "replay-fixed",
        help="re-evaluate VERIFIED_FIXED findings against selected Git revisions",
    )
    replay_fixed_cmd.add_argument(
        "--ledger", type=Path, required=True, help="read-only historical evidence root"
    )
    replay_fixed_cmd.add_argument(
        "--repo", type=Path, required=True, help="read-only local Git repository"
    )
    replay_fixed_cmd.add_argument(
        "--revision",
        action="append",
        dest="revisions",
        required=True,
        help="Git revision expression to replay against (repeatable)",
    )
    replay_fixed_cmd.add_argument(
        "--output-root",
        type=Path,
        required=True,
        help="fresh output root strictly separate from --ledger and --repo",
    )
    replay_fixed_cmd.add_argument("--artifact", help="restrict replay to one artifact identity")
    replay_fixed_cmd.add_argument(
        "--config", type=Path, help="optional explicit evaluation contract"
    )
    replay_fixed_cmd.add_argument(
        "--allow-network", action="store_true", help="permit checks that reach outside this machine"
    )
    replay_fixed_cmd.add_argument(
        "--prepare",
        type=Path,
        metavar="EXECUTABLE",
        help="run in each revision copy before replay, for example to build it; it runs with "
        "your permissions, like the contract's service command, and may add files but not "
        "change or remove the revision's own",
    )
    replay_fixed_cmd.add_argument("--json", action="store_true", help="print the replay report")

    accept = commands.add_parser(
        "accept",
        help="record a decision to live with a finding, with a reason that stays attached",
    )
    accept.add_argument("finding")
    accept.add_argument("--evidence-root", type=Path, default=DEFAULT_EVIDENCE_ROOT)
    accept.add_argument(
        "--reason",
        required=True,
        help="why this finding is acceptable; required, and checked for substance",
    )
    accept.add_argument(
        "--state",
        choices=[FindingState.ACCEPTED_RISK.value, FindingState.WONT_FIX.value],
        default=FindingState.ACCEPTED_RISK.value,
    )

    compare = commands.add_parser("compare", help="compare two evaluations of the same artifact")
    compare.add_argument("bundles", type=Path, nargs=2)

    handoff = commands.add_parser("handoff", help="write a sibling component's file contract")
    handoff.add_argument("bundle", type=Path)
    handoff.add_argument(
        "--for", dest="target", required=True, choices=[*TARGETS, "verification-plan"]
    )
    handoff.add_argument("--output", type=Path, help="write here instead of standard output")
    plane = commands.add_parser("plane", help="verify a bundle and ingest its findings into Plane")
    plane.add_argument("bundle", type=Path, help="exact bundle directory (not an evidence root)")
    plane.add_argument(
        "--run-dir", type=Path, required=True, help="new directory outside the bundle"
    )
    plane.add_argument("--executable", default="howlplane")
    plane.add_argument("--timeout", type=float, default=120)
    plane.add_argument("--signature", type=Path)
    plane.add_argument("--allowed-signers", type=Path)
    plane.add_argument("--identity")
    attest = commands.add_parser("attest", help="sign an intact bundle with an explicit SSH key")
    attest.add_argument("bundle", type=Path)
    attest.add_argument("--key", type=Path, required=True)
    attest.add_argument("--output", type=Path, required=True)
    authenticate = commands.add_parser(
        "verify-attestation", help="authenticate a bundle using explicit SSH trust"
    )
    authenticate.add_argument("bundle", type=Path)
    authenticate.add_argument("--signature", type=Path, required=True)
    authenticate.add_argument("--allowed-signers", type=Path, required=True)
    authenticate.add_argument("--identity", required=True)
    interop = commands.add_parser(
        "interop", help="print the howl.interop/v1 descriptor other Howl components check"
    )
    interop.add_argument("--json", action="store_true", help="JSON output (the default)")
    return parser


@contextmanager
def _signals_as_interrupt() -> Iterator[None]:
    """Let SIGTERM and SIGHUP end a run as Ctrl-C does, so that its cleanup happens."""
    # Python allows handlers to be set from the main thread only.
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    interrupted = False

    def interrupt(*_: object) -> None:
        nonlocal interrupted
        # `timeout` and systemd may signal twice, which must not cut the cleanup short.
        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt

    saved = {}
    try:
        for name in ("SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            # An ignored signal stays ignored, as SIGHUP is under nohup.
            if number is not None and signal.getsignal(number) not in (signal.SIG_IGN, None):
                saved[number] = signal.signal(number, interrupt)
        yield
    finally:
        for number, previous in saved.items():
            signal.signal(number, previous)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        with _signals_as_interrupt():
            return _dispatch(args)
    except (SignatureError, ReplayIntegrityError) as error:
        return _fail(str(error), EXIT_INTEGRITY)
    except (BundleError, LedgerError, TargetError, FixRefused, KeyError) as error:
        return _fail(str(error).strip("'"), EXIT_USAGE)
    except ValidationError as error:
        details = [
            {"field": ".".join(map(str, item["loc"])), "problem": item["msg"]}
            for item in error.errors()
        ]
        print(
            json.dumps({"error": "invalid configuration", "details": details[:20]}),
            file=sys.stderr,
        )
        return EXIT_USAGE
    except (YAMLError, ValueError) as error:
        return _fail(str(error), EXIT_USAGE)
    except OSError as error:
        return _fail(f"{type(error).__name__}: {error}", EXIT_USAGE)
    except KeyboardInterrupt:
        # After a hangup there may be no terminal left to tell.
        with suppress(OSError):
            return _fail("interrupted", EXIT_INTERNAL)
        return EXIT_INTERNAL


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "interop":
        from howlproof.interop_descriptor import describe

        print(json.dumps(describe(build_parser()), indent=2))
        return 0
    if args.command == "verify-improvement":
        from howlproof.improvement import verify_improvement_evidence

        print(
            json.dumps(
                verify_improvement_evidence(
                    args.candidate,
                    args.baseline,
                    args.current,
                    args.regression,
                    args.sha256,
                    args.record_in,
                ),
                indent=2,
            )
        )
        return 0
    if args.command == "init":
        from howlproof.initialize import initialize

        print(
            json.dumps(initialize(args.target, args.profiles, args.required_checks, args.artifact))
        )
        return 0
    if args.command == "evaluate":
        return _evaluate(args)
    if args.command == "acquire":
        return _acquire(args)
    if args.command == "calibrate":
        from howlproof.calibration import calibrate

        result = calibrate(args.corpus, args.evidence_root, build_registry())
        print(json.dumps(result, indent=2))
        if result["passed"]:
            return 0
        return EXIT_CODES[
            Verdict.INSUFFICIENT_EVIDENCE if result["inconclusive_cases"] else Verdict.REJECT
        ]
    if args.command == "validate":
        config = read_config(args.config)
        print(
            json.dumps(
                {
                    "valid": True,
                    "artifact": config.artifact,
                    "profiles": config.profiles,
                    "criteria": len(config.acceptance),
                }
            )
        )
        return 0
    if args.command == "profiles":
        return _profiles(args)
    if args.command == "doctor":
        return _doctor()
    if args.command in {"inspect", "explain", "report"}:
        return _read_bundle(args)
    if args.command == "findings":
        return _findings(args)
    if args.command == "reproduce":
        return _reproduce(args)
    if args.command == "verify-fix":
        return _verify_fix(args)
    if args.command == "replay-fixed":
        return _replay_fixed(args)
    if args.command == "accept":
        return _accept(args)
    if args.command == "compare":
        return _compare(args)
    if args.command == "attest":
        from howlproof.attestation import sign

        print(json.dumps(sign(args.bundle, args.key, args.output)))
        return 0
    if args.command == "verify-attestation":
        from howlproof.attestation import verify

        print(json.dumps(verify(args.bundle, args.signature, args.allowed_signers, args.identity)))
        return 0
    if args.command == "plane":
        from howlproof.plane import ingest

        authentication = None
        if any((args.signature, args.allowed_signers, args.identity)):
            if not all((args.signature, args.allowed_signers, args.identity)):
                raise ValueError(
                    "signed ingestion requires --signature, --allowed-signers and --identity"
                )
            from howlproof.attestation import verify

            authentication = verify(
                args.bundle, args.signature, args.allowed_signers, args.identity
            )
        bundle = Bundle.load(args.bundle.resolve())
        if authentication:
            import hashlib

            current_hash = hashlib.sha256((args.bundle / "manifest.json").read_bytes()).hexdigest()
            if current_hash != authentication["manifest_sha256"]:
                raise SignatureError("manifest changed before ingestion")
        if args.run_dir.resolve().is_relative_to(args.bundle.resolve()):
            raise ValueError("Plane run directory must be outside the sealed bundle")
        target_root = bundle["result"].get("target", {}).get("root")
        if target_root and args.run_dir.resolve().is_relative_to(Path(target_root).resolve()):
            raise ValueError("Plane run directory must be outside the evaluated target")
        record = ingest(
            bundle["result"],
            args.run_dir,
            executable=args.executable,
            timeout=args.timeout,
            authentication=authentication,
        )
        print(json.dumps(record))
        return int(record["exit_code"])
    if args.command == "handoff":
        return _handoff(args)
    return _fail(f"unknown command: {args.command}", EXIT_USAGE)


def _load_config(
    target: Path, explicit: Path | None, profiles: list[str]
) -> tuple[ProofConfig, str]:
    if explicit is not None:
        config = read_config(explicit)
        source = str(explicit)
    else:
        found = find_config(target)
        if found is None:
            from howlproof.initialize import artifact_name

            config = default_config(artifact_name(target), profiles or ["default"])
            source = "generated default (the artifact declares no contract)"
            return config, source
        config = read_config(found)
        source = str(found)
    if profiles:
        config = ProofConfig.model_validate({**config.model_dump(), "profiles": profiles})
    return config, source


def _acquire(args: argparse.Namespace) -> int:
    """Explicit, opt-in retrieval. Failures are recorded in the store, not swallowed."""
    from howlproof.acquire import AcquireError, AcquisitionStore, acquire_file, acquire_url

    store = AcquisitionStore(args.store)
    source = args.url or str(args.file)
    try:
        record, raw = (
            acquire_url(args.url)
            if args.url
            else acquire_file(args.file, source_url=args.source_url, operator=args.operator)
        )
        sealed = store.add(record, raw)
    except AcquireError as error:
        try:
            store.log_failure(source, str(error))
        except AcquireError as log_error:
            return _fail(f"{error}; could not log failure: {log_error}", EXIT_USAGE)
        return _fail(str(error), EXIT_USAGE)
    print(json.dumps(sealed, indent=2, sort_keys=True))
    return 0


def _evaluate(args: argparse.Namespace) -> int:
    from howlproof.engine import EvaluationError, evaluate

    config, source = _load_config(args.target, args.config, args.profiles)
    try:
        result = evaluate(
            target_root=args.target,
            config=config,
            registry=build_registry(),
            evidence_root=args.evidence_root,
            allow_network=args.allow_network,
            allow_evidence_in_target=args.allow_evidence_in_target,
            config_source=source,
            acquisition_store=args.acquisition_store,
            scope_file=args.scope_file,
        )
    except EvaluationError as error:
        return _fail(str(error), EXIT_USAGE)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_terminal(result))

    verdict = Verdict(result["verdict"])
    if result["deciding_rule"] == "integrity":
        return EXIT_INTEGRITY
    if args.fail_under:
        return (
            0
            if VERDICT_RANK[verdict] <= VERDICT_RANK[Verdict(args.fail_under)]
            else EXIT_CODES[verdict]
        )
    return EXIT_CODES[verdict]


def _profiles(args: argparse.Namespace) -> int:
    profiles = load_profiles()
    if args.name:
        if args.name not in profiles:
            return _fail(f"unknown profile: {args.name}", EXIT_USAGE)
        registry = build_registry()
        detail = {
            "name": args.name,
            **profiles[args.name],
            "adversaries": sorted(
                {registry.get(e).adversary.value for e in profiles[args.name]["evaluators"]}
            ),
        }
        print(json.dumps(detail, indent=2))
        return 0
    print(
        json.dumps(
            {
                name: {
                    "description": data.get("description", "").strip(),
                    "evaluators": len(data["evaluators"]),
                }
                for name, data in profiles.items()
            },
            indent=2,
        )
    )
    return 0


def _doctor() -> int:
    registry = build_registry()
    probe = environment_probe(registry.tools(registry.names()))
    unavailable = [name for name, row in probe["tools"].items() if not row.get("available")]
    probe["evaluators"] = registry.names()
    probe["unavailable"] = unavailable
    probe["note"] = (
        "Checks whose tooling is unavailable report UNAVAILABLE and never VERIFIED. An "
        "evaluation run on this machine will be correspondingly narrower."
    )
    print(json.dumps(probe, indent=2))
    return 0 if not unavailable else EXIT_CODES[Verdict.CONDITIONALLY_PROVEN]


def _read_bundle(args: argparse.Namespace) -> int:
    bundle = Bundle.load(find_bundle(args.bundle))
    result = bundle["result"]
    if args.command == "report":
        if args.format == "json":
            print(json.dumps(result, indent=2))
        else:
            print(render_report(result))
        return 0
    if args.command == "explain":
        print(
            json.dumps(
                {
                    "run_id": result["run_id"],
                    "verdict": result["verdict"],
                    "definition": VERDICT_DEFINITIONS[Verdict(result["verdict"])],
                    "deciding_rule": result["deciding_rule"],
                    "rationale": result["rationale"],
                    "criteria": result["criteria"],
                    "validation_modes": result["validation_modes"],
                    "limitations": result["limitations"],
                },
                indent=2,
            )
        )
        return 0
    print(
        json.dumps(
            {
                "integrity": "VERIFIED",
                "run_id": result["run_id"],
                "artifact": result["artifact"],
                "verdict": result["verdict"],
                "files": len(bundle["manifest"]["file_hashes"]),
                "implementation_hash": bundle["manifest"]["implementation_hash"],
                "path": bundle["path"],
            },
            indent=2,
        )
    )
    return EXIT_CODES[Verdict(result["verdict"])]


def _findings(args: argparse.Namespace) -> int:
    if args.ledger:
        rows: list[dict[str, Any]] = Ledger.open(args.ledger).entries(args.artifact)
    elif args.bundle:
        rows = Bundle.load(find_bundle(args.bundle))["findings"]
    else:
        return _fail("findings needs either a bundle path or --ledger", EXIT_USAGE)
    if args.severity:
        rows = [row for row in rows if row.get("severity") == args.severity.upper()]
    if args.state:
        rows = [row for row in rows if row.get("state") == args.state.upper()]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No findings match.")
        return 0
    for row in rows:
        print(
            f"{row.get('id', '?'):<14} {row.get('severity', '?'):<13} "
            f"{row.get('state', '?'):<22} {row.get('title', '')}"
        )
    return 0


def _reproduce(args: argparse.Namespace) -> int:
    bundle = Bundle.load(find_bundle(args.bundle))
    finding = _find(bundle, args.finding)
    config, _ = _load_config(args.target, args.config, [])
    outcome = replay(finding, args.target, config)
    payload = {"finding": finding["id"], **outcome.to_dict()}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"{finding['id']}: {outcome.outcome}")
        print(f"  {outcome.reason}")
        for step in outcome.steps:
            mark = {True: "observed", False: "not observed", None: "setup"}[step.matched]
            print(f"  [{mark}] {step.description}")
    if outcome.integrity_violation:
        return EXIT_INTEGRITY
    return 0 if outcome.outcome in {"CONFIRMED", "NOT_REPRODUCED"} else EXIT_USAGE


def _verify_fix(args: argparse.Namespace) -> int:
    bundle = Bundle.load(find_bundle(args.bundle))
    finding = _find(bundle, args.finding)
    config, _ = _load_config(args.target, args.config, [])
    artifact = bundle["manifest"].get("artifact")
    if artifact != config.artifact:
        raise FixRefused("artifact identity does not match the original evidence bundle")
    recorded_tree_digest = bundle["target"].get("tree_digest_before", "")
    if not recorded_tree_digest:
        raise FixRefused("the original bundle carries no target digest to verify against")
    outcome = verify_fix(
        finding=finding,
        recorded_tree_digest=recorded_tree_digest,
        target_root=args.target,
        config=config,
        registry=build_registry(),
        evidence_root=args.evidence_root,
        allow_network=args.allow_network,
    )
    ledger = Ledger.open(args.evidence_root)
    lifecycle_recorded = False
    try:
        record = ledger.get(artifact, finding["id"])
        if record["fingerprint"] != finding["fingerprint"]:
            raise LedgerError("the ledger identifier refers to a different fingerprint")
        ledger.record_state(
            artifact,
            finding["id"],
            FindingState(outcome.outcome),
            outcome.detail.get("run_id", ""),
            outcome.reason,
        )
        ledger.save()
        lifecycle_recorded = True
    except LedgerError:
        pass
    payload = {
        "finding": finding["id"],
        "artifact": artifact,
        "lifecycle_recorded": lifecycle_recorded,
        **outcome.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"{finding['id']}: {outcome.outcome}")
        print(f"  {outcome.reason}")
        print(f"  re-evaluation: {outcome.detail.get('path', 'none')}")
    return 0 if outcome.outcome == FindingState.VERIFIED_FIXED.value else EXIT_CODES[Verdict.REJECT]


def _replay_fixed(args: argparse.Namespace) -> int:
    from howlproof.regression_replay import exit_code_for_report, replay_fixed

    report = replay_fixed(
        ledger_root=args.ledger,
        repo_root=args.repo,
        revisions=args.revisions,
        output_root=args.output_root,
        artifact=args.artifact,
        config_path=args.config,
        allow_network=args.allow_network,
        registry=build_registry(),
        prepare=args.prepare,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        counts = report["counts"]
        print(
            f"replay-fixed {report['run_id']}: {report['status']} "
            f"(still_fixed={counts['still_fixed']}, "
            f"regressed={counts['regressed']}, "
            f"inconclusive={counts['inconclusive']})"
        )
        if report.get("reason"):
            print(f"  {report['reason']}")
        for item in report["results"]:
            print(
                f"  [{item['status']}] {item['revision'][:12]} "
                f"{item['finding_id']} ({item['artifact']}): {item['reason']}"
            )
        print(f"  report: {report['report_path']}")
    return exit_code_for_report(report)


#: A dismissal has to say something. HowlPlane's reconciliation refuses a silent one
#: and so does this, at the point the decision is recorded rather than when it is read.
MINIMUM_REASON = 20


def _accept(args: argparse.Namespace) -> int:
    """Move a finding to a dismissed state. The reason travels with it, permanently."""
    reason = args.reason.strip()
    if len(reason) < MINIMUM_REASON:
        return _fail(
            f"a dismissal reason must be at least {MINIMUM_REASON} characters and explain why "
            "the finding is acceptable; silent dismissal is what this field exists to prevent",
            EXIT_USAGE,
        )
    ledger = Ledger.open(args.evidence_root)
    artifact, record = ledger.find_anywhere(args.finding)
    updated = ledger.record_state(
        artifact, args.finding, FindingState(args.state), record.get("last_seen_run", ""), reason
    )
    ledger.save()
    print(
        json.dumps(
            {
                "finding": args.finding,
                "artifact": artifact,
                "state": updated["state"],
                "reason": reason,
                "note": (
                    "This finding no longer blocks a verdict. It remains in the ledger with "
                    "this reason attached, and reappears in every report."
                ),
            },
            indent=2,
        )
    )
    return 0


def _compare(args: argparse.Namespace) -> int:
    first, second = (Bundle.load(find_bundle(path))["result"] for path in args.bundles)
    ids = {f["id"] for f in first["findings"]}, {f["id"] for f in second["findings"]}
    print(
        json.dumps(
            {
                "artifact": [first["artifact"], second["artifact"]],
                "run_id": [first["run_id"], second["run_id"]],
                "commit": [
                    first["target"].get("commit", ""),
                    second["target"].get("commit", ""),
                ],
                "verdict": [first["verdict"], second["verdict"]],
                "resolved": sorted(ids[0] - ids[1]),
                "introduced": sorted(ids[1] - ids[0]),
                "persisting": sorted(ids[0] & ids[1]),
                "counts": [first["counts"], second["counts"]],
            },
            indent=2,
        )
    )
    return 0


def _handoff(args: argparse.Namespace) -> int:
    result = Bundle.load(find_bundle(args.bundle))["result"]
    if args.target == "verification-plan":
        name, content = "verification_plan.json", json.dumps(verification_plan(result), indent=2)
    else:
        name, content = render(result, args.target)
    if args.output:
        destination = args.output if args.output.suffix else args.output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
        print(json.dumps({"written": str(destination), "target": args.target}))
    else:
        print(content, end="")
    return 0


def _find(bundle: dict[str, Any], finding_id: str) -> dict[str, Any]:
    for finding in bundle["findings"]:
        if finding["id"] == finding_id:
            return finding
    known = ", ".join(sorted(f["id"] for f in bundle["findings"])) or "none"
    raise BundleError(f"{finding_id} is not in this bundle; it holds {known}")


def _fail(message: str, code: int) -> int:
    print(json.dumps({"error": message}), file=sys.stderr)
    return code


def _select_check(config: ProofConfig) -> list[str]:
    registry = build_registry()
    return [e.id for e in select(registry, config.profiles, config.adversaries)]


if __name__ == "__main__":
    sys.exit(main())
