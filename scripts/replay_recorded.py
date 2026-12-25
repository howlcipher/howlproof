"""Replay HowlBoard's recorded VERIFIED_FIXED findings, controls first.

The control replays one defective and one fixed revision with the recorded contract. Unless
every finding is REGRESSED at the first and STILL_FIXED at the second, the replay cannot tell
the defect from the fix, and current code is not replayed. New evidence goes under
--output-root; dogfood/howlboard is only read, and a change to it is exit 4.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from howlproof.ledger import LEDGER_NAME, Ledger
from howlproof.model import FindingState

ROOT = Path(__file__).resolve().parents[1]
DOGFOOD = ROOT / "dogfood" / "howlboard"
PREPARE_SCRIPT = ROOT / "scripts" / "prepare_howlboard.sh"
DEFECTIVE_REVISION = "56246a9b47b0fe0b829756069fa70764a42c7213"
FIXED_REVISION = "82358ffd18b4e74532c86a24e04988428a10dc26"
CONTROL_STATUS = {DEFECTIVE_REVISION: "REGRESSED", FIXED_REVISION: "STILL_FIXED"}
#: The fixes this job replays. A ledger that lists others fails the job instead of changing it.
RECORDED_IDS = ("HP-SEC-0006", "HP-SEC-0007")

EXIT_PASS = 0
EXIT_FAILED = 1
EXIT_CHANGED = 4
EXIT_REGRESSED = 30
EXIT_INCONCLUSIVE = 40

_REASON_CHARS = 500


@dataclass(frozen=True)
class ReplayRequest:
    """One run of ``howlproof replay-fixed``."""

    ledger: Path
    howlboard: Path
    revisions: tuple[str, ...]
    config: Path
    compiler: Path
    prepare: Path
    output_root: Path


def run_replay(request: ReplayRequest) -> tuple[int, dict[str, Any] | None]:
    """Its exit code, and its report when it printed one."""
    command = [sys.executable, "-m", "howlproof.cli", "replay-fixed"]
    command += ["--ledger", str(request.ledger), "--repo", str(request.howlboard)]
    command += [f"--revision={revision}" for revision in request.revisions]
    command += ["--config", str(request.config), "--prepare", str(request.prepare)]
    command += ["--output-root", str(request.output_root), "--json"]
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "HOWLFRAME_BIN": str(request.compiler)},
    )
    sys.stderr.write(completed.stderr)
    try:
        report = json.loads(completed.stdout)
    except ValueError:
        report = None
    return completed.returncode, report if isinstance(report, dict) else None


def tree_digest(root: Path) -> str:
    """One digest over every name, kind, link target and file content under root."""
    digest = hashlib.sha256()
    for directory, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted([*dirnames, *filenames]):
            path = Path(directory, name)
            if path.is_symlink():
                kind, content = b"link", os.fsencode(os.readlink(path))
            elif path.is_file():
                kind, content = b"file", hashlib.sha256(path.read_bytes()).digest()
            else:
                kind, content = b"other", b""
            for part in (os.fsencode(path.relative_to(root)), kind, content):
                digest.update(len(part).to_bytes(8, "big") + part)
    return digest.hexdigest()


def _line(label: str, revision: str, finding: str, status: str, reason: str) -> str:
    text = " ".join(reason.split())[:_REASON_CHARS].replace("|", "\\|")
    return f"| {label} | {revision[:12]} | {finding} | {status} | {text} |"


def _record(
    label: str, report: dict[str, Any], expected: Sequence[str], table: list[str]
) -> tuple[list[str], list[dict[str, str]], list[str]]:
    """Add a report's rows to the table and name every way its finding ids are wrong."""
    revisions = [str(value) for value in report.get("revisions") or []]
    rows = [
        {key: str(row.get(key, "")) for key in ("revision", "finding_id", "status", "reason")}
        for row in report.get("results") or []
    ]
    for row in rows:
        table.append(_line(label, row["revision"], row["finding_id"], row["status"], row["reason"]))
    problems: list[str] = []
    for revision in revisions:
        seen = Counter(row["finding_id"] for row in rows if row["revision"] == revision)
        for finding in sorted(Counter(expected) - seen):
            table.append(_line(label, revision, finding, "MISSING", ""))
            problems.append(f"{label}: missing finding {finding} at {revision[:12]}")
        for finding in sorted(seen - Counter(expected)):
            problems.append(f"{label}: unexpected or repeated finding {finding} at {revision[:12]}")
    if any(row["revision"] not in revisions for row in rows):
        problems.append(f"{label}: unexpected revision in the results")
    return revisions, rows, problems


def _control_problems(
    request: ReplayRequest, expected: Sequence[str], table: list[str]
) -> list[str]:
    code, report = run_replay(request)
    if report is None:
        return [f"control: replay-fixed exited {code} without a report"]
    revisions, rows, problems = _record("control", report, expected, table)
    if revisions != list(request.revisions):
        problems.append("control: the report does not cover the two control revisions")
    for row in rows:
        wanted = CONTROL_STATUS.get(row["revision"])
        if wanted is not None and row["status"] != wanted:
            problems.append(
                f"control: {row['finding_id']} at {row['revision'][:12]} is {row['status']}, "
                f"expected {wanted}"
            )
    if not problems and code != EXIT_REGRESSED:
        problems.append(f"control: replay-fixed exited {code}, expected {EXIT_REGRESSED}")
    return problems


def _current_result(
    request: ReplayRequest, expected: Sequence[str], table: list[str], notes: list[str]
) -> int:
    code, report = run_replay(request)
    if report is None:
        notes.append(
            f"current: replay-fixed exited {code} without a report, so nothing was shown "
            "about current code"
        )
        return code or EXIT_FAILED
    revisions, rows, problems = _record("current", report, expected, table)
    if len(revisions) != 1:
        problems.append("current: the report does not cover exactly one revision")
    if problems:
        notes.extend(problems)
        return EXIT_FAILED
    if code == EXIT_PASS and any(row["status"] != "STILL_FIXED" for row in rows):
        code = EXIT_INCONCLUSIVE
    at = revisions[0][:12]
    if code == EXIT_PASS:
        notes.append(f"Current code: every recorded fix is STILL_FIXED at {at}.")
    elif code == EXIT_REGRESSED:
        notes.append(f"Current code: REGRESSED at {at}.")
    else:
        notes.append(
            f"Current code: not a pass at {at} (exit {code}). An INCONCLUSIVE result shows "
            "neither that the fix holds nor that it was lost."
        )
    return code


def _unreplayed() -> list[str]:
    """Verified fixes in any other committed ledger, which no replay here would ever check."""
    found: list[str] = []
    for path in sorted(DOGFOOD.parent.rglob(LEDGER_NAME)):
        if path.parent == DOGFOOD:
            continue
        name = path.relative_to(DOGFOOD.parent.parent).as_posix()
        found += [
            f"{entry['id']} in {name}"
            for entry in Ledger.open(path.parent).entries()
            if entry.get("state") == FindingState.VERIFIED_FIXED.value
        ]
    return found


def _compare(args: argparse.Namespace, table: list[str], notes: list[str]) -> int:
    recorded = Counter(
        entry["id"]
        for entry in Ledger.open(DOGFOOD).entries()
        if entry.get("state") == FindingState.VERIFIED_FIXED.value
    )
    expected = list(RECORDED_IDS)
    differences = [f"missing {finding}" for finding in sorted(Counter(expected) - recorded)]
    differences += [f"new {finding}" for finding in sorted(recorded - Counter(expected))]
    if differences:
        notes.append(
            "the ledger's VERIFIED_FIXED findings are not the ones this script replays, so "
            f"nothing was replayed: {', '.join(differences)}"
        )
        return EXIT_FAILED
    if others := _unreplayed():
        notes.append(
            "a committed ledger lists VERIFIED_FIXED findings that this script does not replay, "
            f"so nothing was replayed: {', '.join(others)}"
        )
        return EXIT_FAILED
    howlboard = args.howlboard.absolute()
    output_root = args.output_root.absolute()
    control = ReplayRequest(
        ledger=DOGFOOD,
        howlboard=howlboard,
        revisions=(DEFECTIVE_REVISION, FIXED_REVISION),
        config=DOGFOOD / "howlproof.yaml",
        compiler=args.period_compiler.absolute(),
        prepare=PREPARE_SCRIPT,
        output_root=output_root / "control",
    )
    problems = _control_problems(control, expected, table)
    if problems:
        notes.extend(problems)
        notes.append(
            "Control failed: this replay cannot tell the defect from the fix, so the "
            "result for current code means nothing and it was not replayed."
        )
        return EXIT_FAILED
    current = ReplayRequest(
        ledger=DOGFOOD,
        howlboard=howlboard,
        revisions=(args.current_revision,),
        config=DOGFOOD / "howlproof.current.yaml",
        compiler=args.current_compiler.absolute(),
        prepare=PREPARE_SCRIPT,
        output_root=output_root / "current",
    )
    return _current_result(current, expected, table, notes)


def _emit(table: list[str], notes: list[str]) -> None:
    """Print the result and append the same text to the GitHub step summary."""
    lines: list[str] = []
    if table:
        lines += ["| replay | revision | finding | status | reason |"]
        lines += ["| --- | --- | --- | --- | --- |", *table, ""]
    lines += [f"- {' '.join(note.split())}" for note in notes]
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay HowlBoard's recorded fixes.")
    parser.add_argument("--howlboard", type=Path, required=True, help="full HowlBoard clone")
    parser.add_argument(
        "--period-compiler",
        type=Path,
        required=True,
        help="HowlFrame 0.1.0, for the control revisions",
    )
    parser.add_argument(
        "--current-compiler",
        type=Path,
        required=True,
        help="HowlFrame 0.2.0, for the current revision",
    )
    parser.add_argument("--output-root", type=Path, required=True, help="where new evidence goes")
    parser.add_argument("--current-revision", default="origin/main")
    args = parser.parse_args(argv)

    before = tree_digest(DOGFOOD)
    table: list[str] = []
    notes: list[str] = []
    try:
        code = _compare(args, table, notes)
    # A failed replay must still reach the ledger check and the summary below.
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError) as error:
        notes.append(f"replay stopped with {type(error).__name__}: {error}")
        code = EXIT_FAILED
    if tree_digest(DOGFOOD) != before:
        notes.append("dogfood/howlboard changed during the replay; no result here is valid")
        code = EXIT_CHANGED
    _emit(table, notes)
    return code


if __name__ == "__main__":
    sys.exit(main())
