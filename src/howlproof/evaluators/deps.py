"""Third-party security tooling, used when present and reported as absent when not.

These two checks exist to be honest about their own availability. A dependency audit
that quietly does not run is worse than no dependency audit, because the result reads
the same as a clean one.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from howlproof.evaluators import pyenv
from howlproof.evaluators.code import transcript
from howlproof.model import Adversary, Confidence, Severity
from howlproof.registry import Context, Evaluator, Outcome


def _report(stdout: str, key: str) -> tuple[dict[str, Any], str]:
    """A tool's JSON report, or why its output cannot be read as one.

    Unreadable output must never be taken for an empty, and so clean, report.
    """
    try:
        report = json.loads(stdout)
    except (ValueError, RecursionError):
        return {}, "its output is not JSON"
    if not isinstance(report, dict) or not isinstance(report.get(key), list):
        return {}, f"its output has no {key} list"
    return report, ""


def _first_three(items: list[str]) -> str:
    more = f" and {len(items) - 3} more" if len(items) > 3 else ""
    return ", ".join(items[:3]) + more


class DependencyAudit(Evaluator):
    """pip-audit against the artifact's own resolved environment."""

    id = "deps.audit"
    version = "2"
    adversary = Adversary.SECURITY
    tools: ClassVar[dict[str, list[str]]] = {"python3": ["python3", "--version"]}

    def applicable(self, context: Context) -> tuple[bool, str]:
        if context.target.exists("pyproject.toml") or context.target.exists("requirements.txt"):
            return True, ""
        return False, "the artifact declares no Python dependencies to audit"

    def evaluate(self, context: Context) -> Outcome:
        if not context.allow_network:
            return Outcome(
                checks=[
                    self.skipped(
                        "a dependency audit queries a remote advisory database and network "
                        "access was not granted with --allow-network; no vulnerability was "
                        "checked for and none is implied to be absent"
                    )
                ]
            )
        env = pyenv.provision(context)
        if not env.ready:
            return Outcome(checks=[self.unavailable(env.reason)])
        assert env.python is not None
        probe = context.target.run([env.python, "-c", "import pip_audit"], timeout=120)
        if not probe.ok:
            return Outcome(
                checks=[
                    self.unavailable(
                        "pip-audit is not installed in the artifact's environment, so its "
                        "dependencies were not audited"
                    )
                ]
            )
        result = context.target.run(
            [env.python, "-m", "pip_audit", "--skip-editable", "--format", "json"], timeout=900
        )
        ref = context.save_evidence(self.id, "pip-audit.txt", transcript(result.to_dict()))
        limitation = (
            "known advisories for resolved Python dependencies at this moment; it says nothing "
            "about undisclosed vulnerabilities or non-Python dependencies"
        )
        if result.timed_out:
            return Outcome(checks=[self.unavailable("pip-audit did not finish within 900s")])
        report, problem = _report(result.stdout, "dependencies")
        dependencies = [row for row in report.get("dependencies", []) if isinstance(row, dict)]
        vulnerable = [dependency for dependency in dependencies if dependency.get("vulns")]
        # The artifact's own editable install is skipped on purpose.
        unread = [
            f"pip-audit did not audit {row.get('name')}: {row['skip_reason']}"
            for row in dependencies
            if row.get("skip_reason") and "editable" not in str(row["skip_reason"])
        ]
        if not problem and not vulnerable:
            if result.exit_code != 0:
                problem = f"it exited with status {result.exit_code} and named no advisory"
            elif unread:
                problem = _first_three(unread)
        if problem:
            return Outcome(
                checks=[
                    self.unavailable(
                        f"pip-audit did not give a usable report, so the dependencies were not "
                        f"all audited: {problem}"
                    )
                ]
            )
        if unread:
            limitation = f"some dependencies were not audited; {limitation}"
        if not vulnerable:
            return Outcome(
                checks=[
                    self.verified(
                        "no known advisories for the resolved dependencies",
                        limitation,
                        evidence_refs=[ref],
                    )
                ]
            )
        names = ", ".join(sorted({str(d.get("name")) for d in vulnerable})) or "unnamed packages"
        return Outcome(
            checks=[
                self.failed(
                    f"{len(vulnerable)} dependencies carry known advisories",
                    limitation,
                    evidence_refs=[ref],
                    detail={"unread": unread} if unread else {},
                )
            ],
            findings=[
                self.finding(
                    title="Dependencies carry known advisories",
                    category="security",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    summary=f"pip-audit reports advisories for: {names}",
                    evidence=(result.stdout or result.stderr)[:4000],
                    remediation="Upgrade the affected dependencies or record an explicit, "
                    "time-bounded exclusion with a reason.",
                    rule="deps.audit.known_advisory",
                    aggregate=True,
                )
            ],
        )


class StaticAnalysis(Evaluator):
    """bandit over the artifact's own Python source."""

    id = "sast.bandit"
    version = "2"
    adversary = Adversary.SECURITY
    tools: ClassVar[dict[str, list[str]]] = {"python3": ["python3", "--version"]}

    def applicable(self, context: Context) -> tuple[bool, str]:
        if any(True for _ in context.target.iter_files(".py")):
            return True, ""
        return False, "the artifact contains no Python source to analyse"

    def evaluate(self, context: Context) -> Outcome:
        env = pyenv.provision(context)
        if not env.ready:
            return Outcome(checks=[self.unavailable(env.reason)])
        assert env.python is not None
        probe = context.target.run([env.python, "-c", "import bandit"], timeout=120)
        if not probe.ok:
            return Outcome(
                checks=[
                    self.unavailable(
                        "bandit is not installed in the artifact's environment, so its Python "
                        "source was not statically analysed"
                    )
                ]
            )
        # Analyse the artifact's own source. `exists` is file-only, so asking it about a
        # directory quietly fell through to ".", which walked the environment this
        # evaluation had just provisioned: slow, and it would attribute a dependency's
        # code to the artifact under evaluation.
        source = "src" if context.target.is_dir("src") else "."
        result = context.target.run(
            [
                env.python,
                "-m",
                "bandit",
                # Without it, a progress bar is written into the report above fifty files.
                "-q",
                "-r",
                source,
                "-ll",
                "-f",
                "json",
                "-x",
                f"./{pyenv.VENV_DIR},./.venv,./node_modules",
            ],
            timeout=900,
        )
        ref = context.save_evidence(self.id, "bandit.txt", transcript(result.to_dict()))
        limitation = (
            "bandit's pattern catalogue at medium severity and above; it finds known shapes of "
            "insecure code, not logic or authority flaws"
        )
        report, problem = _report(result.stdout, "results")
        # bandit exits 1 when it has findings; anything else means it did not run to its end.
        if result.timed_out:
            problem = "it did not finish within 900s"
        elif result.exit_code not in (0, 1):
            problem = f"it exited with status {result.exit_code}: {result.stderr.strip()[-300:]}"
        issues = report.get("results", [])
        errors = report.get("errors") or []
        unparsed = [
            str(error.get("filename")) if isinstance(error, dict) else str(error)
            for error in (errors if isinstance(errors, list) else [errors])
        ]
        if not problem and unparsed and not issues:
            problem = f"it could not parse {_first_three(unparsed)}"
        if problem:
            return Outcome(
                checks=[
                    self.unavailable(
                        f"bandit did not give a usable report on {source}, so it was not "
                        f"analysed: {problem}"
                    )
                ]
            )
        unread = [f"bandit could not parse {name}" for name in unparsed]
        if unread:
            limitation = (
                f"bandit could not parse {len(unread)} file(s), which were not analysed; "
                f"{limitation}"
            )
        if not issues:
            return Outcome(
                checks=[
                    self.verified(
                        f"bandit reports no medium or high findings in {source}",
                        limitation,
                        evidence_refs=[ref],
                    )
                ]
            )
        return Outcome(
            checks=[
                self.failed(
                    f"bandit reports {len(issues)} findings in {source}",
                    limitation,
                    evidence_refs=[ref],
                    detail={"unread": unread} if unread else {},
                )
            ],
            findings=[
                self.finding(
                    title=f"{issue.get('test_id')}: {issue.get('issue_text', '')[:120]}",
                    category="security",
                    severity=(
                        Severity.HIGH if issue.get("issue_severity") == "HIGH" else Severity.MEDIUM
                    ),
                    confidence=Confidence.MEDIUM,
                    summary=str(issue.get("issue_text", "")),
                    evidence=str(issue.get("code", ""))[:2000] or json.dumps(issue)[:2000],
                    remediation="Address the pattern or record an explicit suppression with a "
                    "reason in the artifact's own configuration.",
                    location=f"{issue.get('filename')}:{issue.get('line_number')}",
                    rule=f"sast.bandit.{issue.get('test_id')}",
                )
                for issue in issues[:25]
            ],
        )


EVALUATORS: list[Evaluator] = [DependencyAudit(), StaticAnalysis()]
