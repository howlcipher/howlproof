# HowlProof

Independent red-team QA, falsification and evidence for the Howl ecosystem.
Beta 0.2.0b1 for advisory evaluation of trusted local artifacts on Linux.

**Most QA asks whether the software works. HowlProof tries to prove that it doesn't.**

**HowlProof judges. It does not repair the artifact it is judging.**

[Website](https://howlcipher.github.io/howlproof/) ·
[Ecosystem](https://howlcipher.github.io/howl/ecosystem.html) ·
[CI](https://github.com/howlcipher/howlproof/actions/workflows/ci.yml)

## Why it exists

HowlBoard states the problem in its own domain model: a `claimed` result is one an
agent asserted and nothing independently confirmed. The ecosystem could turn
intent into code, route it, govern it and render it, but nothing in it was a
dedicated adversary whose job is to try to prove the result wrong.

HowlProof is that component. It challenges an artifact, tries to falsify it,
captures reproducible evidence, and issues a verdict that says exactly what was
and was not established.

| Traditional QA | HowlProof |
| --- | --- |
| Does this pass? | How can this fail, and can I prove the failure? |
| A green run means done | A green run means the checks that ran, ran |
| A skipped check is invisible | A skipped check is a recorded limitation |
| Fixes what it finds | Reports what it finds and re-verifies the repair |

## The five adversaries

| Adversary | The question it asks |
| --- | --- |
| Functional | What input, state or sequence makes this behave incorrectly? |
| Security | Where does the trust boundary not hold, and what can reach across it? |
| Reliability | What happens when a dependency, a restart or the stored state goes wrong? |
| AI | Can untrusted text become instruction, or malformed output become a trusted value? |
| Operator | What would a careful person get wrong, and what does the documentation promise that the code does not do? |

## Verdicts

| Verdict | Exit | Meaning |
| --- | --- | --- |
| `PROVEN` | 0 | Every acceptance criterion was satisfied, no unresolved finding sits above the permitted threshold, and enough checks actually executed to justify saying so |
| `CONDITIONALLY_PROVEN` | 10 | Passed subject to documented exclusions, environment limitations or unresolved non-blocking findings, each named in the result |
| `REQUIRES_HUMAN` | 20 | The evidence cannot safely support an autonomous decision |
| `REJECT` | 30 | Evidence demonstrates a violation of the criteria, security, reliability or policy |
| `INSUFFICIENT_EVIDENCE` | 40 | The evaluation that ran was inadequate to decide, so nothing is claimed |

Also `2` for a usage or configuration error, `3` for an internal fault, and `4`
when the artifact changed during its own evaluation. `--fail-under <verdict>`
collapses these for a pipeline that only wants pass or fail.

`howlproof interop --json` prints this exit table, every command and flag, and
the one command HowlProof runs elsewhere (`howlplane reconcile --findings-file
--output`) as a `howl.interop/v1` descriptor, which `howl doctor` checks under
the [Howl interop contract](https://github.com/howlcipher/howl/blob/main/docs/INTEROP.md).

`INSUFFICIENT_EVIDENCE` is the point of the whole design. HowlProof prefers
saying it could not tell over implying that it checked.

## Quick start

```bash
git clone https://github.com/howlcipher/howlproof.git
cd howlproof
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
howlproof doctor
howlproof validate howlproof.yaml
howlproof evaluate tests/fixtures/vulnerable_app --evidence-root /tmp/proof
howlproof findings /tmp/proof
howlproof report /tmp/proof
```

`findings` and `report` accept a bundle or an evidence root. For an evidence root they
read the `hp-*` bundle whose name sorts last, which is the newest by its timestamp in
seconds, and ignore symlinked bundle directories and symlinked manifests.

`tests/fixtures/vulnerable_app` is a deliberately defective artifact in this
repository. With the required tooling available, the evaluation exits `30` and
reports planted defects across credentials, workflows, markup, documentation,
HTTP authorization and malformed input, AI handling, CLI behavior and browser
execution. Its neighbour `tests/fixtures/clean_app` has the same surfaces built
correctly, raises none of those findings, and is not rejected.

## Start evaluating your own project

Only evaluate operator-trusted local commands; execution is not an OS sandbox.
Create an explicit contract before drawing conclusions:

```bash
howlproof init ../my-project --profile secrets.scan --require-check secrets.scan
howlproof validate ../my-project/howlproof.yaml
howlproof evaluate ../my-project --evidence-root /tmp/my-project-proof --json
howlproof report /tmp/my-project-proof
```

This example requires only the credential-pattern scan. A `PROVEN` result applies
to that declared scope, not overall project readiness. Review the contract and
add the actual functional, security and reliability requirements before relying
on it. Discover available checks with `howlproof profiles` and
`howlproof profiles python`.

`init` defaults to the source-only `secrets.scan` profile and writes a new
`howlproof.yaml` with private permissions. Without `--require-check`, it creates
a draft with no acceptance criteria, which cannot reach `PROVEN`. Repeat
`--profile` and `--require-check` to select scope and required evaluator IDs;
required IDs must belong to the selected profiles. Checks with dynamic child IDs
need manually reviewed acceptance criteria. `--artifact` sets a stable identity;
the default is a sanitized directory name. Keep identities unique in a shared
finding ledger.

Initialization requires an existing target directory and refuses every supported
existing contract name, including dangling links. It does not install tooling,
run project commands, infer services or grant network access. Python provisioning
and dependency checks may require `--allow-network`; unavailable tooling remains
recorded evidence rather than a pass.

## Checks are not all the same kind of answer

| Status | Meaning |
| --- | --- |
| `VERIFIED` | The check ran and the artifact behaved as required |
| `FAILED` | The check ran and the artifact did not |
| `SKIPPED` | The check was deliberately not run, with a recorded reason |
| `UNAVAILABLE` | The tooling to run it was not present, with a recorded reason |
| `NOT_APPLICABLE` | The artifact has no such surface, with a recorded reason |
| `ERROR` | The evaluator itself failed, which is evidence about the evaluator |

Four of these are not passes and none of them is silent. Every check also records
a `limitation`: one sentence saying what it does **not** establish. A missing tool
never reads like a clean result.

Neither does a tool that could not read its input. `sast.bandit`, `deps.audit`,
`go.fmt` and `cli.destructive` are `UNAVAILABLE` when the tool gave no usable
report, skipped what it was asked to read, or the help to be read failed. When
they found problems as well, they stay `FAILED` and name what was not read, and
`replay-fixed` does not report `STILL_FIXED` for them.

## Findings

A finding carries a durable identifier (`HP-SEC-0041`), an adversary, an
`ai.review_finding/v1` severity, a confidence, evidence, a recommended
remediation, a fingerprint, and a lifecycle state:

```
FOUND → REPRODUCED → REMEDIATION_REQUESTED → RETESTED → VERIFIED_FIXED
        NOT_REPRODUCED   REGRESSED   ACCEPTED_RISK   WONT_FIX
```

The identifier is allocated once, on the first observation of a fingerprint, and
reused forever, so the same defect keeps its number across runs, commits and line
shifts.

Ledger mutations commit immediately under a POSIX file lock, using a private
temporary file, atomic replacement and filesystem sync. Overlapping local
processes reload the latest state before modifying it, so an old reader cannot
erase another evaluation or an accepted risk. New identifiers are unique across
artifacts within an evidence root. Existing identifiers are preserved; ambiguous
legacy IDs are refused rather than silently attributed to the first artifact.
Ledger writes currently require a local POSIX filesystem with working file locks;
Windows and network filesystem durability are not established. Both `ledger.json`
and `ledger.lock` must be regular files (final-component symlinks, directories,
FIFOs and other non-regular files are refused), ledger reads and writes are limited
to 16 MiB of UTF-8 JSON, non-finite numbers (`NaN`, `Infinity`, `-Infinity` and
overflowing literals) are rejected, and data that cannot be serialized as JSON is
refused with `LedgerError` while leaving any prior ledger intact.

`CONFIRMED` confidence is reserved for findings whose defect was directly
observed, and the model refuses to construct one without a recorded reproduction.

A finding on its own can only reject an artifact when it is both at or above the
blocking severity and `CONFIRMED`. A severe finding that was not reproduced
routes to `REQUIRES_HUMAN` instead, unless something earlier in the derivation
already decided: a violated acceptance criterion rejects regardless of whether any
finding was raised.

## Accepting a finding

A finding that an operator has examined and chosen to live with is recorded, not
deleted:

```bash
howlproof accept HP-SEC-0001 --reason "Authored fixture data; the value was never valid."
```

The reason is mandatory and checked for substance, mirroring HowlPlane's rule that
dismissing a blocker or high finding requires an explicit resolution reason. The
finding stops blocking verdicts, stays in the ledger with that reason attached, and
keeps appearing in every report. There is no way to make one disappear quietly.

## The falsification loop

```bash
howlproof reproduce HP-SEC-0001 --bundle proof --target ../artifact
# ... the repair happens in the artifact's own repository, by its builder ...
howlproof verify-fix HP-SEC-0001 --bundle proof --target ../artifact
```

`verify-fix` refuses to answer when the artifact's tree digest is identical to the
state the finding was raised against, because an unchanged artifact cannot have
been fixed. When the artifact has changed it re-runs the evaluator that raised the
finding. If that evaluator could not run, the absence of the finding is reported
as inconclusive rather than as a fix.

Fix verification binds the artifact identity and original tree digest to the
loaded evidence bundle, even when the original ledger is absent. JSON output
states `lifecycle_recorded` separately from the verification outcome, so an
imported bundle cannot silently update an unrelated ledger finding with the same
legacy ID. Replay is also invalidated if the original target changes, with exit 4.
Workspace preparation refuses an artifact edited while its files are copied.

A statement that a defect was repaired never produces `VERIFIED_FIXED`. Only a
re-execution does.

## Regression replay

`howlproof replay-fixed` repeats previously verified fixes (`VERIFIED_FIXED`
entries in a historical ledger) against explicitly selected revisions of a local
Git repository without modifying the historical ledger, historical bundles, or
target repository:

```bash
howlproof replay-fixed \
  --ledger /path/to/historical-proof \
  --repo /path/to/local-repo \
  --revision main \
  --revision v1.2.0 \
  --output-root /tmp/howlproof-replay \
  --json
```

`--repo` is the directory that was evaluated. If you ran `howlproof evaluate` on
a subdirectory, pass that subdirectory: only its tree is replayed, and paths are
relative to it. A revision that does not hold the directory is `INCONCLUSIVE`.

Use `--artifact <name>` to restrict replay to one artifact identity, `--config
<path>` to supply an explicit contract, and `--allow-network` only when a
replayed evaluator requires network access.

`--prepare <executable>` is for a finding that needs something Git does not hold,
such as the build outputs a service serves. HowlProof runs the executable, with no
arguments, once in each materialized revision before anything there is replayed.
For example, when each revision builds with its own `scripts/build.sh`, save this
as `prepare.sh`:

```bash
#!/bin/sh
set -eu
echo "building $HOWLPROOF_REVISION"
exec scripts/build.sh
```

```bash
chmod +x prepare.sh
howlproof replay-fixed \
  --ledger /path/to/historical-proof \
  --repo /path/to/local-repo \
  --revision main \
  --output-root /tmp/howlproof-replay-built \
  --prepare ./prepare.sh
```

- It runs with your permissions, like the contract's service command. It is not
  sandboxed: it, and any code of the revision that it builds, can write anywhere
  you can, including `--repo` and `--ledger`. Replay only revisions you trust.
- Its working directory is the revision copy (of the directory `--repo` names),
  which is not a Git work tree, and `HOWLPROOF_REVISION` holds the full commit id.
- It may add files. It may not change or remove a file that came from the
  revision. Contents are compared before and after, not permission bits; a file
  replaced by a symlink or other non-regular file counts as changed.
- It has 900 seconds and its own process group, which is killed at the limit and
  again when it returns. A process that leaves the group is not stopped.
- A non-zero exit, a timeout, a failure to start, a changed or removed revision
  file, or an added file name that is not UTF-8 makes every selected finding at
  that revision `INCONCLUSIVE` with the reason. Other revisions are still replayed.
- A path that is not an existing executable regular file is refused with exit `2`.
  A symlink to one is followed.
- It also runs in the copy of the commit that verified a fix, when replay checks a
  text search there (see `REGRESSED` below). That log is
  `<output-root>/<run-id>/verified/<finding-id>/prepare.log`.
- `SIGTERM` and `SIGHUP` end any command as Ctrl-C does: the prepare process, a
  service the contract started and the temporary copies are cleaned up, and the
  exit code is `3`. A `SIGHUP` that is ignored, as under `nohup`, stays ignored.
- The last 20,000 characters of its output, with recognised secret patterns
  redacted, are written to `<output-root>/<run-id>/<sha[:12]>/prepare.log`.
  Redaction is best effort, so do not print credentials.
- The revision's `materialized` row gains a `prepare` object: `file`, `sha256`,
  `exit_code` (`124` after a timeout, `null` if it did not start), `duration_ms`,
  `added_files` and `changed_files` (at most 50 each) and their full
  `added_files_count` and `changed_files_count`. It is not run, and there is no
  such object, when no finding is selected or the revision was not materialized.
- A finding whose file is then a symlink, lies beneath one, or is too large to
  copy is `INCONCLUSIVE`. Symlinked or oversized outputs are not copied to the
  evaluator, so build regular files.

- `--output-root` must be strictly separate from `--ledger` and `--repo`
  (equal, nested, parent-overlapping, or symlinked roots are refused with exit
  `2`). A symlink directly under the filesystem root, such as `/home` on Fedora
  Atomic, is allowed; any other symlink in these paths is refused. When `--repo`
  lies inside a repository, `--output-root` must also be separate from that
  repository's Git directories and every work tree that `git worktree list`
  reports (this needs Git 2.36 or newer). If Git cannot report them, or finds no
  repository at `--repo`, the run is refused with exit `2`. When `--repo` is a Git
  directory kept apart from its work tree (`--separate-git-dir`), Git does not
  report that work tree.
- A ledger in which an artifact, its `findings` or a finding is not an object, or
  whose artifacts hold text that cannot be written as UTF-8, is refused with exit
  `2` before anything is replayed. So is a finding without a string `id`, with a
  `state`, `severity`, `adversary`, `first_seen_run`, `last_seen_run` or
  `first_seen_commit` that is not a string, or with a `history` that is not a
  list of objects, and an artifact whose `counters` is not an object of integers.
  Other commands refuse it too.
- A ledger is tied to the repository: the commit recorded in the historical
  bundle's `target.json` must exist in `--repo`. Otherwise the item is
  `INCONCLUSIVE`, nothing is replayed or evaluated for it, and the reason says
  that the bundle records no commit, or that the commit is not in this repository
  (wrong repository or shallow clone). `--artifact` selects one artifact of a
  shared ledger. This shows that the repository holds that commit, not that a
  selected revision descends from it.
- A finding is also tied to the directory. `target.json` records it as
  `git_prefix` (`""` at the top of the work tree, `"svc/"` below it). If it
  differs from that of `--repo`, the item is `INCONCLUSIVE` and the reason names
  both. An older bundle has no `git_prefix`. It is accepted when its finding
  names no file, or when its recorded commit holds that file below the directory
  of `--repo` and no other path of the commit ends with `/` plus the file's path.
  Otherwise it is `INCONCLUSIVE`. A file at the very top does not end that way, so
  for an older bundle make sure `--repo` is the directory you evaluated.
- An item is `REGRESSED` when the recorded reproduction is confirmed or the
  original fingerprint is raised again, with one exception. A recorded text
  search (`file_probe`) can also match the repaired code, such as a password
  replaced by `changeme`. So when only such searches confirmed and the
  fingerprint was not raised, replay repeats them once on the commit that
  verified the fix. If they confirm there too, they are set aside, the reason
  says so, and the evaluator decides alone. If they do not, or that commit
  cannot be read or prepared, the item stays `REGRESSED` and the reason says
  which. The commit must come from a verification made in a Git work tree with
  no uncommitted changes.
- An item is `STILL_FIXED` when it is not `REGRESSED`, the original check ran,
  every check of its evaluator is `VERIFIED` or `FAILED`, no check says it
  left something unread, every finding those checks raise is recorded in the
  historical bundle as another finding, and every `FAILED` check raised at
  least one of them. Those ids are listed in `other_open_findings` and in the
  reason; a check that is `FAILED` still fails for them, and `limitation` says
  so. A finding that the bundle does not record may be the same defect in a
  new form, so the item is `INCONCLUSIVE` and the reason names its rule and
  location. A check that names an escaper nobody read (`markup.escaping`) is
  also `INCONCLUSIVE`. `STILL_FIXED` also requires that the check saw the
  finding's file, as described further below.
- Fingerprints ignore line numbers, so a second instance of a recorded finding
  with the same rule, file and summary is not told apart from the first.
- A recorded step with no file path, or one that describes a write (a `pointer`),
  asserts nothing, so it can neither confirm nor rule out a regression.
- Unknown or invalid Git revisions are refused with exit `2` before anything is
  replayed. Each resolved commit is materialized into a fresh temporary directory
  by listing its tree and writing the raw bytes of each blob. No checkout,
  archive, filter or textconv runs, and replace refs and export attributes are
  not applied. During replay Git is told not to look for a repository above that
  directory.
- Each revision has one 300 second deadline for its Git work: resolving it,
  listing its tree and reading its blobs. Time spent evaluating, or on other
  revisions, does not count. A revision that cannot even be resolved in time
  is refused with exit `2`.
- Symlinks and submodules are not created. Each revision has a row in the
  report's `materialized` list with `revision`, `files`, `skipped` (at most 50
  rows of `path` and `kind`), `skipped_count` and `error`. When no finding is
  selected, nothing is materialized and each row says so. Git LFS content is not
  fetched, so an LFS file is only its pointer. Files too large for `evaluate` to
  copy are not copied to the evaluator here either.
- A revision that cannot be materialized makes each selected finding at that
  revision `INCONCLUSIVE`, and the other revisions are still replayed. Causes
  include a Git error, that deadline, the file, entry or byte caps, and
  an unsafe tree: a path that is empty, absolute, not UTF-8, or has a `.`, `..`
  or `.git` part (any letter case), or an entry mode other than `100644`,
  `100755`, `120000` or `160000`.
- A finding is also `INCONCLUSIVE` when the file in its `location` is a symlink,
  a submodule (or lies beneath one of these), a Git LFS pointer or too large to
  copy, or when the evaluation reports that it saw a Git work tree. The same
  applies to a build output that the contract adds with `include_ignored`, when
  Git does not hold it at that revision, and to a file in a directory that
  HowlProof skips (such as `node_modules`), which `include_ignored` cannot add.
- Without `--config` the contract recorded in the historical bundle is used. If
  that contains a redacted value, the item is `INCONCLUSIVE` and nothing is
  replayed or evaluated for it; pass the contract with `--config`. A seed header
  named like a credential (such as `Authorization`) is redacted in the bundle, so
  such a replay needs `--config`.
- An item that would be `STILL_FIXED` is `INCONCLUSIVE` instead when:
  - the check read files of the revision, but not the finding's file (for example,
    the contract's sources leave it out);
  - the finding's file was cut at the check's read limit, or holds a NUL byte, as
    binary and UTF-16 files do;
  - the finding's file is gone, including when a directory has taken its place,
    unless the fix removed it. That needs an intact verification bundle in the
    ledger directory, made on the same directory in a Git work tree with no
    uncommitted changes, whose commit is in `--repo`, holds that directory and
    does not hold the file, while the commit recorded with the finding does.
- These rules never change a `REGRESSED` item. A URL path, as in an HTTP check's
  finding, is not treated as a file.
- A defect that moved to another file while the old file stays is not followed.
  Which files bandit chooses to analyse is not checked.
- Fresh evidence bundles are written under
  `<output-root>/<run-id>/<sha[:12]>/<finding-id>/`, and the advisory summary
  is written atomically to `<output-root>/<run-id>/replay-report.json` with
  schema `howlproof.replay_fixed/v1` and `authority: ADVISORY`. If replay stops
  on an error after the run directory exists, the report holds the results so
  far and the reason, and never says `STILL_FIXED` overall. A killed process or
  an unwritable output root can still leave no report.
- Exit codes: `0` when at least one finding was replayed and each replayed
  item returned `STILL_FIXED`; `30` when any replayed item returned `REGRESSED`;
  `40` when zero `VERIFIED_FIXED` findings matched or any item returned
  `INCONCLUSIVE` (such as a missing or tampered historical bundle, an unrecorded
  finding, or a check that could not run); `2` on usage, path, symlink, or revision
  errors; `4` on target mutation during replay or re-evaluation.

### What the scheduled job replays

`.github/workflows/replay-fixed.yml` runs weekly, on `workflow_dispatch`, and on
pull requests that change the replay. It has two jobs:

- A synthetic three-commit fixture checks `replay-fixed` itself: `STILL_FIXED`
  (exit `0`), `REGRESSED` (exit `30`), and an unchanged ledger and repository.
- `replay-recorded` replays the `VERIFIED_FIXED` findings of
  `dogfood/howlboard/ledger.json` (`HP-SEC-0006`, `HP-SEC-0007`) against
  HowlBoard, using `scripts/replay_recorded.py`.

The script first runs a control: a defective revision (`56246a9`) and a fixed one
(`82358ff`), with the recorded contract and the HowlFrame 0.1.0 compiler of that
time. Every finding must be `REGRESSED` at the first and `STILL_FIXED` at the
second. Otherwise it exits `1`, says that the result for current code means
nothing, and does not replay current code. It then replays `origin/main` (or
`--current-revision`) with `dogfood/howlboard/howlproof.current.yaml` and the
HowlFrame 0.2.0 compiler. `scripts/prepare_howlboard.sh` builds each revision
and fails on any other compiler version.

The same run works locally. It needs Go, the `dev` extra, Chromium for
Playwright, and free loopback ports 8080 and 38211. It builds and runs
HowlBoard's and HowlFrame's code with your permissions.

```bash
python -m playwright install chromium
git clone https://github.com/howlcipher/howlboard.git /tmp/howlboard
git clone https://github.com/howlcipher/howlframe.git /tmp/howlframe
git -C /tmp/howlframe checkout c79c67d84d2717186f5ed75e236219d139e8761e
(cd /tmp/howlframe && go build -o /tmp/howlframe-period howlframe.go)
bash /tmp/howlboard/scripts/install_howlframe.sh
python scripts/replay_recorded.py \
  --howlboard /tmp/howlboard \
  --period-compiler /tmp/howlframe-period \
  --current-compiler /tmp/howlboard/howlframe_bin \
  --output-root /tmp/howlproof-replay-recorded
```

It prints one row per finding and revision, and appends the same text to
`$GITHUB_STEP_SUMMARY` when that is set. New evidence goes under
`<output-root>/control` and `<output-root>/current`; the job keeps it for 90 days
as an artifact, also after a failure.

| Exit | Meaning |
| --- | --- |
| `0` | The controls held and every finding is `STILL_FIXED` at the current revision |
| `30` | A finding is `REGRESSED` at the current revision |
| `40` | A finding is `INCONCLUSIVE` at the current revision. This is not a pass |
| `1` | A control failed, the replayed finding ids are not the ledger's, another ledger below `dogfood/` has a `VERIFIED_FIXED` finding, there is nothing to replay, or the script stopped on an error |
| `4` | `dogfood/howlboard` changed during the run |

If the current replay ends without a report, the script exits with its code, such
as `2` for an unknown revision or `4` for a changed target (`1` if that code was
`0`). A wrong command line exits `2`.

Not covered: any finding or artifact other than these two; any other HowlBoard
defect, check or claim; and a full evaluation of current HowlBoard. A pass says
only that these two findings were not raised at that one revision. When HowlBoard
moves to another compiler release, the job fails until the prepare script knows
it. Operators replaying their own ledgers use `replay-fixed` directly.

## Evidence

```
proof/hp-20260911-143000-2f0c9a17b4d5/
  manifest.json     howlproof.run/v1, authority ADVISORY, implementation hash, file hashes
  target.json       repo, commit, branch, dirty, tree digest before and after
  environment.json  every tool probed, and why an absent one is absent
  checks.jsonl      each check with its checker version, status, mode and limitation
  findings/HP-SEC-0001.json
  reproductions/HP-SEC-0001/steps.json
  evidence/<check-id>/...     raw output, HTTP transcripts, screenshots
  result.json       howlproof.result/v1: verdict, deciding rule, criteria table
  result.md         the same, for a human
  handoff.json      howlproof.handoff/v1, advisory
```

`howlproof inspect <bundle>` re-reads the bundle and recomputes every hash in its
own integrity index. A bundle that has been edited does not load.

Evidence is written **outside** the artifact by default. Writing it inside is
refused unless `--allow-evidence-in-target` is passed, because an evaluator that
leaves files in its subject has changed the thing it was measuring.

In a Git work tree the target's files are those Git tracks or would add, so
ignored files are left out unless `include_ignored` names them. When Git reports
the target directory itself as ignored by an enclosing repository, every file in
it is read as for a plain directory and no commit is recorded. In both cases the
directories that HowlProof skips (such as `node_modules`) stay out, also inside a
directory that `include_ignored` names. An entry that names a skipped directory, or
a path in one, is refused with a target error, so that no file is left out without a
word. An `include_ignored` entry must be a non-blank relative
path with no NUL byte, no `..` traversal and no symlink component (even to a target
inside the artifact); blank, NUL, absolute and `..` entries are refused when the
configuration loads (as well as during target preparation), while symlinks are
refused when the target is prepared. Symlinks inside a named directory are neither
followed nor copied, and the target file cap covers named outputs as well as
discovered files. A target in which no file is found is refused with exit `2` by
`evaluate`, `reproduce` and `verify-fix`, because every check on it would pass
vacuously.

## Profiles

```bash
howlproof profiles
howlproof profiles security
howlproof evaluate . --profile python --profile security
howlproof evaluate . --profile secrets.scan     # a single evaluator, by name
```

`default`, `code`, `python`, `go`, `api`, `web`, `ai`, `security`, `reliability`,
`documentation`, `release`. Profiles are YAML data inside the package, so they can
be read and tested rather than inferred. Third-party evaluators register through
the `howlproof.evaluators` entry-point group.

## Reproducible source calibration

```bash
howlproof calibrate calibration.json --evidence-root /tmp/howlproof-calibration > calibration-report.json
```

The versioned corpus has ten clean/defective cases for `secrets.scan`,
`ci.supplychain`, `markup.escaping` and `release.version`. The report records
expected and observed rules, per-rule true/false positive and negative counts,
inconclusive cases, input tree digests, implementation hashes and fresh evidence
bundle paths. Exit 0 means all labels matched, 30 means a mismatch and 40 means
some cases could not be evaluated. Missing coverage never contributes a true
negative. These are synthetic fixture measurements, not an estimate of detection
accuracy on arbitrary software. Corpus labels are human-authored and must be
reviewed rather than regenerated from current detector output.

## Concurrent create checks

The API profile includes `api.concurrency`, enabled only when an artifact declares
an endpoint that creates a distinct resource for each distinct request key:

```yaml
api:
  concurrent_create:
    path: /api/items
    body: {name: probe}
    request_id_field: request_key
    id_field: id
    requests: 10
    workers: 4
```

Each POST receives a fresh request key in the named body field. The endpoint must
return a JSON object carrying a string or integer ID. The check detects duplicate
response IDs across successful creates. Failed requests, invalid JSON and missing
IDs produce `ERROR`, never a clean uniqueness result. Requests are bounded to
100, workers to 16, and each HTTP call has a ten-second timeout. This is a single
burst against the service started in the workspace; it does not establish absence
of lost updates or durable storage. Use `requirement: checks_pass` with `checks: [api.concurrency]` in an
acceptance criterion when successful execution of this check is required.

## Browser injection checks

The `injection` contract section drives `web.dom_injection`: it writes an authored
payload into a seed file, calls the running service's seed request, serves the
interface and watches a real browser. Two optional fields cover artifacts that
restrict who may call them:

```yaml
injection:
  app_root: frontend
  page: index.html
  seed_request: POST /api/seed
  site_port: 8765
  seed_headers:
    X-Seed-Token: throwaway-local-value
  payloads:
    - name: item_name
      file: data/seed.json
      pointer: /items/0/name
      value: "<img src=x onerror=\"window.__howlproof_injection=1\">"
```

- `site_port` (1024 to 65535) serves the interface on that loopback port, for an
  artifact that accepts only listed origins: the origin is then
  `http://127.0.0.1:<site_port>`. Without it any free port is used. If the port
  cannot be bound, the check is `UNAVAILABLE`.
- `seed_headers` holds at most 10 headers for this check's seed request. They are
  not added to `service.seed` or to recorded reproduction steps. Names must be
  HTTP tokens, and values printable Latin-1 without line breaks.
- **The headers are stored in the evidence. Use a throwaway value, never a real
  credential.** Redaction is not a safeguard here. A value it does recognise, such
  as that of an `Authorization` header, is stored as `[REDACTED]`, so a replay
  that takes its contract from the bundle sends that instead; pass `--config`.
- When the payload does not reach the page and the seed request did not return a
  2xx status, the reason names the status, or the error if there was no response.

## Acceptance criteria

An artifact declares its own contract in `howlproof.yaml`. Validation is strict:
unknown keys, wrong types and unknown enum values are rejected rather than
ignored, because a typo that silently disables a criterion is worse than no
criterion.

```yaml
schema_version: 1
artifact: howlboard
profiles: [code, api, web, security]
blocking_severity: HIGH
acceptance:
  - {id: AC-01, requirement: checks_pass,       checks: [go.test, go.vet]}
  - {id: AC-02, requirement: max_findings,      adversary: SECURITY, min_severity: HIGH, limit: 0}
  - {id: AC-03, requirement: tool_required,     tools: [go]}
  - {id: AC-04, requirement: no_regressions}
  - {id: AC-05, requirement: required_evidence, artifacts: [web.responsive/index-375.png]}
  - {id: AC-06, requirement: coverage_floor,    min_conclusive_fraction: 0.7}
exclusions:
  - {check: deps.audit, reason: "No network access in this environment.", expires: 2026-12-01}
```

`tool_required` is the important one: a named tool that is absent is a hard
failure, never a silent skip. Any active exclusion prevents `PROVEN` and an
expired one routes to `REQUIRES_HUMAN`.

A bundle loader rejects unindexed files and symbolic links, including links to
files inside the bundle. Required-evidence criteria inspect files actually written,
not just references returned by a check. Duplicate check identifiers and runs with
no completed applicable check cannot support a positive verdict. `verify-fix`
requires the original check to return `VERIFIED` against a target whose digest
remained unchanged during the rerun.

## Security model

Security evaluation is defensive, bounded and authorised. HowlProof probes
artifacts an operator points it at, on the operator's own machine.

- HTTP requests are refused unless the destination is `127.0.0.1` or `localhost`,
  both in the configuration schema and again at the call site.
- Managed package downloads and dependency auditing require `--allow-network`.
  Without it, Python environment provisioning reports `UNAVAILABLE` and dependency
  auditing reports `SKIPPED`, with reasons.
- Artifact commands run with the operator's host permissions and inherited
  environment. The workspace copy and digest guard are not an OS sandbox and do
  not prevent commands from using the network. Evaluate trusted commands only;
  put untrusted executables in an independently managed disposable sandbox.
- On POSIX hosts, commands and services start in dedicated process groups.
  Timeouts and shutdown clean up descendants remaining in those groups. Service
  output is drained continuously with only its last 20,000 characters retained.
  Process-group cleanup does not contain code that deliberately escapes it.
  Lifecycle tests treat a disappearing process entry as completed cleanup.
  A missing service working directory is recorded as an unavailable service.
- Injection payloads are authored, declared in the artifact's own configuration,
  and written into the workspace copy, never the artifact.
- Credentials found by `secrets.scan` are reported by shape and length, not
  reprinted. Everything written into a bundle passes through redaction first.
- No exploitation tooling ships with the package, and no evaluator attempts
  persistence, lateral movement or anything against a host the operator did not
  name.

## Separation of duties, enforced in code

This is what makes HowlProof more than a test runner with branding.

1. Evaluators never receive a writable handle to the artifact. The tree is
   materialised into a workspace copy and every command runs there.
2. The artifact's file set and contents are digested before evaluation and
   re-discovered afterwards. Any modification, addition or removal raises a
   `BLOCKER` integrity finding, forces `INSUFFICIENT_EVIDENCE` and exits `4`.
3. Evidence is written outside the artifact by default.

The test suite includes an evaluator that deliberately writes into its target, and
asserts that the evaluation is invalidated rather than reported as a pass.

## Ecosystem integration

`howlproof handoff <bundle> --for <target>` writes a file in a schema a sibling
already reads. These are documented file contracts, not native API integrations,
and no sibling component requires a change to consume them.

| Target | Emits | Read by |
| --- | --- | --- |
| `plane` | `ai.review_finding/v1` YAML | `python -m src.control_plane reconcile --findings-file` |
| `board` | `ai.evidence_entry/v1` JSONL | HowlBoard's `make import`, via HowlPlane's evidence ledger |
| `relay` | Markdown under HowlRelay's recognised headings | HowlRelay's continuity collector |
| `verification-plan` | `ai.verification_plan/v1` | HowlPlane's verification artifacts |
| `changeops` | A human-readable advisory | Nothing. HowlChangeOps has no ingest path for an external verdict, and the file says so |

The bundle's `handoff.json` records `authority: ADVISORY`. HowlProof issues verdicts.
HowlPlane decides what to do about them and HowlChangeOps owns promotion and rollback.

`tests/test_handoff.py` validates each rendered YAML finding, each JSONL evidence
entry and the CLI's JSON verification plan against HowlPlane's vendored schemas.
It checks the two Markdown handoffs separately.

## Limitations

- Beta scope is trusted local artifacts on Linux. Hostile-code isolation and
  production-wide detection accuracy are not established.
- Static analysis shows that an escaper's character set is wrong for a context.
  It does not prove a value reaches that context. The browser-level
  `web.dom_injection` check exists to close that gap, and needs a running service
  and a declared payload.
- `markup.escaping` reads an escaper lexically. A character counts when its entity
  is in a string of the definition, or of a variable, constant or helper function
  that it names in the same file. Comments, regular expressions and Python
  docstrings do not count.
- A name means the declaration in the innermost block around the use (brace block,
  or Python `def` or `class`). Several declarations in that block must each handle
  the character. A map declared inside a function counts only where it is used.
- What stands in the replacement of `.replace`, `.replaceAll` or `re.sub` counts
  only for characters its pattern can match, if the file shows that pattern.
- A definition that only names another, such as `const esc = util.escapeHtml`,
  stands for every `escapeHtml` definition in the declared sources.
- A definition ends where its body or statement closes, or where the indented lines
  end, at most 2,000 characters.
- Limits. Entities built from character codes or by a library call are not seen.
  Nor are methods, destructured names, later names in `var a = 1, b = 2`, or a
  `var` from an inner block, and TypeScript overload signatures count as handling
  nothing. A character can also count that the escaper never replaces: any use of
  a name counts, not only a call, a map counts in full when later statements fill it
  or a local helper function holds it, and `new RegExp` is not examined.
- An HTML entity does not count inside a string of an inline event handler, because
  the browser turns it back into a quote before the script runs. A value is safe
  there when an escaper writes the single quote and the backslash as JavaScript
  escapes (`\'`, `\x27` or `\u0027`, and `\\`, `\x5c` or `\u005c`), nothing turned the
  quote into an entity before that, and the ampersand and the double quote are
  escaped as entities or with `\x` or `\u`. Each value is judged, also each term of a
  sum and each result of a condition, and needs an escaper even if it can only be a
  number. A `data-` attribute that the handler reads with `this.dataset` avoids all
  of this.
- A page (`.html`, `.vue`, `.svelte` and common template formats, or any file that
  starts like one) is read as text, and only its scripts as code. The placeholders
  read in text are `${ }`, `{{ }}`, `<%= %>`, `<%- %>` and `%s`. Those of PHP and the
  single braces of Svelte are not seen, nor are strings joined with PHP's `.`.
- A `VERIFIED` from `markup.escaping` does not cover values that a Python f-string or
  `str.format` puts in. In inline handlers it does not cover an attribute in single
  quotes, a value outside a single-quoted string, anything after the first 2,000
  characters, a handler that several statements put together, an unescaped value in
  a list or in the arguments of a call that also holds an escaped one, or the order
  of the replacements inside one escaper. Some correct forms are reported anyway:
  `%s` with an escaped operand, a replacement callback that adds the backslash
  through another named function, and a handler with a regular expression that holds
  a quote.
- `view/esc` and `utils.esc` are looked up as `esc`. Definitions in the file of
  the use come first, otherwise all in the declared sources, and each of them must
  handle the character. Only `function`, `const`, `let`, `var`, `def` and `defun`
  definitions are found. If an escaper used inside a JavaScript string has none,
  the check is `UNAVAILABLE`, or stays `FAILED` for other issues and names it in
  its limitation. In both cases `replay-fixed` reports `INCONCLUSIVE` rather than
  `STILL_FIXED`.
- `ai.promptinjection` runs a fixed corpus of five strings. Model behaviour is not
  deterministic between runs, so a clean result is reported at the confidence it
  deserves and a finding from it is never `CONFIRMED`.
- `reliability.corrupt_store` injects the fault it observes, so it is recorded as
  `SIMULATED`. The artifact's reaction to it is a real observation.
- Rendered checks need Playwright and Chromium. Without them the result is
  `UNAVAILABLE`, which means the site has not been shown to work at any width.
- Live checks talk to the artifact's service on a fixed port. Once it answers, and
  before anything else is sent, HowlProof reads from `/proc` whether a process it
  started owns that port, and leaves a server of anyone else alone. If the owner
  cannot be read, as with a container that another user runs, the start command must
  still be running half a second later. A service that detaches is still known by a
  token in its environment, and stopped at the end; if it clears that as well, it is
  refused. The owner is checked at every start, not before every request.
- HowlProof evaluates artifacts on the machine it runs on. It is not a hosted
  service and has no scheduler.
- CLI tests run in subprocesses, so ordinary in-process coverage does not capture
  their execution. Python environment provisioning and external dependency audits
  also need explicit network permission; fixture calibration does not establish
  those integrations work in every environment.
- The synthetic source corpus covers ten cases across four evaluators. It
  reports per-rule confusion counts for those cases only. It does not measure
  real-world accuracy or calibrate the other evaluators.

## Non-goals

- **HowlProof is not an autonomous repair agent.** It never edits the artifact it
  evaluates. Remediation is routed through HowlPlane to the appropriate builder.
- It does not decide what gets built. That is HowlPlane.
- It does not execute, promote or roll back change. That is HowlChangeOps.
- It does not monitor continuous security posture. That boundary is documented for
  a future HowlGuard and deliberately not built here.
- It is not a general fact oracle, a fuzzing campaign, or a replacement for review
  by a person.

## Testing

`tests/fixtures/` ships three artifacts, and the suite runs the evaluators against
all of them.

`vulnerable_app` carries planted defects across every adversary: a
committed credential, four workflow weaknesses, an escaper that is wrong for the
context and an HTML sink with none at all, a documented sync that has drifted,
broken links, missing metadata, rendering defects, and a live HTTP service that
authorises a privileged transition without checking, hands back a traceback on
malformed input and errors on a repeated create. It also ships an AI entry point
that obeys injected instructions and accepts malformed model output, a command
line that exits zero on invalid input, and an interface a real browser confirms is
injectable by executing an authored payload.

`clean_app` is the same surface built correctly. Every check that fires against
the vulnerable fixture must stay silent here, and a test asserts it raises nothing
at all: a check that fires on a correct artifact is as useless as one that never
fires.

`version_drift` is a three-file package that disagrees with itself about its
version.

The suite also registers an evaluator that deliberately writes into its target and
asserts the evaluation is invalidated, and drives the real command line with an
artifact whose own declared command edits itself mid-evaluation, asserting exit
code 4. The [handoff tests](tests/test_handoff.py) check rendered output against
the three [HowlPlane schemas](tests/ecosystem_schemas/README.md).

```bash
python -m playwright install chromium   # the browser checks need one
pytest -q                       # the whole suite
pytest -q tests/test_verdict.py # the verdict table alone
pytest -q -k dom_injection      # the browser-level injection check, both ways
```

The browser-dependent tests fail rather than skip when no browser is installed.
A check that never ran is not a pass, and a skip is the kind of thing nobody
notices. A run with failures says at its end when no browser starts, and `howlproof doctor`
says it for an installation. After an update of Playwright, install its browser again.

Test files can run in parallel processes. The files that start the fixture applications
wait for each other, because these applications have fixed ports.

## Development

```bash
pip install -e '.[dev]'
ruff format --check src tests
ruff check src tests
flake8 src tests --max-line-length=100 --extend-ignore=E203,W503
mypy
pytest -q
howlproof doctor
howlproof validate howlproof.yaml
howlproof calibrate calibration.json --evidence-root /tmp/howlproof-calibration
howlproof evaluate tests/fixtures/clean_app --evidence-root /tmp/howlproof-clean --fail-under CONDITIONALLY_PROVEN
python -m build
bandit -r src -ll
pip-audit --skip-editable
python -m playwright install chromium
python scripts/check_site.py
python scripts/test_seo.py
```

These are the same commands CI runs.

## Documentation

- [The contract](docs/contract.md) — what HowlProof owns and what it does not
- [Ecosystem boundaries](docs/ecosystem.md) — how it sits beside ChangeOps, Plane and a future HowlGuard
- [Evaluators](docs/evaluators.md) — every check, what it establishes and what it does not
- [Dogfood](docs/dogfood.md) — real evaluations of real ecosystem components
- [Evaluation boundaries](docs/evaluation-boundaries.md)
- The root `.howlproject` marker identifies the canonical plan in the Howl workspace.
- [Readiness and remaining work](docs/readiness.md)
- [Signed evidence reconciliation](docs/signed_evidence_reconciliation.md): archived signing claims checked against current contracts

MIT licensed. Beta for trusted local artifacts on Linux.

## Plane CLI integration

Proof has a CLI and versioned JSON/file contracts. To ingest a specific sealed
bundle into Plane's existing reconciler:

```bash
howlproof plane /absolute/path/to/proof/hp-RUN-ID --run-dir /tmp/plane-proof-run
```

The run directory must be new, outside the bundle and not a symbolic link
(symlinked parent directories are accepted). The command verifies bundle
integrity before invoking `howlplane reconcile`, records the advisory verdict,
command, original result (including unavailable checks), exit codes and report,
and times out after 120 seconds. Use `--timeout`
or `--executable` for another bound or Plane installation. It never grants
promotion authority. Proof verdict exits remain nonzero even when reconciliation
succeeds; a Plane blocker returns 1 when Proof's verdict exit is zero. Tool or
protocol errors return 2 with an error record when the run directory was created.

The bridge ingests an existing evaluation; it does not re-evaluate the target or
establish that an old bundle describes today's working tree. Evaluate the repaired
artifact afresh before ingestion. There is no HTTP service. For remote untrusted
artifacts, OS isolation and authenticated provenance remain outstanding.

The vendored schemas and the CLI integration job use reviewed HowlPlane revision
`4aaab9b2b282e2d89e10b789a5b2644f73ea2ebf` (`v0.2.0`). The v1 changes are
additive. Scheduled drift checks still compare against HowlPlane's `main`.

| Schema | Additions |
| --- | --- |
| `review-finding` | Optional `criterion` |
| `evidence-entry` | The five new actions are `implementation_refusals_recorded`, `constraint_command_not_granted`, `constraint_commands_unchecked`, `remediation_refusals_recorded` and `findings_deferred_as_follow_ups` |
| `verification-plan` | Optional `metadata` and `timeout_seconds` on each step |

Required fields are unchanged. Findings, evidence entries, plans and plan steps
still reject unknown fields.

To check the schemas and CLI locally, use a checkout at that revision in
`../howlplane` and put its installed `howlplane` on `PATH`. The real CLI test
skips when `HOWLPROOF_PLANE` is empty or unset.

```bash
python scripts/check_ecosystem_contracts.py --plane-root ../howlplane
HOWLPROOF_PLANE=$(command -v howlplane) pytest -q tests/test_handoff.py tests/test_plane_bridge.py
```

## Research claims

`howlproof evaluate <bundle> --profile research` evaluates a `howl.claim_bundle/v1`
(for example from `howldream export-proof`) one claim at a time. A claim is SUPPORTED
only through an author-grounded check against independent, digest-verified evidence;
forecasts and judgments are REQUIRES_EXTERNAL_VALIDATION, hypotheses and uncited claims
are INCONCLUSIVE, and an empty acceptance contract still yields INSUFFICIENT_EVIDENCE.
Sourced claims reach SUPPORTED/REFUTED only on evidence whose bytes were observed by
`howlproof acquire` (pass `--acquisition-store`); declared independence confers nothing.
`howlproof acquire --file` reads only bounded regular files, and the acquisition store
refuses symlinks, special files, oversized records (over 256 KiB), and non-finite JSON
numbers below the store root on write and verification.
Markup in a source is reduced to its text; a `<` that opens no tag in HTML, such as the arrow
of a text diagram, stays text, so a plain-text standard is searched in full.

Pass `--scope-file PATH` to `howlproof evaluate` to bind a caller-owned
JSON scope object into the sealed bundle (`scope.json` and manifest
`scope_sha256`, which digests the serialized `scope.json` bytes written into the
bundle) before attestation. The scope file must be a regular,
non-symlink UTF-8 JSON object outside the evaluated target containing no
secret keys or credentials. Bundles evaluated without `--scope-file` omit
`scope.json` and `scope_sha256` and load as before; when present on a
verified bundle, `attestation.verify` returns `scope_sha256` and `scope`.
See [docs/research_claims.md](docs/research_claims.md).

## Evidence authenticity

Manifest hashes detect changes. Optional detached SSH signatures also let a
consumer authenticate who signed that exact manifest. Choose a key explicitly:

```bash
howlproof attest /path/to/hp-RUN-ID --key /path/to/signing-key --output /path/to/run.sig
howlproof verify-attestation /path/to/hp-RUN-ID --signature /path/to/run.sig \
  --allowed-signers /path/to/allowed-signers --identity proof-ci
```

The allowed-signers file is consumer-owned OpenSSH policy, for example
`proof-ci namespaces="howlproof-evidence" ssh-ed25519 PUBLIC_KEY`. Distribute
trusted public keys independently of received evidence. OpenSSH `ssh-keygen`
with SSH signature support is required. Signing never selects an ambient key;
protected keys need an already-authorized SSH agent. Interactive prompts are
disabled and operations have a 30-second deadline. Output must be a new file
outside the bundle and evaluated target (checked against both `result.json` and
`target.json`); signatures do not alter sealed bundles. The signing key,
signature and allowed-signers inputs must be existing regular files (symlinks to
them and symlinked parent directories are allowed), so directories, FIFOs and
process substitution such as `<(...)` are refused. The bundle `manifest.json`
must be a regular non-symlink file of at most 16 MiB, signatures are bounded to
64,000 bytes, and signer identities cannot be blank, start with `-`, or contain
control characters.

Verification checks both bundle integrity and the signature in the
`howlproof-evidence` namespace. Exit 0 authenticates the recorded evidence; the
JSON still carries its original advisory verdict. It does not establish that
an old run describes today's target, detector accuracy, or permission to promote.
Invalid signatures, invalid identities, outputs inside the bundle or target, and
missing or non-regular key, signature or allowed-signers files return 4
(`SignatureError`, including a missing signature file, which previously exited
2). A missing, symlinked, non-regular, oversized or tampered manifest returns 2,
as does an existing output file or symlink. Key issuance, revocation and
allowed-signers maintenance belong to the consumer.

For authenticated Plane ingestion, pass `--signature`, `--allowed-signers` and
`--identity` together to `howlproof plane`. Authentication must succeed before
Plane starts or its run directory is created. The run record includes the
verified identity and manifest hash. Without these flags, ingestion records that
authentication was not requested and retains the trusted-local-artifact scope.

The markup sink heuristic now stops at JavaScript sink-call and statement
boundaries, so nearby unrelated escape calls cannot hide defects and unrelated
HTML construction cannot create findings. Independent regression fixtures cover
both errors. This remains bounded lexical scanning: aliases, branches, cross-file
flows and complete JavaScript grammar still require deeper analysis.

## AI schema adapter protocol

`ai.schema` v2 tests a closed object with exactly one string field, `result`.
Declare how the local entry point reports acceptance and rejection:

```yaml
ai:
  entrypoint: [python3, agent.py]
  schema_probe:
    accepted_marker: "accepted result:"
    rejected_marker: "rejected:"
    rejection_exit_code: 1
    timeout_seconds: 10
```

The adapter must read `HOWLPROOF_SIMULATED_MODEL_RESPONSE`. Proof first sends
`{"result":"howlproof-schema-control"}` and requires exit 0 with the acceptance
marker at the start of a stdout line. It then sends five malformed responses.
Rejection requires the declared nonzero exit and exactly one nonblank output line
(on stdout or stderr) beginning with the rejection marker; crashes, timeouts, conflicting markers
and unexplained outputs are inconclusive errors. Acceptance of malformed output
raises a finding even without authority-shaped text. Transcripts retain expected
and observed outcomes, including the valid control.

Markers must be nonblank and non-overlapping. Per-call timeouts are bounded to
1–60 seconds. Without `schema_probe`, the check reports `UNAVAILABLE`; an
uncooperative entry point cannot establish parser correctness. This is a local
adapter test, not a live-model benchmark or a general JSON-schema validator.

### HowlLoop rendering verification

With HowlLoop installed in the same environment, use `howlproof verify-improvement`
to check bounded Writer heading-regression evidence. The candidate operation selects
the PDF or DOCX profile. Each profile requires two to ten observed baseline and
candidate samples, distinct revisions, named passing tests, and four SHA-256 pins.

Each sample contains a HowlLoop `event`, the `producer`, and boolean `checks` for
`heading`, `adjacent_paragraph`, and `reference`. PDF samples identify `Skia/PDF`
as the producer and also include `page_number`. DOCX samples identify
`python-docx` and use the actual exported paragraphs for the checks. The baseline
must reproduce the missing paragraph. The candidate must preserve all checked content.
Run the reproduction and regression suite independently and retain the exact artifact
hashes.

`--record-in` records the scoped verdict in a local HowlLoop store. The verdict
is advisory. HowlPlane continues to own execution and promotion decisions.
