# Changelog

## Unreleased

Name what could not run. `howlproof doctor` starts the browser instead of importing
Playwright: it reported Playwright as available on a machine without the browser that this
version of Playwright needs, and every browser check was then `UNAVAILABLE`. A service that
ends before it answers is reported with its exit code and its last line, such as "Address
already in use", not as "did not become ready within 20s". The test modules that start the
fixture applications on ports 8731 and 8732 take turns, also across processes, so a suite
split into parts no longer fails by its own neighbours, and a run with failures says at its
end when no browser starts.
Stop dropping text after an arrow such as `<-(D)---` in an acquired source. A source with
no recorded content type is reduced from markup to text, and every `<` counted as the start
of a tag, so everything up to the next `>` was lost: 78 percent of RFC 9449 and 54 percent
of RFC 7636. A phrase in the lost part was reported as not found, and a true claim as
`REFUTED`. As in HTML, only a `<` before a letter, `/`, `!` or `?` opens markup now. The
content of a `<script>` after such an arrow is no longer taken for source text either.
Keep `include_ignored` inside the same bounds as the rest of target discovery.
Directories that HowlProof skips (`.git`, `.venv`, `node_modules`, `__pycache__`,
`.mypy_cache`) are no longer traversed or included. An `include_ignored` entry that
names one, or a path in one, is refused with a target error that says so, and `replay-fixed` reports findings in those directories as
`INCONCLUSIVE` rather than exempting contracts that list them. Blank, NUL-byte,
absolute, and `..` entries are refused during configuration validation (and with
a target error if target preparation is called directly), while any symlink
component along an `include_ignored` path is refused with a target error during
target preparation; symlinks inside a named directory are neither followed nor
included. The `MAX_FILES` cap now stops expansion early and applies to the
combined discovered and ignored file set before the workspace is created; a
target error during the post-evaluation re-listing now raises `TargetMutatedError`
instead of being ignored. Compatibility note: contracts that name a skipped
directory are refused until the entry is removed, skipped directories inside a named
directory are no longer read, blank or NUL-byte `include_ignored`
entries that previously loaded now fail configuration validation, and symlinked
`include_ignored` entries are now refused even when they point inside the target.
Keep evidence bundles inside their directory without refusing valid ones. A `Bundle`
constructed under a symlinked parent, such as `/home` on Fedora Atomic, no longer
reports every file as an escape. `find_bundle` accepts a run id only when it names a
real directory directly under the evidence root, and never returns another bundle in
its place. An empty id, a path, a symlinked bundle or a symlinked manifest is a
`BundleError`. When no run is named, symlinked `hp-*` directories and symlinked manifests
are ignored, so a command given an evidence root no longer reads through them.

Harden local file and acquisition store I/O in `howlproof.acquire` against special
files, symlinks below the store root, unbounded reads, and non-finite JSON numbers.
`acquire_file` now opens targets non-blocking, requires a regular file (rejecting
FIFOs, directories, devices, sockets, and NUL paths with `AcquireError` while still
allowing normal symlinks and symlinked parents to regular files), and reads in bounded
64 KiB chunks up to `max_bytes + 1`. `AcquisitionStore.add` and `log_failure` check
record size against `MAX_RECORD_BYTES` (256 KiB) before writing, open `raw/` and
`records/` relative to the store root with `O_DIRECTORY | O_NOFOLLOW`, pre-check both
targets before writing either file, and refuse symlinked or non-regular subdirectories
and targets (`raw/<digest>`, `records/<id>.json`, `attempts.jsonl`) while keeping
symlinked parents above the store root working. `AcquisitionStore.verify` enforces
`MAX_RECORD_BYTES`, non-symlink regular bounded reads, and strict JSON parsing
(rejecting `NaN`, `Infinity`, `-Infinity`, overflowing floats such as `1e999`, deep
nesting, non-UTF-8 bytes, and `record_digest` errors) without raising; malformed record
JSON now returns `RECORD_TAMPERED` instead of `MISSING`. `howlproof acquire` catches
`AcquireError` from `log_failure` and reports both the acquisition and logging errors
with exit `2`.

Harden ledger file I/O, locking and JSON parsing. `ledger.json` is now opened
directly with `O_NOFOLLOW` and `O_NONBLOCK` (closing the gap between the symlink
check and open), and both `ledger.json` and `ledger.lock` are verified to be
regular files via `fstat` before reading or locking so directories, FIFOs and
other non-regular files are refused with `LedgerError` without blocking. Ledger
reads and writes are capped at 16 MiB (`MAX_LEDGER_BYTES`), UTF-8 is decoded
strictly, non-finite JSON numbers (`NaN`, `Infinity`, `-Infinity` and
overflowing float literals) are refused on both read and write, and data that
cannot be serialized as JSON is refused with `LedgerError` while leaving the
prior ledger intact. Visible change: a directory or FIFO at `ledger.json`, or
`findings --ledger` pointed at a file, used to read as an empty ledger and now
fails with exit `2`.

Harden detached SSH attestation manifest reading and input validation in
`howlproof.attestation`. Reading `manifest.json` now opens the file with
`O_RDONLY`, `O_NOFOLLOW` and `O_NONBLOCK`, verifies `S_ISREG` and a 16 MiB size
bound before and after `Bundle.load`, and raises `BundleError` on missing,
symlinked, directory, FIFO, unreadable or oversized manifests instead of
following symlinks, blocking on FIFOs or leaking raw `OSError`. `sign` validates
the signing key as an existing regular file (following symlinks, without reading
key bytes) before invoking `ssh-keygen`, checks output containment against both
`result.json` and `target.json` target roots, and rejects malformed target
metadata with `SignatureError`. `verify` rejects control characters (including
NUL, `\n` and `\r`) in the signer identity alongside blank and leading `-`
values before any file access, reads the signature through a bounded regular-file
check at the 64,000-byte limit, and verifies the allowed-signers file is an
existing regular file (following symlinks). On the CLI, a missing signature file
now exits `4` (`SignatureError`) instead of `2`, while a bad manifest still
exits `2`.

Harden Plane ingestion filesystem boundaries and timeout validation. `ingest` now
refuses a live or dangling symbolic link at the leaf run directory while still
accepting symlinked parent directories, creates the run directory with mode `0o700`,
and opens every file it writes (`proof-result.json`, `findings.yaml`, `stdout.txt`,
`stderr.txt` and `plane-ingestion.json`) exclusively with `O_NOFOLLOW` and mode
`0o600` after unlinking any pre-existing `plane-ingestion.json` entry so a planted
symlink or hard link cannot redirect writes outside the run directory. A symlinked
`reconciliation.md` is rejected as a missing report, the final permission-tightening
pass skips symlinks and non-regular files so symlink targets are never chmodded, and
boolean or non-numeric `timeout` values are rejected with `ValueError`.

Harden calibration corpus reading and verification. `read_corpus` and `calibrate`
now open the corpus with `O_NOFOLLOW` and `O_NONBLOCK`, require a regular file, and
read at most `256000` bytes in one pass that feeds both parsing and `corpus_hash`.
FIFOs, directories, oversize files, invalid UTF-8, malformed or deeply nested JSON,
non-finite JSON constants (`NaN`, `Infinity`, `-Infinity`), non-object JSON roots,
and case targets containing NUL bytes are refused with exit `2`. At the end of
`calibrate`, the corpus is re-read through the same bounded regular-file path so
mid-run edits, deletions, oversize replacements, or symlink swaps are caught. A
corpus path that is itself a symbolic link used to work and is now refused with
exit `2`, while symlinked parent directories still work.

Bound local HTTP probe responses and tighten request validation. `request()` now caps
both normal and `HTTPError` response bodies at 2 MiB (`MAX_RESPONSE_BYTES`) without
reading past the limit, closes `HTTPError` streams cleanly, still raises
`http.client.IncompleteRead` when a shorter body ends before its declared
`Content-Length`, and marks oversized bodies with `HttpResponse.truncated` (included
in `to_dict()` only when true). Before opening a connection, `request()` refuses
non-numeric, boolean, non-finite or non-positive timeouts, non-empty paths that do not
start with `/`, `?` or `#`, CR, LF or NUL bytes in the base URL, method, path or
headers (including `Content-Type`), and invalid or zero ports. `port_is_free()`
validates ports the same way and checks both `127.0.0.1` and `::1` for `localhost`,
tolerating hosts without IPv6 support so an IPv6-only listener is not reported free.

- Harden `research.claims` against oversized arithmetic, malformed evidence metadata,
  and non-finite or excessively nested JSON.

Harden recorded reproduction replay and fix verification. `replay` now validates
recorded findings, steps, payloads and expectations before running anything, catches
workspace path escapes, invalid regular expressions, missing or timed-out commands
and failed HTTP requests cleanly, and returns `NOT_SUPPORTED` whenever any step is
malformed or cannot be evaluated rather than crashing or masking the failure. An HTTP
request that got no usable answer no longer counts for or against a defect, and
`verify-fix` refuses a finding that lacks a non-empty string fingerprint.

Harden `publication.manifest.consistency` and `publication.package.integrity` against
malformed manifests, unsafe paths, and malformed images. Unparseable, non-object,
non-finite, deeply nested, or unreadable `MANIFEST.json` files and malformed entries,
sizes, or SHA-256 values are now reported as failures instead of ending the check with
an error; unsafe manifest paths are rejected before disk lookup rather than rewritten;
and JPEG/PNG dimension parsing handles fill bytes and standalone markers while rejecting
invalid segment lengths and zero dimensions.

Harden `sast.bandit` and `deps.audit` in `src/howlproof/evaluators/deps.py` so timeouts,
crashes, unexpected exit codes, empty stdout, and malformed or non-strict JSON never report
a false `VERIFIED` or bogus finding. Added `_loads_strict_json()` to reject `NaN`,
`Infinity`, `-Infinity`, overflowing non-finite floats (`1e309`, `-1e309`), and
`RecursionError`, validated that `results` and `dependencies` are lists of JSON objects,
guarded `bandit` exit `1` with empty `results` as `UNAVAILABLE`, attached transcript
`evidence_refs` to `UNAVAILABLE` outcomes for both checks, and added regression tests in
`tests/test_deps_evaluator.py`.

Stop accepting an HTML entity as protection inside a JavaScript string.
`markup.escaping`, now version 4, reports an escaper that writes the single quote as
`&#39;` when its output stands in a string of an inline event handler, since the
browser decodes the entity before the script runs. JavaScript escapes count instead,
and the backslash, the ampersand and the double quote are checked with them. Every
value of a handler is judged, not only the first string, and text after the handler
no longer counts as part of it. Pages are read as text with their scripts as code, and
handlers in single-quoted strings are followed too. An evaluation of an artifact that
relied on `&#39;` in a handler, or left a later value unescaped, now fails. The recorded
HowlBoard fixes do neither and still replay as `STILL_FIXED`.

Never attack a server the evaluation did not start. The port was checked only before
the service started, so two evaluations at once could judge each other's server, and a
replay reported a defective revision as `STILL_FIXED`. The owner of the port is now
read once the service answers, before it is seeded or tested, and a listener of
another process ends the live checks. `service.restart` and `reliability.corrupt_store`
are `UNAVAILABLE` when a restart loses the port, where they used to judge the other
server. A service that detaches from its start command is stopped with it, and a
service that does not come back after a restart is reported instead of ending the check
with an error.

End an interrupted run at once. A signal that arrived just as Python took the lock for
waiting on a child left that lock taken, so the cleanup ran into its two limits of ten
seconds and then failed. Whether the child has ended is now also asked of the system.
The tests no longer fail when a process they wait for ends between the open and the
read of its status file.

Stop reading a tool's missing answer as a clean one. `sast.bandit`, `deps.audit`,
`go.fmt` and `cli.destructive`, now version 2, are `UNAVAILABLE` when their tool
gave no readable report or left input out. Before, that counted as clean, and above
fifty files bandit's report was never readable. `replay-fixed` sets a recorded text
search aside when it also matches the commit that verified the fix, so a password
replaced by a placeholder no longer reads as `REGRESSED`. `SIGTERM` and `SIGHUP`
clean up as Ctrl-C does. `markup.escaping` follows `let`, `var`, helper functions,
aliases and block scope, counts what stands in a replacement only for characters
that its pattern can match, and reads large minified files in linear time. A ledger
with malformed `counters` is refused, `scripts/replay_recorded.py` fails when another
ledger below `dogfood/` holds a `VERIFIED_FIXED` finding, and its workflow runs on
every change of the source.

Fix six cases where replay or `markup.escaping` said more than the evidence
showed. The evaluator, now version 3, counts only entities in the string literals
of an escaper's own definition and of what it names in the same file, so a comment,
a regular expression or the next function no longer counts. An escaper that no declared
source defines makes the check `UNAVAILABLE`, and keeps a replay from reporting
`STILL_FIXED` even when other recorded findings keep the check `FAILED`.
`replay-fixed` replays the directory that was evaluated, not the whole
repository, and `target.json` records it as `git_prefix`. `--output-root` in any
work tree of the repository, and a ledger finding with a field of the wrong kind,
are refused with exit `2`. The weekly job names `HP-SEC-0006` and `HP-SEC-0007`
and fails when the ledger's `VERIFIED_FIXED` ids differ.

Report `STILL_FIXED` from `howlproof replay-fixed` only when the check saw the
finding's file. A file the check did not read, read only in part, or that holds a
NUL byte is `INCONCLUSIVE`, and so is a file that is gone unless the verified fix
removed it. A recorded contract with redacted values now needs `--config`.
`--output-root` inside the work tree or Git directory that holds `--repo`, and a
badly shaped ledger, are refused with exit `2`. The result of `evaluate` gains
`files_read`, which is not written to the evidence bundle.

Replay HowlBoard's recorded fixes on schedule. The `replay-recorded` job runs
`scripts/replay_recorded.py`, which replays `HP-SEC-0006` and `HP-SEC-0007` at a
defective and a fixed revision, and replays current `main` only when those
controls come out `REGRESSED` and `STILL_FIXED`. It also runs on pull requests
that change the replay, and keeps new evidence as a 90-day artifact. It covers no
other finding, artifact or claim.

Let `howlproof replay-fixed` replay findings that need a built, running service.
`--prepare <executable>` runs once in each revision copy, with the operator's
permissions, and may add files; a failure, a timeout or a changed revision file is
`INCONCLUSIVE`. A finding file that is then a symlink or too large to copy is
`INCONCLUSIVE` too. The `injection` contract gains `site_port` and `seed_headers`,
and `web.dom_injection` names a failed seed request's status when the payload did
not reach the page.

Tie `howlproof replay-fixed` verdicts to the evidence. A historical bundle whose
recorded commit is missing from `--repo`, or that records none, is
`INCONCLUSIVE`. A check that still fails only for findings the same bundle
records separately is `STILL_FIXED` and lists them in `other_open_findings`; an
unrecorded finding stays `INCONCLUSIVE`. Evaluators with three-part ids, such as
`publication.manifest.consistency`, are now found. Reproduction steps with no
file path, or describing a write, no longer count as observing anything.

Fix ignored targets in `howlproof evaluate`. A directory that an enclosing
repository ignores was read as empty and could return `PROVEN`; its files are now
read and no commit is recorded. A target in which no file is found is now refused
with exit `2`, which also applies to `reproduce` and `verify-fix`.

Harden how `howlproof replay-fixed` materializes a revision. It now writes raw
blobs from `git ls-tree` and `git cat-file`, not `git archive`, so export
attributes and replace refs cannot hide a file and target repository filters do
not run. Symlinks and submodules are listed in the new `materialized` report
field. A revision that cannot be materialized, or a finding whose file was not
seen, is `INCONCLUSIVE`; that includes a build output that Git does not hold.
Other revisions are still replayed, and a report is written when replay stops on
an error. An enclosing repository's ignore rules no
longer apply to the copy, and symlinks directly under `/` are accepted.

Refresh the three vendored HowlPlane schemas and pin CLI integration to
`4aaab9b2b282e2d89e10b789a5b2644f73ea2ebf` (`v0.2.0`). The v1 schemas add
optional `criterion` on review findings, five evidence entry actions and optional
`metadata` and `timeout_seconds` on verification plan steps. Validate the JSON
verification plan emitted by the CLI alongside rendered findings and evidence
entries. HowlProof's emitted fields and advisory authority are unchanged.

Add `howlproof replay-fixed` (`src/howlproof/regression_replay.py`) to replay
`VERIFIED_FIXED` findings from a read-only historical ledger against selected
local Git revisions materialized into fresh temporary directories, emitting
`howlproof.replay_fixed/v1` (`authority: ADVISORY`) strictly under a separate
`--output-root` without mutating historical bundles, `ledger.json`, or the target
repository. Refuses path overlaps, symlinks (except one directly under `/`), and
invalid revisions (exit `2`), flags target mutation during replay or
re-evaluation (exit `4`), distinguishes `STILL_FIXED` (exit `0`), `REGRESSED`
(exit `30`), and `INSUFFICIENT_EVIDENCE` / `INCONCLUSIVE` on missing, tampered,
or non-verified checks (exit `40`). Updates `howlproof interop --json` to list
`replay-fixed` and adds commit-pinned `.github/workflows/replay-fixed.yml`
exercising a synthetic multi-revision fixture on a weekly schedule and manual
dispatch.

Add the portable repository-root HowlPlane project manifest (`.ai-project.toml`,
`schema_version = 1`) declaring HowlProof's context globs, secret and artifact exclusions,
argv-array CI commands, `ai.capability/v1` capability set, and routing preferences, along
with contract tests in `tests/test_project_manifest.py`.

Fix `_evaluator_of()` in `howlproof.reproduce` to resolve multi-segment evaluator IDs (such
as three-segment `publication.*` evaluators) by selecting the longest exact or dot-delimited
prefix match from `registry.names()`, falling back to the legacy two-segment split only when
no registered evaluator matches or no registry is supplied. Pass the registry from
`verify_fix()` so rerunning a three-segment evaluator finding scopes to that evaluator and
reaches `VERIFIED_FIXED` when repaired instead of falling back to `default` and returning
`RETESTED`.

Add `docs/signed_evidence_reconciliation.md`, which checks the archived signed-evidence
roadmap claims against the current signing, scope and ingestion contracts. It marks which
claims are shipped and tested, shipped within stated limits, unverified adoption,
superseded or open. Documentation only; no behavior change.

Place canonical project planning in HowlProject. Preserve evaluation boundaries
and keep them in the documentation claim scan.

Add optional `--scope-file` support to `howlproof evaluate`, binding a caller-owned
non-symlink external JSON scope object into `scope.json` and `manifest.json` (`scope_sha256`)
before sealing, verifying its integrity in `Bundle.load`, and surfacing verified scope data
from `attestation.verify`.

Fix CI on `main`, red since the research claims evaluator merge. `ruff format --check`
failed first and hid two more failures: nine lines over flake8's 100 characters, and
`docs/evaluators.md` missing the `research.claims` evaluator and `research` profile. Lines
are wrapped and the docs regenerated. No behavior change.

Vendor canonical JSON Schema for `howl.claim_bundle/v1` (`schemas/howl.claim_bundle.v1.schema.json`
and `tests/ecosystem_schemas/howl.claim_bundle.v1.schema.json`). Adds test suite in
`tests/test_claim_bundle_schema.py` verifying required envelope fields (`schema`, `candidate`,
`authorship`), valid claim categories (`EMPIRICAL`, `TECHNICAL`, `HYPOTHESIS`, `VALUE_JUDGMENT`),
rejection of invalid categories and injected execution authority, and schema parity.

M2 evidence integrity (`howl.evidence_trust/v1`). **Semantic change:** a sourced claim
(EMPIRICAL, or TECHNICAL via `fact_compare`) now reaches SUPPORTED or REFUTED only on
evidence whose source bytes an acquisition event in the operator's acquisition store
actually observed, in which the compared fact and the claim's `subject_terms` appear (and,
for measurements, a located `methodology_quote`). `independent: true`, `EXTERNAL_OBSERVATION`,
`represents_observed_reality`, a URL, a digest or an AI summary are kept as *claimed
provenance* and confer no authority. Otherwise the result is INCONCLUSIVE with the
arithmetic of the supplied numbers preserved in `check_outcome`. Every claim result gains an
`assurance` record (check, integrity, source origin, relevance, methodology, corroboration,
real-world truth), `checked_proposition`, `scope` and `scope_limited`. New `text_presence`
check: a narrow, artifact-scoped presence/absence check that never becomes an absence claim.
New `howlproof acquire` (the only command that may fetch; SSRF-resistant, bounded) and
`evaluate --acquisition-store`. Bundles declared `SYNTHETIC_FIXTURE`/`MOCK` keep their old
behaviour and are labelled not real-world eligible. Old results are not rewritten; a
pre-M2 bundle re-evaluated today reports INCONCLUSIVE for empirical claims (docs/research_claims.md).
Hardening from the M2 adversarial audit: markup reduction is linear-time (a regex stripper took 17 s
on 200 KB of `<`); evidence count, stored-artifact size and retained source text are bounded;
`methodology_quote` needs 25 characters and 4 words; bare flag values (`0`, `9`) cannot be located
in a source; `text_presence` states the proposition it actually checked; `assurance.source_origin`
is `NOT_EXAMINED` for claims that never read their citations.

Added the `research.claims` evaluator and `research` profile: per-claim evaluation of a
`howl.claim_bundle/v1` (claim categories, unit- and currency-aware fact comparison, a
closed arithmetic check, evidence digest integrity, conflict recording, instruction-like
evidence flagged as data). Claim outcomes SUPPORTED, REFUTED, INCONCLUSIVE,
REQUIRES_EXTERNAL_VALIDATION and ERROR map onto existing check statuses; only SUPPORTED is
VERIFIED. Pairs with HowlDream 0.4.5+ `export-proof` / `import-proof`
(docs/research_claims.md).

Added `howlproof interop --json`: the `howl.interop/v1` descriptor from the Howl
interop contract, built from the live parser, with the verdict exit table and
the `howlplane reconcile` command `howlproof plane` runs, so `howl doctor` can
check that edge against the installed HowlPlane.

Added `howlproof init` for validated starter contracts with explicit selected-check
requirements, private exclusive writes and protection for existing config names
and links. Drafts without operator-specified acceptance cannot reach PROVEN.
Bare target names with spaces or punctuation now get valid default identities.
CI now installs the built wheel in a fresh environment and exercises initialization,
evaluation, integrity inspection, report export and detection of a subsequent defect
outside the source checkout on each supported Python version.

Fixed `ai.schema` false passes when an entry point crashes, times out, ignores
simulation or silently fails. Checker v2 requires a valid-response control and an
explicit bounded acceptance/rejection adapter protocol. Missing declarations are
UNAVAILABLE. Malformed acceptance no longer depends on an authority keyword.
Rejection markers inside exceptions or additional diagnostic output cannot pass.
Transcripts label expected and observed outcomes; fixtures declare their protocol.

Fixed markup false negatives from unrelated later escape calls and false positives
from unrelated later HTML construction. JavaScript sink scanning now respects
call/statement boundaries and quoted semicolons. Added separate defective/clean
fixtures to source corpus v2 (ten cases). This remains lexical analysis rather
than inter-statement taint tracking.

Added optional detached SSH manifest signatures with explicit key selection,
consumer-owned allowed-signers policy, a dedicated signature namespace and bounded
noninteractive operations. Verification authenticates intact evidence while retaining
its original advisory verdict. Tests reject tampering, reindexed forgeries and
untrusted identities. This provides authenticity, not execution isolation.

Added `howlproof plane` to verify an exact sealed bundle and ingest advisory
findings through Plane’s existing CLI with timeout cleanup, fresh run records
and preserved verdict exits. Added pinned real-CLI integration for rejection,
repair, unavailable required tools and tampered evidence. Refreshed Plane schemas
and added semantic drift detection with scheduled upstream checks. Corrected
stale experimental status in the ecosystem documentation.

## 0.2.0b1

Beta for trusted local artifacts on Linux. The advisory core now has durable
concurrent identity, bounded process lifecycle cleanup and a reproducible source
calibration command. The eight-case labelled corpus reports per-rule confusion
counts for four static evaluators and fails on missed defects, unexpected rules
or inconclusive execution. Reports bind labels, source trees and implementation
hashes to fresh evidence. This does not establish real-world detector accuracy,
hostile-code isolation or calibration of every evaluator.

Fix verification now binds artifact identity and tree state to its original
bundle rather than depending on the original ledger. Lifecycle updates require a
matching fingerprint and report whether they were recorded. Replay invalidates
original-target mutation, and workspace preparation refuses concurrent edits.

Release hygiene now accepts matching prerelease changelog headings. Quick-start
documentation describes fixture surfaces without stale fixed finding counts.

Lifecycle probes tolerate a process disappearing while its state is read; live
descendants still fail the cleanup contract. A missing service workdir is
reported as an unavailable surface instead of aborting evaluation.

Commands and services now run in dedicated POSIX sessions, with descendant
cleanup on timeout and shutdown. Service logs are drained continuously into a
bounded tail so verbose startup cannot deadlock a pipe. Working directories must
stay inside the workspace even through links. Managed Python provisioning now
requires --allow-network before any package installation. The documentation
explicitly distinguishes these controls from an OS sandbox and requires trusted
artifact commands.

Finding ledger writes now reload under a POSIX process lock and commit atomically
with file and directory sync. Concurrent evaluations cannot overwrite each
other's findings or lifecycle decisions. IDs are allocated across artifacts in
one evidence root, while legacy IDs remain unchanged and ambiguous lookups fail
explicitly. Symlink ledgers are rejected before resolving them. Regression tests
exercise six overlapping processes, stale writers and interrupted replacements.

Added `api.concurrency` to the API profile: bounded parallel creates carrying
unique request keys, evidence for every response, and duplicate-ID detection.
Real local service fixtures require overlapping requests and exercise clean,
colliding, failed and incomplete responses. This checks identifier uniqueness;
lost-update testing remains open.

Corrected false positive verification paths: absent evidence references cannot
satisfy required-evidence criteria; duplicate check IDs and runs with no completed
applicable check cannot produce positive verdicts; and verify-fix requires the
original check to verify on a target that stayed unchanged during evaluation.
AI prompt-injection probes no longer pass when their entry point fails or times out.

HTTP probes validate exact local hostnames, ignore ambient proxies and return
redirects without following them. Bundle loading rejects unindexed additions,
internal symlinks and malformed manifest types. Nested evidence files named
manifest.json are now included in the integrity index.

Every correction was reproduced by a failing regression test before implementation.

## 0.1.0

Initial release. Strict versioned evaluation contracts with typed acceptance
criteria, twenty-eight evaluators across five adversaries, a six-value check
status vocabulary that keeps unavailable and skipped work distinguishable from a
pass, and a five-value verdict model that prefers INSUFFICIENT_EVIDENCE to a
claim the evaluation cannot support.

Separation of duties is enforced in code rather than documented: evaluators work
in a materialised copy, the artifact's file set and contents are digested before
and after, and any modification raises a blocking integrity finding that
invalidates the run. Evidence bundles are written outside the artifact, carry an
integrity index over every file, and refuse to load once edited.

Findings carry durable identifiers allocated from a fingerprint ledger, so the
same defect keeps its number across runs and commits. CONFIRMED confidence
requires a recorded reproduction. verify-fix refuses to answer when the artifact
has not changed and re-runs the evaluator when it has; a claim that something was
repaired never produces VERIFIED_FIXED on its own.

Dogfooding against HowlBoard and against HowlProof itself found five defects in
the evaluator before the committed runs. The injection check left its payload in
the workspace so another check reported the file as drifted; a payload that never
reached the rendered page was reported as safe rather than unavailable, which is
the exact failure this project exists to avoid; a required tool was reported
absent because a criterion guessed its version flag; workspace path containment
resolved symlinks and so rejected the interpreter the evaluation provisions for a
Python artifact; and the bundle integrity index hashed decoded text, so two
different screenshots could hash alike. All five are fixed with tests.

`accept` records a decision to live with a finding. The reason is mandatory and
checked for substance, the finding stops blocking, and it stays in the ledger and
in every report. There is no way to dismiss one quietly.

Ecosystem integration is by documented file contract into schemas HowlPlane,
HowlBoard and HowlRelay already read, so no sibling component changes. Those
contracts are tested rather than asserted: every emitted document is validated
against a vendored copy of HowlPlane's closed JSON Schema. Two of the three
emitters failed that test when it was first written, inventing fields their
readers reject, and were corrected. The findings handoff was additionally run end
to end through HowlPlane's own reconcile command, which accepted it. There is no
HowlChangeOps ingest path for an external verdict and the handoff for it says so
plainly rather than implying one exists. HowlGuard is not built; only the boundary
is written down.

- Added a pinned evidence check for the HowlWriter PDF heading regression.
- Hardened the parser for bounded improvement regression reports.
- Added DOCX heading fidelity as a second pinned HowlLoop verification profile.
- Reject detached JUnit test cases and mismatched suite counts.
