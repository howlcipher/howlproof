# Dogfood

Real evaluations of real ecosystem components, with the bundles committed beside
this document. Nothing here is a summary of a run that was not kept.

## HowlBoard

**Run** `hp-20260911-133826-ddbaef4e94e2` · **artifact** commit
`56246a9b47b0fe0b829756069fa70764a42c7213` · **verdict** `REJECT` ·
**bundle** [`dogfood/howlboard/`](../dogfood/howlboard)

### Why HowlBoard

It is runnable locally, it publishes a site, it exposes an HTTP API with a real
authority model, and its documentation makes several absolute claims. That gives
the functional, security, reliability and operator adversaries something to do,
and gives the evaluation something to be wrong about.

The evaluation contract lives in `dogfood/howlboard/howlproof.yaml` and was
**authored by HowlProof for this dogfood**, not by HowlBoard. The bundle records
that in `config.json`. Nothing was added to the HowlBoard repository to make this
evaluation possible.

### What the evaluation established

| | |
| --- | --- |
| Acceptance criteria satisfied | 6 of 7 |
| Checks | 12 verified, 4 failed, 0 skipped, 1 unavailable, 3 not applicable, 0 errored |
| Validation mode | 15 real, 1 simulated, 1 unavailable, 3 not applicable |
| Findings | 9, of which 1 blocking |

**Claims that held.** `docs/architecture.md` states that authority is computed on
every read rather than replayed from storage, and that a mission cannot enter
`EXECUTING` without live delegated authority. Both were probed directly against a
running instance:

- a transition to `EXECUTING` with no approval at all was refused `403 AUTHORITY_DENIED`
- an approval minted already expired, then used immediately, was refused `403` with `ENVELOPE_EXPIRED`

That second probe is the interesting one. It is specifically an attempt to defeat
the "computed on every read" claim by planting authority the storage layer would
happily hold. The claim survived.

Also verified: seven malformed request bodies were rejected cleanly with the
service still answering afterwards; three truncated or invalid connections did
not take it down; a clean restart recovered with state intact; all fifty site
references resolve; the published site carries complete discovery metadata; and
the file HowlBoard documents as kept in sync with its fixtures is in fact
identical to them.

**HP-SEC-0007, the blocking finding.** HowlBoard's escape function handles `&`,
`<`, `>` and `"` and does not handle the single quote. One of its call sites
places the escaped value inside a single-quoted JavaScript string in an
event-handler attribute. Escaping the double quote prevents breaking out of the
attribute; it does not prevent breaking out of the string, and the HTML parser
decodes the attribute before JavaScript parses it.

Static analysis raised this at `HIGH` confidence as `HP-SEC-0006`. It became
`CONFIRMED` only when a real browser loaded HowlBoard's own compiled interface
against a locally started instance, with an authored identifier placed in the
fixture its seed endpoint reads, and the injected expression executed. A
confirmed finding at `HIGH` is what produced the rejection.

Identifiers created through `/api/missions/create` are server assigned as
`HB-<n>`, so the API path does not carry this. The reachable paths are `/api/seed`
and the offline ledger importer, which both keep whatever identifier the source
document carried, and the importer's source is projected HowlPlane telemetry.

**Other findings.** Three GitHub Actions pinned to mutable tags, a workflow with
no `permissions:` block, one HTML sink built from an interpolated value with no
escape function in the expression, a horizontal scroll on the published site at
375px, and eighteen unqualified absolute claims in the documentation raised at
`INFORMATIONAL` so they are visible without blocking.

### What the evaluation did **not** establish

- `sast.bandit` was `UNAVAILABLE`: HowlBoard is not a Python package, so its
  source was not statically analysed by that tool.
- `deps.audit`, `cli.destructive` and `release.version` were `NOT_APPLICABLE`.
  HowlBoard declares no Python dependencies, no destructive subcommands and no
  `pyproject.toml` version.
- `reliability.corrupt_store` is `SIMULATED`. The corruption was injected by the
  evaluator into the workspace copy. The artifact's reaction to it — refusing to
  start, with a diagnostic — is a real observation of a simulated fault.
- The AI adversary did not run. HowlBoard declares no AI entry point, which is
  the honest answer rather than a passing check.
- Concurrency was not tested. HowlBoard documents a non-atomic `_seq` counter, and
  nothing in this evaluation exercised it. That documented limitation is
  unchallenged by this run.

### The loop, end to end

The remediation was made in HowlBoard's own repository, by a change to
`frontend/mission_view.howl` and `frontend/app.howl`: identifiers moved out of
event-handler attributes into `data-mission-id`, where escaping the quote
characters is sufficient, and each handler became a constant that reads the value
back with `this.dataset`. HowlProof did not make that change.

| Stage | What happened | Bundle |
| --- | --- | --- |
| `FOUND` | `markup.escaping` read HowlBoard's escape function, found it omits the single quote, and located a call site placing its output in a JavaScript string. `HP-SEC-0006`, `HIGH` confidence | `hp-20260911-133826-ddbaef4e94e2` |
| `REPRODUCED` | A real browser executed the payload against the compiled interface. `HP-SEC-0007`, `CONFIRMED` | same |
| `REMEDIATION_REQUESTED` | [howlboard#5](https://github.com/howlcipher/howlboard/pull/5), with the evidence bundle cited | — |
| `VERIFIED_FIXED` | `verify-fix` confirmed the tree digest had changed, re-ran `web.dom_injection`, and the payload no longer executed | `hp-20260911-135058-acbea8a02413` |
| `VERIFIED_FIXED` | The same for `HP-SEC-0006`, re-running `markup.escaping` | `hp-20260911-135257-e7c81bc63b96` |
| Re-evaluation | The full contract re-run: `CONDITIONALLY_PROVEN`, 7 of 7 acceptance criteria satisfied, both `HIGH` findings gone | `hp-20260911-135132-6a31b5f84f36` |

The tree digests recorded in the fix bundles differ from the state the findings
were raised against (`e5a9f720…` before, `d2205a2d…` after), which is what allowed
`verify-fix` to answer at all. Against an unchanged tree it refuses.

Note what the ledger does **not** do. The five remaining `MEDIUM` findings still
read `FOUND` after a full re-evaluation that no longer raises two of them, because
a finding disappearing from a later run is not evidence that it was repaired. Only
`verify-fix`, which re-runs the specific evaluator against a changed artifact,
moves a finding to `VERIFIED_FIXED`.

### Replaying the two fixes

The weekly job `replay-recorded` repeats both `VERIFIED_FIXED` findings. The
script names them (`HP-SEC-0006`, `HP-SEC-0007`): if the ledger's
`VERIFIED_FIXED` ids differ from those two, the job fails before it replays
anything and says which id is missing or new. A control comes first: they must be
`REGRESSED` at the defective commit `56246a9` and
`STILL_FIXED` at the fixed commit `82358ff`, or current code is not replayed.
Current `main` needs its own contract,
[`howlproof.current.yaml`](../dogfood/howlboard/howlproof.current.yaml), because
its service now needs a write token, listed page origins and more capabilities.
The committed bundles and ledger above are only read; new evidence is uploaded as
a workflow artifact and is not committed here.

It does not cover the other findings, the authority claims above, or anything
else about current HowlBoard. The
[README](../README.md#what-the-scheduled-job-replays) has the commands and exit
codes.

### Three defects this dogfood found in HowlProof

Pointing the evaluator at a real artifact broke the evaluator in three ways, all
fixed before the committed run:

1. **The injection check poisoned a file another check then read.** `web.dom_injection`
   wrote its payload into the workspace copy of `data/fixtures/missions.json` and
   left it there, so `docs.claims` reported the file as having drifted from its
   published copy. One check's input had become another check's finding. The
   payload is now restored after each attempt.
2. **A payload that never arrived was reported as safe.** The browser probe clicked
   the first five clickable elements, which were page chrome rather than mission
   rows, and reported "rendered as data, not executed". It now targets elements
   carrying a handler first, and separately records whether the payload reached the
   page at all: a payload that never arrived is `UNAVAILABLE`, not a pass.
3. **A required tool was reported absent because it was probed wrongly.** A
   `tool_required` criterion naming a tool no selected evaluator used fell back to
   `<tool> --version`, and `go --version` exits 2. Criteria now reuse the probe the
   registry already knows.

The second of those is the one worth keeping in mind: for a period, HowlProof
reported a genuinely exploitable artifact as having handled the payload safely.
That is the exact failure mode this project exists to avoid, and it happened
here. It is the reason `web.dom_injection` now distinguishes "did not execute"
from "never arrived".

## HowlProof

**Run** `hp-20260911-231258-3096f226df40` · **artifact** commit `a50b9ac8` ·
**verdict** `CONDITIONALLY_PROVEN` · **bundle** [`dogfood/self/`](../dogfood/self)

HowlProof evaluates itself under the `python`, `security`, `documentation` and
`web` profiles, against the contract in `howlproof.yaml` at the repository root.
Self-evaluation is the weakest form of independence available and is recorded as
such: it shows the tool runs against a real Python package with a real site, not
that its judgment of itself is impartial.

| | |
| --- | --- |
| Acceptance criteria satisfied | 6 of 6 |
| Checks | 13 verified, 1 failed, 0 skipped, 0 unavailable, 4 not applicable, 0 errored |
| Validation mode | 14 real, 4 not applicable |
| Findings | 4, of which 0 blocking |

Run with `--allow-network`, so the dependency audit actually queried the advisory
database rather than reporting `SKIPPED`.

`CONDITIONALLY_PROVEN` rather than `PROVEN`, for the reason the result names: four
checks did not apply, because HowlProof declares no markup sources, no service, no
injection payloads and no destructive subcommands. Not applicable is not a pass,
and a verdict that ignored four unexamined surfaces would be claiming more than the
run established.

`secrets.scan` is `FAILED` and stays that way. It finds three credential-shaped
strings, all of them authored fixture data that exists so the scanner has
something to find, and each is recorded as `ACCEPTED_RISK` with its reason:

```bash
howlproof accept HP-SEC-0001 \
  --reason "Authored fixture data in tests/fixtures/vulnerable_app, which exists so the
            secret scanner has something to find. The value was never a valid credential."
```

Accepted findings stop blocking and keep appearing. The check stays `FAILED`,
because it did find them.

That is also why `secrets.scan` is deliberately absent from the `checks_pass`
criterion in `howlproof.yaml`. A check that raises findings fails whenever it
finds anything at all, including something an operator has examined and accepted,
so gating on its status would duplicate the `max_findings` criterion while making
an explicit acceptance impossible to express.

### The integrity guard caught the person writing this

While a self-evaluation was running, new fixture files were being written into the
repository from another terminal. The evaluation did not finish and report a
verdict about a tree that had changed underneath it. It returned:

```
Verdict:  INSUFFICIENT_EVIDENCE  [integrity]

Why:
  - The artifact changed during evaluation.
  - the artifact under evaluation changed during evaluation; evidence gathered
    while mutating the subject is not trustworthy. Added:
    tests/fixtures/clean_app/agent.py, tests/fixtures/clean_app/cli.py, ...
```

Nothing arranged this. It is the strongest evidence available that the guard holds
against real concurrent mutation and not only against the evaluator that the test
suite plants for it, and it is worth more than the test because nobody designed it.

### Four defects self-evaluation found

1. **Workspace containment rejected the interpreter the evaluation provisions.**
   Path containment resolved symlinks before checking, and a virtual environment
   links `bin/python` at the system interpreter, so every Python check errored with
   "path escapes the workspace". Containment is now lexical, which still refuses
   `..` traversal. Before the fix, five checks reported `ERROR`.
2. **The bundle integrity index hashed decoded text.** Screenshots were read with
   replacement characters and hashed as strings, so two different images could hash
   alike. It hashes bytes, and a test plants two PNGs that differ only in bytes.
3. **The static analyser walked the environment it had just provisioned.**
   `Target.exists` answers about files, so `exists("src")` was False for a source
   directory and the check fell through to scanning everything, including the virtual
   environment created for the artifact. Slow, and worse: a finding in a dependency's
   code would have been attributed to the artifact under evaluation. Found by
   watching a run sit on `bandit -r .` for minutes.
4. **One finding had two identifiers.** The ledger held `HP-OPS-0001` for "32
   absolute documentation claims are unverified" and `HP-OPS-0002` for "34", because
   the summary quoted a changing sample and the fingerprint moved with it. Findings
   that summarise a set now take their identity from the rule alone.

### Reproducing these runs

Evidence is written outside the artifact, so a self-evaluation cannot write into
the tree it is measuring, and the bundle is copied into `dogfood/` afterwards:

```bash
howlproof evaluate . --evidence-root /tmp/howlproof-self
howlproof inspect /tmp/howlproof-self
```

`howlproof inspect dogfood/self` re-verifies the committed bundle against its own
integrity index.
