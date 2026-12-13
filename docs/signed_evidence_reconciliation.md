# Signed evidence roadmap reconciliation

This page reconciles the signed-evidence claims in the retired HowlProof roadmap
against the current verification contracts. It is accurate as of commit
`504f39d` (origin/main). Live code, tests and docs at `504f39d` win over the
archived text where they disagree.

The roadmap source is `ROADMAP.md` at revision
`8c600374765f56b32d62835300771e97a32db568`. Its archived copy is the `roadmap`
field of `projects/howlproof/migration.json` in the Howl workspace, and that
copy has the same SHA-256 (`ce409175e4e8...`) as `git show 8c60037:ROADMAP.md`.
The quoted roadmap lines below come from its Milestone 1 and Milestone 3
sections.

Status terms:

- **shipped and verified**: the behavior is implemented and a contract test in
  the cited file covers it. The cited test files were run for this page (see
  "Tests run").
- **shipped, scoped**: the behavior is implemented, but only within the limits
  stated in the Evidence cell or the linked docs.
- **unverified adoption**: the mechanism exists, but this repository holds no
  record of a consumer relying on it in practice.
- **superseded**: a later change replaced the claim.
- **open**: the work is not done, and the Evidence cell says what is missing.

## Claims and status

| Claim | Status | Evidence |
| --- | --- | --- |
| Roadmap M1: "evidence bundles with an integrity index" | shipped and verified | `README.md:221-223` (`inspect` recomputes every hash; an edited bundle does not load). `tests/test_attestation.py:56` (`test_tampered_evidence_is_rejected_even_with_valid_signature`) shows an edited `result.json` raises `BundleError`. Scope: the index is unkeyed, and `tests/test_attestation.py:71` shows a forger can rebuild it. That is why signing exists. |
| Roadmap M3: "A signed evidence bundle, so a verdict can be trusted after it leaves the machine that produced it." (the signing mechanism) | shipped, scoped | `src/howlproof/attestation.py:56` (`sign`), `:86` (`verify`); commit `3adb6f4`. Tests: see the readiness row below. Scope: the signature covers the manifest only. `README.md:563-566` says a valid signature does not establish that an old run matches today's target, detector accuracy, or permission to promote. |
| Same roadmap line (consumer trust in practice) | unverified adoption | `README.md:568` ("Key issuance, revocation and allowed-signers maintenance belong to the consumer."); `docs/readiness.md:33` ("Key provisioning, rotation and revocation procedures remain consumer-owned"). Search: `grep -rniI -e allowed.signers -e "--signature" -e "--identity" -e attest src tests docs scripts .github` finds the implementation, its tests and docs, and nothing in `.github` or `scripts` that runs `verify-attestation` or signed ingestion. This repository records no consumer that does. |
| Roadmap M3: "Today the integrity index proves a bundle has not been edited in place; it does not prove who produced it." | superseded | The index alone still does not prove who produced a bundle (`tests/test_attestation.py:71`). What changed is that signer identity is now checked: `src/howlproof/attestation.py:86-107` (`verify` requires a non-empty identity and an allowed-signers file). Commit `3adb6f4` (2026-10-20) added this. The sentence came from the initial release (`c0a8a4b`, 2026-09-11) and was true then. `ROADMAP.md` was last edited on 2026-10-19 (`b3b9c94`), so it was never updated after signing landed. |
| Roadmap M3: "Native ingestion, if and only if operational use shows the file contracts are insufficient." | open | `docs/ecosystem.md:44-53` ("Why the integrations are files"; the HowlPlane control plane is frozen); `README.md:361-363` (file contracts, not native API integrations). The roadmap makes this conditional. Nothing in the repository shows the condition was met, so no work has started. |
| Roadmap M3: "Cross-artifact regression: replaying every `VERIFIED_FIXED` reproduction across the ecosystem on a schedule" | open | `docs/readiness.md:34` (priority 3, "Replay ecosystem regressions", not marked complete). `.github/workflows/contracts.yml:6-7` has a weekly schedule, and its scheduled job (`:11-25`) runs `scripts/check_ecosystem_contracts.py`, which compares three vendored schema files with upstream (`scripts/check_ecosystem_contracts.py:9-11`). Search: `grep -rni -e replay -e VERIFIED_FIXED .github scripts` finds nothing, so no scheduled replay of fixed findings exists in the CI or scripts. |
| Current state (not an archived line): scoped evidence is signed. Roadmap heading: "Evidence that travels" | shipped, scoped | Commit `8c60037` (adds `--scope-file`). `src/howlproof/attestation.py:120-122` returns `scope_sha256` and `scope` after verification. `tests/test_scope.py:65` (`test_cli_evaluate_with_scope_file_and_attestation`) signs a scoped bundle and checks both values. Scope: only bundles evaluated with `--scope-file` carry scope; unscoped bundles omit it (`README.md:539-541`, `tests/test_scope.py:114`). |
| Current state (not an archived line): signed ingestion into Plane | shipped, scoped | `src/howlproof/cli.py:335-351` (`--signature`, `--allowed-signers` and `--identity` are required together, and the manifest hash is rechecked before ingestion). `tests/test_attestation.py:133` (`test_signed_ingestion_refuses_unknown_identity_before_plane`) covers the refusal path. Search: `grep -n -e signature -e allowed -e identity tests/test_plane_bridge.py tests/test_cli.py` finds nothing, so no test covers a successful signed ingestion. |
| Readiness: "Detached SSH manifest signatures and explicit allowed-signers policy reject changed evidence, reindexed forgeries and unknown identities." | shipped and verified | `tests/test_attestation.py:36` (`test_sign_verify_and_identity_rejection`), `:48` (`test_tampered_signature_is_rejected`), `:56` (`test_tampered_evidence_is_rejected_even_with_valid_signature`), `:71` (`test_reindexed_forgery_is_not_authenticated`). These tests need `ssh-keygen` and skip without it (`tests/test_attestation.py:17-18`). With it installed they ran and passed (see "Tests run"). |
| Archived roadmap source: "# Roadmap" in `ROADMAP.md` at the repository root | superseded | Commit `4a4c2bb` deleted `ROADMAP.md` (69 lines removed). `.howlproject:1` now holds `howlproof`. `.github/workflows/ci.yml:20-24` fails the build unless `.howlproject` holds `howlproof` and `ROADMAP.md` is absent. |

Row count by status: shipped and verified 2; shipped, scoped 3; unverified
adoption 1; superseded 2; open 2.

## Tests run

On 2026-12-13, with `ssh-keygen` installed, on a tree whose code and tests match
`504f39d`:

- `tests/test_attestation.py`: 7 passed.
- `tests/test_scope.py`: 28 passed.

None were skipped or failed. The full suite was not run for this page.

## Conflicts with the archived roadmap

- The archived sentence that the integrity index "does not prove who produced it"
  is true of the index alone but no longer describes the project, because
  commit `3adb6f4` added signer authentication. The archived text should be
  corrected or marked historical.
- The roadmap phrase "trusted after it leaves the machine" is broader than the
  README allows. `README.md:563-566` limits what a valid signature establishes.

## Native verification evidence stays in HowlProof

Verification evidence is produced and stored by HowlProof, not by HowlProject.

- A run writes a sealed bundle under an evidence root. The bundle holds the
  manifest, target and environment records, checks, findings, evidence files,
  result and handoff (`README.md:205-219`). Evidence is written outside the
  artifact unless `--allow-evidence-in-target` is passed (`README.md:224-226`).
- Signatures are detached files. `src/howlproof/attestation.py:60-67` refuses to
  write a signature inside the bundle or the evaluated target, and
  `README.md:560-561` states that signatures do not alter sealed bundles.
- HowlProject owns the plan, not the evidence. The plan task
  `reconcile_signed_evidence_history` is in `projects/howlproof/plan.json` in the
  Howl workspace, outside this repository. Search:
  `grep -rni howlproject .` (excluding `.git`) finds the `.howlproject` marker
  and its README bullet (`README.md:488`), a CI check of that marker
  (`.github/workflows/ci.yml:22`), a change log line, and `tests/test_scope.py`,
  whose scope fixtures use the schema name `howlproject.proof_scope/v1`
  (`:72`, `:333`). `src` has no match. The scope file is caller-owned JSON, so
  HowlProject can bind its scope into a bundle, and HowlProof stores and signs
  the bundle. The search found no code that copies a bundle, verdict or
  signature into HowlProject.

## Open items

- Outcome calibration and key lifecycle policy are outside this page's scope.
  Their status is in `docs/readiness.md`.
- Native ingestion and ecosystem replay remain open (the two open rows above).
