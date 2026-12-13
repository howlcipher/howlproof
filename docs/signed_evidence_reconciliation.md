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
| Roadmap M1: "evidence bundles with an integrity index" | shipped and verified | `README.md:221-223` (`inspect` recomputes every hash). `tests/test_contracts.py:271` (`test_a_sealed_bundle_detects_tampering`) and `tests/test_cli.py:232` (`test_inspect_refuses_a_tampered_bundle`) show that editing `result.md` without updating the recorded index makes the bundle fail to load with an integrity mismatch. Neither test needs `ssh-keygen`. Scope: the index is unkeyed. An edit that also rewrites the index is not caught by the index alone, and `tests/test_attestation.py:71` shows a forger can do that. That is why signing exists. |
| Roadmap M3: "A signed evidence bundle, so a verdict can be trusted after it leaves the machine that produced it." (the signing mechanism) | shipped, scoped | `src/howlproof/attestation.py:56` (`sign`), `:86` (`verify`); commit `3adb6f4`. Tests: see the readiness row below. Scope: the signature covers the manifest only, and it authenticates the signer, not the producer of the bundle (`README.md:546-548`). `README.md:563-566` says a valid signature does not establish that an old run matches today's target, detector accuracy, or permission to promote. |
| Same roadmap line (consumer trust in practice) | unverified adoption | `README.md:568` ("Key issuance, revocation and allowed-signers maintenance belong to the consumer."); `docs/readiness.md:33` ("Key provisioning, rotation and revocation procedures remain consumer-owned"). Search: `grep -rniI -e allowed.signers -e "--signature" -e "--identity" -e attest src tests docs scripts .github` finds the implementation, its tests and docs, and nothing in `.github` or `scripts` that runs `verify-attestation` or signed ingestion. This repository records no consumer that does. |
| Roadmap M3: "Today the integrity index proves a bundle has not been edited in place; it does not prove who produced it." | superseded | Only the roadmap's description of what authentication is available is historical. The index alone still cannot identify who produced a bundle, because it can be rebuilt (`tests/test_attestation.py:71`). Commit `3adb6f4` (2026-10-20) added signer authentication under consumer-owned policy: `src/howlproof/attestation.py:86-107` (`verify` requires a non-empty identity and an allowed-signers file) and `README.md:546-548` (a signature lets a consumer authenticate who signed that exact manifest). That binds a signer identity to the manifest. It does not establish who produced the bundle, because a signer can sign a bundle that someone else produced. The sentence first appears in the initial release (`c0a8a4b`, 2026-09-11). `ROADMAP.md` was last edited on 2026-10-19 (`b3b9c94`), so the sentence was never updated after signing landed. |
| Roadmap M3: "Native ingestion, if and only if operational use shows the file contracts are insufficient." | open | `docs/ecosystem.md:44-53` ("Why the integrations are files"; the HowlPlane control plane is frozen); `README.md:361-363` (file contracts, not native API integrations). The roadmap makes this conditional. The repository shows no operational evidence that the file contracts are insufficient. |
| Roadmap M3: "Cross-artifact regression: replaying every `VERIFIED_FIXED` reproduction across the ecosystem on a schedule" | open | `docs/readiness.md:34` (priority 3, "Replay ecosystem regressions", not marked complete). `.github/workflows/contracts.yml:6-7` has a weekly schedule, and its scheduled job (`:11-25`) runs `scripts/check_ecosystem_contracts.py`, which compares three vendored schema files with upstream (`scripts/check_ecosystem_contracts.py:9-11`). Search: `grep -rni -e replay -e VERIFIED_FIXED .github scripts` finds nothing, so no scheduled replay of fixed findings exists in the CI or scripts. |
| Current state (not an archived line): scoped bundles can be signed, and verification returns the authenticated scope. Roadmap heading: "Evidence that travels" | shipped, scoped | Commit `8c60037` adds optional pre-seal scope binding (`--scope-file`). Signing is a separate step afterward. `src/howlproof/attestation.py:120-122` returns `scope_sha256` and `scope` after verification. `tests/test_scope.py:65` (`test_cli_evaluate_with_scope_file_and_attestation`) evaluates with a scope file, then signs the bundle (`:107`) and checks the authenticated `scope_sha256` and `scope` (`:109-111`). Scope: only bundles evaluated with a scope file (the CLI `--scope-file` option or the `scope_file` argument of `evaluate()`, `src/howlproof/engine.py:60`) carry scope; unscoped bundles omit it (`README.md:539-541`, `tests/test_scope.py:114`). |
| Current state (not an archived line): signed ingestion into Plane | shipped, scoped | `src/howlproof/cli.py:335-351` (`--signature`, `--allowed-signers` and `--identity` are required together, and the manifest hash is rechecked before ingestion). `tests/test_attestation.py:133` (`test_signed_ingestion_refuses_unknown_identity_before_plane`) covers the refusal path. Search: `grep -n -e signature -e allowed -e identity tests/test_plane_bridge.py tests/test_cli.py` finds nothing, so no test covers a successful signed ingestion (listed under Open items). |
| Readiness: "Detached SSH manifest signatures and explicit allowed-signers policy reject changed evidence, reindexed forgeries and unknown identities." | shipped and verified | `tests/test_attestation.py:36` (`test_sign_verify_and_identity_rejection`), `:48` (`test_tampered_signature_is_rejected`), `:56` (`test_tampered_evidence_is_rejected_even_with_valid_signature`), `:71` (`test_reindexed_forgery_is_not_authenticated`). These tests need `ssh-keygen` and skip without it (`tests/test_attestation.py:17-18`). With it installed they ran and passed (see "Tests run"). `docs/readiness.md:33` rates this item "Partially complete" because key provisioning, rotation and revocation are consumer-owned. |
| Archived roadmap source: "# Roadmap" in `ROADMAP.md` at the repository root | superseded | Commit `4a4c2bb` deleted `ROADMAP.md` (69 lines removed). `.howlproject:1` now holds `howlproof`. `.github/workflows/ci.yml:20-24` fails the build unless `.howlproject` holds `howlproof` and `ROADMAP.md` is absent. |

Row count by status: shipped and verified 2; shipped, scoped 3; unverified
adoption 1; superseded 2; open 2.

## Tests run

On 2026-12-13, with `ssh-keygen` installed, on a tree whose code and tests match
`504f39d`:

- `tests/test_attestation.py`: 7 passed.
- `tests/test_scope.py`: 28 passed (the count includes parametrized cases).
- `tests/test_contracts.py::test_a_sealed_bundle_detects_tampering` and
  `tests/test_cli.py::test_inspect_refuses_a_tampered_bundle`: 2 passed.

None were skipped or failed. The full suite was not run for this page.

## Conflicts with the archived roadmap

- The archived sentence that the integrity index "does not prove who produced it"
  is still true of the index alone. What is out of date is the roadmap's
  implication that no authentication exists: commit `3adb6f4` added signer
  authentication. That authenticates who signed the manifest under the
  consumer's policy, not who produced the bundle. The archived text should be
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
  `grep -rni howlproject .` (excluding `.git`) matches text, not file names. Its
  hits are references to the marker, which contains `howlproof`: the README
  bullet (`README.md:488`) and a CI check (`.github/workflows/ci.yml:22`). It also
  hits a change log line, this page, and `tests/test_scope.py`, whose scope
  fixtures use the schema name `howlproject.proof_scope/v1` (`:72`, `:333`) and
  the project value `howlproject` (`:336`). `src` has no match. The scope file is caller-owned JSON, so
  HowlProject can bind its scope into a bundle, and HowlProof stores and signs
  the bundle. The search found no code that copies a bundle, verdict or
  signature into HowlProject.

## Open items

- Outcome calibration and key lifecycle policy are outside this page's scope.
  Their status is in `docs/readiness.md`.
- Native ingestion and ecosystem replay remain open (the two open rows above).
- Add a test of successful signed ingestion into Plane. Only the refusal path is tested today.
