# Vendored ecosystem schemas

The `review-finding`, `evidence-entry` and `verification-plan` schemas are verbatim
copies from `howlcipher/howlplane` at reviewed revision
`4aaab9b2b282e2d89e10b789a5b2644f73ea2ebf` (`v0.2.0`). `tests/test_handoff.py`
validates the rendered findings, evidence entries and verification plan against
these schemas.

`howl.claim_bundle.v1.schema.json` is vendored from `howlcipher/howldream`
(`howl.claim_bundle/v1` envelope). `tests/test_claim_bundle_schema.py` validates
evaluated research claim bundles against it.

The evidence-entry action enum has expanded under v1. A stable schema identifier
therefore does not establish identical contents. The drift checker compares parsed
JSON, including additive changes, while ignoring formatting. A drift alert means
review is needed; it does not alone establish incompatibility.

```bash
python scripts/check_ecosystem_contracts.py --plane-root ../howlplane
```

The contract workflow runs pinned integration on pushes and pull requests and
checks upstream main weekly or on manual dispatch. After reviewing a change,
copy the three schema files from Plane, update this revision and the workflow pin,
and run the handoff and real CLI integration tests. Never regenerate schemas
from Proof's own emitted documents.
