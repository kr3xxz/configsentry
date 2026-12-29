# Bundled schemas (test data)

These files are used only by the test suite, so that output validation works offline.

| File | What it is | Source | Retrieved | SHA-256 |
|------|------------|--------|-----------|---------|
| `sarif-schema-2.1.0.json` | The official JSON Schema of SARIF 2.1.0 (OASIS Standard, Errata 01), unmodified | <https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json> | 2026-12-02 | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` |

Notes:

- The schema is a JSON Schema draft-04 document without external `$ref` targets, so validating
  against it needs no network.
- It is a specification artefact published by OASIS Open, which holds the copyright. It is kept here
  byte for byte as published; `tests/test_output_sarif.py` checks the hash above. It is not part of
  the installed package and nothing at scan time reads it.
- It was downloaded once while the project was built (decision D-034 in `DECISIONS.md`).
