# MCAI examination package, received 12 December 2026

Supplied by Tim Zlomke (Moral Clarity AI, LLC) by email on 12 December 2026, for the
configuration sheet. The files themselves are Moral Clarity AI's material and are
**not** stored in this repository. They are kept unmodified in the examiner's private
evidence folder. This record lets anyone holding the package confirm it is the same one.

**Archive:** `Harmonic-V4.1-Andrew-Examination-Evidence.zip`
SHA-256 `edf8ad2511e7b620414598498de693824a89eeb7827c6c257e631d79714a49be`

| File | SHA-256 |
| --- | --- |
| harmonic-v4.1-evaluate-response.openapi.yaml | bab9d4afc4602afa37ceeb045d608121dd7318679f1914e4530339106e9604fa |
| local-outcome-examples.json | b7ccd80d7d2fcab924f7fc12f92f42e4221c30d93ccf9fa890aa0b8b1e961308 |
| harmonic-secure-execution-verifier.js | 0342bec5920bb3c5a9b3b434acdb079a50fc9dd69c571be679d13cafdc70c276 |
| receipt-verification.md | 75971dd957bc8b289cca778c6434aa12482fb6ec096a75c84930f03db5b40e3d |
| SHA256SUMS | 4c88020b3698a2c486e64123c3b40c30f7b929f0e0fbcc67c6db6b5fd2f1688f |

The schema hash was checked independently by the examiner and matches the value MCAI
gave in writing. The package's own SHA256SUMS covers the schema file only.

**Contents, as described by MCAI:** the published OpenAPI response contract for
POST /api/evaluate (runtime 4.1.0); synthetic local outcome examples (no sandbox
traffic); a Node.js receiver verifier (Ed25519); and notes on deployment, receipt
issuance and verification.

**Use in this repository:** the receiver's receipt verification is the examiner's own
Python implementation of the documented method. No MCAI code is copied here.
