<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
EVIDENCE-MANIFEST-TOOLKIT — evidence core contract, version 3
-->
# Evidence core contract, version 3

Version 3 is [version 2](evidence-core-v2.md) with one added section: scoped admission of detached assertions. The
canonical form, byte identity, the evidence-manifest schema and the legacy signed-statement profile are version 2's,
unchanged. Versions 1 and 2 stay frozen with their own pages, conformance packs and contract tests.

The contract test `tests/test_evidence_core_contract_v3.py` binds this page to the source, and the conformance pack
`conformance/evidence-core/v3/vectors.json` exercises section 5.

## What this page is not

- **It is a specification, not a capability claim.** The repository stays at `local_scaffold` with `architecture_only`
  maturity.
- **Being written here does not freeze the contract.** A freeze also needs the review record and the conformance
  vectors named in [Freeze](#freeze), and it is recorded outside this repository.
- **It does not give any domain a verdict.** EMT decides admission under a policy; what an admitted assertion means
  stays with its domain owner.
- **It does not qualify a clock, a root or a policy.** The caller selects and qualifies them independently.

## Sections 1 to 4

Sections 1 to 4 of version 2 apply unchanged: canonical form, including the number rule; byte identity;
evidence-manifest schema, version 1; signed statements, legacy profile.

## 5. Scoped admission of detached assertions

A signature proves which key signed which bytes. It grants no authority. Version 3 adds one rule for deciding whether
a detached assertion is admitted, and the operation `admit_detached_assertion` implements it.

### 5.1 The carrier

A detached assertion is an envelope with exactly two members:

- `statement`, valid against `evidence_manifest_toolkit.signed_statement.v2`;
- `signature`, 64 raw Ed25519 bytes in canonical unpadded base64url.

**The statement.** It holds the fields of `signed_statement.v1`, with `signature_context` fixed to
`group_statement`, plus two more:

- `assertion_kind`: the kind of record within its content schema;
- `assertion_scope`: an object of axis names to string values.

**The scope digest.** `scope_digest` is `sha256:` followed by the SHA-256 of the RFC 8785 serialisation of
`{content_digest, claim_ids (sorted), assertion_kind, assertion_scope}`.

**The signed message.** It is `GOTM-EMT-SIGNED-STATEMENT-V2`, one line feed, and the RFC 8785 serialisation of the
whole statement. A version 1 message never verifies as version 2.

**The schemas.** Version 3 adds four schema files. Each is named by its path, its `$id` and the SHA-256 of its
bytes:

| Source file | `$id` | SHA-256 of the file |
|---|---|---|
| `src/evidence_manifest_toolkit/_schemas/signed_statement_v2.json` | `urn:gotm:schema:evidence_manifest_toolkit.signed_statement.v2` | `1a54ae6055d27124fd5e2061872962567a2c8cf9d37b34ab0cb41e9c59c8f608` |
| `src/evidence_manifest_toolkit/_schemas/assertion_policy.json` | `urn:gotm:schema:evidence_manifest_toolkit.assertion_policy.v1` | `e8fdfd09d660035b01e28c3dc8b93f9124d41d8285f002bc693cf65faacbdef2` |
| `src/evidence_manifest_toolkit/_schemas/assertion_grant.json` | `urn:gotm:schema:evidence_manifest_toolkit.assertion_grant.v1` | `7f21f01aeb3ee2b85ff56e785780af2a81f6f995984e4bc91d23a0fddec39ed7` |
| `src/evidence_manifest_toolkit/_schemas/admission_receipt.json` | `urn:gotm:schema:evidence_manifest_toolkit.admission_receipt.v1` | `6f3469831826c25d7762ad5c4951dbdf5d66190964c67630192fef074f74b5fc` |

### 5.2 The policy snapshot

The caller selects one snapshot, `evidence_manifest_toolkit.assertion_policy.v1`, independently of the assertion, by
the SHA-256 of its exact bytes. The snapshot holds:

- **Its trust class.**
- **The public keys it knows**, each under its key identity.
- **Assertion profiles.** For each content schema identifier, a JSON Pointer to the content's kind and to its stable
  principal, the closed set of scope axes, and the axes required.
- **Grant rows** (`evidence_manifest_toolkit.assertion_grant.v1`). Each row has:
    - a row identity, a principal and a key identity;
    - an opaque role;
    - its permitted (schema identifier, kind) pairs and permitted purposes;
    - its scope selectors;
    - a half-open validity `[valid_from, valid_until)`.
- **Revoked keys and revoked rows.**
- **The principals that may countersign an admission receipt**, each with its key and validity.

A row is identified by the SHA-256 of its RFC 8785 serialisation. Duplicate row identities make the snapshot invalid.

**Purposes.** A statement names one purpose, and a row lists the purposes it permits. The purposes are `evidence`,
`deployment` and `human_review`.

### 5.3 The decision

The caller also states, independently of the assertion, what it expects: a role, a (schema identifier, kind) pair and
an exact scope. It passes them as an `AdmissionExpectation`. The expectation fields are, in order: `role`,
`schema_id`, `kind`, `scope`.

The operation checks its bounds before any stage runs. An invalid bound raises `ConfigurationError`, as in every other
operation of the package.

The candidate rows of the snapshot then pass these stages in order, and a refusal names the first stage that leaves
nothing:

| Stage | Check | Refusal |
|---|---|---|
| 0 | a snapshot is selected, its bytes have the selected digest, and it is well formed | `policy_missing`, `policy_invalid` |
| 1 | the caller's trust class is one version 3 supports, and equals the snapshot's | `unsupported_trust_class`, `wrong_trust_class` |
| 2 | the content is the signed content; its kind and principal are extracted; the signed kind equals the content's kind; the scope axes are known and complete | `kind_unresolved`, `scope_axis_unknown`, `scope_axis_missing` |
| 3 | the statement is well formed, its scope digest matches, and the signature verifies over the version 2 message | `invalid_signature` |
| 4 | rows naming the signer key | `unknown_key` |
| 5 | the signer key is not revoked; then rows that are not revoked | `revoked_key`, `revoked_row` |
| 6 | the row principal equals the content's principal | `principal_mismatch` |
| 7 | the statement's (schema, kind) is the expected pair; the row's role is the expected role and the row permits that pair | `role_kind_mismatch` |
| 8 | the row permits the statement's purpose | `purpose_mismatch` |
| 9 | the declared scope is the expected scope, and every row selector equals it | `scope_mismatch` |
| 10 | a trusted time exists (section 5.4) | `trusted_time_unavailable`, `trusted_time_conflict`, `receipt_recursion` |
| 11 | the trusted time and the claimed signing time are inside the row's validity | `outside_validity` |
| 12 | at least one row remains: admit, and name every remaining row | (none) |

**The revocation codes.** `revoked_key` applies when the signer key is revoked. `revoked_row` applies
when the key is not revoked and every row naming it is.

**Several complete rows.** When several complete rows remain, each authorises the same assertion on its own. The
decision names all of them, sorted by row digest. Nothing else creates authority:

- no file order;
- no sort winner;
- no union of partial rows;
- no implicit precedence.

### 5.4 Trusted time

The trusted time is never the claimed signing time.

- **Current mode** takes it from the caller's qualified clock.

- **Historical mode** takes it from an `evidence_manifest_toolkit.admission_receipt.v1` that a policy-named principal
  countersigned. The receipt binds:
    - the digest of the exact envelope;
    - the signer key and the principal;
    - the snapshot digest;
    - the complete sorted set of eligible row digests;
    - the countersigner, its key, and the trusted time.

    Its message is `GOTM-EMT-ADMISSION-RECEIPT-V1`, one line feed, and the RFC 8785 serialisation of the receipt.

**Receipt refusals.**

- A receipt for another assertion, key, principal or snapshot refuses, and so does one that binds another row set.
- The countersigner's own authority is decided by the qualified clock, never by another receipt: it must be named
  with that key, unrevoked and valid at the clock time.
- A receipt that would certify its own principal, or a receipt about a receipt, refuses with `receipt_recursion`.
- A receipt time later than the qualified clock refuses with `trusted_time_conflict`.

**Historical and current admission are separate decisions.** A historical admission does not establish current
eligibility.

### 5.5 Trust classes

- Version 3 admits the software class only.
- A delegated or unsigned caller refuses with `unsupported_trust_class` and never routes through the software class.

### 5.6 The decision record

The operation returns an `AdmissionDecision`. The decision fields are, in order: `outcome`, `code`, `pointer`,
`detail`, `eligible_row_digests`, `policy_digest`, `key_id`, `time_source`, `trusted_time`, `stage_counts`.

The decision reports:

- the outcome, and the refusal code, pointer and reason when it refuses;
- every eligible row digest;
- the snapshot digest and the signer key identity;
- the source and value of the trusted time;
- the candidate count after each stage that ran.

It has no domain verdict.

## What changed from version 2

- **Added:** section 5, the operation `admit_detached_assertion`, and the schemas `signed_statement.v2`,
  `assertion_policy.v1`, `assertion_grant.v1` and `admission_receipt.v1`.
- **Unchanged:** sections 1 to 4 and every version 1 and version 2 artefact, except one release check of the
  version 2 contract test (erratum R1). That check required the live package version to be `0.0.0.dev1`, which no
  later release can satisfy; it now checks the historical statement, and restoring the frozen line gives back the
  frozen bytes.

**Releases.** Package `0.0.0.dev2` implements version 3; `0.0.0.dev1` implements version 2, and `0.0.0.dev0` version 1.

**Consumers.** The first consumer is SCPN Quantum's observer records, whose record and domain policy that project
owns. Consumers of versions 1 and 2 are unaffected.

## Change procedure

- **Versioning.** This contract changes only by a new version, never by editing a version in place. A new version
  states what changed, which consumers it affects, and the evidence for it.
- **Compatibility.** A consumer pinned to an earlier version keeps that version's rules.

## Freeze

Version 3 counts as frozen only when four things exist together:

- this page, at a recorded digest;
- the conformance vector pack for version 3;
- a passing run of that pack against this repository;
- a review record from the group's review seat.

The freeze record that names all four is kept with the group's coordination records, outside this repository.
