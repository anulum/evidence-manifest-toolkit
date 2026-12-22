<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
-->

# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-22

The first archived source release: the evidence runtime with its Python API and
offline commands, the evidence core contracts to version 3 with their vectors,
and the repository validation tooling. No package is published to a package
index, and no capability is qualified.

The package version becomes `0.1.0`. It implements version 3 of the evidence core
contract, as `0.0.0.dev2` does. The archive description, the roadmap and the
support page now describe the runtime as present and unqualified; they had still
called it planned.

The archive metadata titles the record "SC NEUROMORPHIC COMPUTING
SYSTEMS Evidence Manifest Toolkit", so it names the group the repository
belongs to; only the title changes.

The environment-failure tests no longer depend on the state of the checkout.
The missing-tool fixture names the CPython 3.13 coverage wheel; it had taken the
first of two wheels in directory order. The test of an unreadable owned entry
selects the failing call by its path; it had used the call's ordinal, which differs
between the first run after a checkout, which writes the bytecode cache, and every
later run.

The source provenance check no longer carries a second, unreachable skip
of `docs/internal/` names that was excluded from coverage: the
owned-tree walk never enters that directory and reports it when it is
not one, and the existing test of private documentation covers that
exclusion.

The development lock moves filelock from 4.2.9 to 4.3.0, the release
that fixes the open filelock security advisories Dependabot reports
(medium and low; filelock is a development tool dependency). Only
filelock moves. The record is the one SPIKE-LOG's provenance generator
derives from the same wheel, and the 4.2.9 records of both receipts were
identical: `official_metadata_sha256` binds the raw PyPI response for
filelock 4.3.0, which SPIKE-LOG retains byte for byte in
`vendor/provenance-inputs/registry/filelock.json`. The lock, receipt and
installed-graph bindings follow.

The hosted suite now runs in sixteen duration-balanced shards instead of one
job that outgrew its 20-minute bound. A plan job assigns every test module to
exactly one shard, longest first by the durations recorded on main, and checks
the workflow matrix against the planned count; each shard records its executed
modules and their durations; the `Infrastructure tests` job requires every shard
to have run its plan, combines the coverage data and applies the 100% threshold
once. The workflow policy admits the new jobs and the pinned cache and artifact
actions.

No sharded run on main had completed, so the plan never had a duration record. In
the run of 2026-12-20 nine of the ten shards passed and one exceeded its 20-minute
bound in both attempts, because `tests/domain/test_clock_subject_sources.py`, a
single test of all 521 whole Clock subject conditions, needs more than that alone.
The conditions now run in eight modules, that module and `_part_1` to `_part_7`,
each taking every eighth condition through the same assertion; a test requires the
modules to select every condition exactly once. Without a duration record in the
Actions cache, the plan now reads the committed snapshot
`tools/ci_test_timings_seed.json`. The suite needs more than nine hours of test
time, so it now runs in sixteen shards; a test keeps every projected shard within
the job's time limit.

The run of 2026-12-21 completed all sixteen shards, but two of them needed more
than eighteen of their twenty minutes, because the first snapshot mixed hosted and
local measurements. The snapshot now holds the hosted durations of that run for
every module. `tests/domain/test_native_possession_sources.py`, which alone filled
one of the two shards, now runs its 78 conditions in four modules, that module and
`_part_1` to `_part_3`; a test requires them to select every condition exactly once.

That run was also the first that combined the coverage of all shards. It measured
96.96 %: 302 statements and 112 branches had no test. New tests reach them through
the commands and documented operations, with faults that a real host can produce: a
failing or held kernel call, a directory that another process replaces, an object
that grows while it is read, a C library without `renameat2`, a 32-bit personality,
a changed installed resource, a missing or damaged signature provider, and callers,
receipts and snapshots that contradict each other.

Eighteen guards that no input reaches, because an earlier check already
guarantees what they check, now carry an exclusion marker. `docs/coverage-debt.md`
lists each with its reason and the test that proves it, and a test refuses any
other marker and any marked function that changed since.

The signers that a trusted installation owns now have their own module,
`_signer_associations.py`. The published package still associates none and refuses
every signed command before it signs. An installation that owns a signer supplies
it there and thereby becomes another implementation with its own descriptor. A
test completes the signed command this way with the public RFC 8032 test key, and
shows that a descriptor that differs signs nothing.

The tests now rebuild the maintained `rfc8785` wheel from the unchanged upstream
wheel, which `tests/fixtures` holds under its Apache-2.0 licence, and require the
same bytes as the vendored wheel. The builder's marked lines change its digest, so
its recorded digests follow; the wheel it builds is unchanged.

Canonical JSON identity is now injective on numeric values. A number
spelling is admitted only when its exact decimal value equals that of
the shortest spelling which reads back as the same binary64 value.
Before, `9007199254740993` was canonicalised as `9007199254740992` and
`1e-400` as `0`, so documents with different values shared one content
digest. Such spellings are now refused as
`unsupported_canonical_number` at acquisition, before any consumer
compares values, and the refusal no longer depends on the caller's
decimal context. Exact spellings are unchanged, including every
published RFC 8785 number vector, and canonical output is itself
admitted with the same bytes. The native implementation descriptor
lists the module's new length and digest.

This is evidence-core contract version 2. Version 1 is frozen, and its
page, conformance packs and contract test keep their recorded bytes.
The new page `docs/contracts/evidence-core-v2.md` states the rule, the
examples E10 and E11, the change from version 1 and the consumers it
affects: SPIKE-LOG, SPIKE-FORMAT-BRIDGE, configuration documents read
by `decode_limits` and the other decoders, native launch sources, and
the schema-only readers. Conformance pack version 2
(`conformance/evidence-core/v2/vectors.json`) keeps version 1's
reference group, adds E10 and E11, and adds a number exactness group
on both sides of 2^53. The package version becomes `0.0.0.dev1`, which
implements version 2; `0.0.0.dev0`, from commit `da9e904b`, implements
version 1 and stays the release for consumers pinned to it. A native
launch size of `9007199254740993` is now refused at acquisition, and
`9007199254740994` is still read exactly.

Evidence-core contract version 3 adds scoped admission of detached
assertions. A signature proves which key signed which bytes; it grants
no authority. The new operation `admit_detached_assertion` decides
whether a detached assertion is admitted under a policy snapshot that
the caller selects by digest, for a role, a (schema, kind) pair and an
exact scope that the caller states as an `AdmissionExpectation`. Its
`AdmissionDecision` names every complete grant row that admits the
assertion, sorted by row digest, or the code of the first of thirteen
stages that leaves no row. Trusted time comes from the caller's
qualified clock, or in historical mode from a countersigned admission
receipt; it is never the claimed signing time. Version 3 admits the
software trust class only, and delegated and unsigned callers are
refused. Four schemas are added: `signed_statement.v2`,
`assertion_policy.v1`, `assertion_grant.v1` and
`admission_receipt.v1`. The page `docs/contracts/evidence-core-v3.md`
states the rule, and conformance pack version 3
(`conformance/evidence-core/v3/vectors.json`, 38 cases) exercises
every refusal code and admission. Versions 1 and 2 stay frozen: their
pages, packs and contract tests keep their recorded bytes, except one
release check of the version 2 contract test (erratum R1). That check
required the live package version to be `0.0.0.dev1`, which no later
release can satisfy; it now checks the historical statement, and
restoring the frozen line gives back the frozen bytes. The
package root now exports 42 names and seven operations. The native
implementation descriptor lists the new module and the four schemas
and the new length and digest of the package root. The package
version becomes `0.0.0.dev2`, which implements version 3;
`0.0.0.dev1` still implements version 2.

The module `evidence_manifest_toolkit.offline` also exports
`decode_limits`, the decoder of the six operation bounds from an acquired
configuration document, as the identical object, and the native
implementation descriptor lists the module's new digest.

The native implementation descriptor now lists `offline.py`. The
module was added without its row, so an installed self-bound launch,
which matches the installed package against the descriptor, refused
the installation. A new test holds the descriptor to the package's
actual Python and JSON files, with their lengths and digests, and needs
no native environment.

The module `evidence_manifest_toolkit.offline` makes public, unchanged,
the objects the Toolkit itself uses to read local evidence: the
`OfflineStore` resolver over a flat digest-named directory, the
`decode_registry`, `decode_policy` and `decode_trust` configuration
decoders, and `acquire_document` with its `AcquiredDocument` result.
A consumer imports them from this module instead of from a private one.
Each name is the identical private object, and a surface test pins the
six names and that identity. The package root keeps its 39 names and
its six pure operations. The Python API documentation describes the
module.

`emt verify-self-bound` is the command a launcher starts as the child
that is verified. It takes the declaration, the content and the
configurations, the object store, a fresh `--request` directory and a
fresh `--report` file. It exits as `verify` does, and a taken report
name refuses before anything is captured. The function is public as the
module `evidence_manifest_toolkit.self_bound` (`verify_self_bound`,
`SelfBoundRequest`), whose own surface is pinned. The package root keeps
its 39 names and its six pure operations. The CLI documentation
describes the declaration field by field, with the evidence roles, the
capture order and what is written. The Python API documentation states
that this route reads the host and writes files. The test of the
reasons table now stops at the next heading of any level.

A self-bound launch builds a whole unsigned V2 request inside the
process that verifies it, since a request binds the process that built
it and refuses in any other. `verify_self_bound` reads the launcher's
declaration (`evidence_manifest_toolkit.self_bound_declaration.v1`:
the policy's rules and claims, and every number, rule reference and
check result an `unsigned_declared` caller states about its Clock). It
then captures this process's identity with the native entry method, a
fresh acceptance from an NTP reply taken before its samples, the first
sample, and the later reply and samples, builds every record from them,
and verifies in the same process. A declared check names its evidence
by a store reference or by one of twelve closed roles, the records
stored before the acceptance body. Nothing is written until verification
returns. Then the new records are linked into the store under their
digests, never replacing a file, and a fresh request directory receives
`policy.json` and `trust.json`, as `emt verify` takes them, and
`request.json`, which states that the acceptance holds for this boot
only. Replaying the request from another process refuses. The NTP reply
comes from one fixed `/usr/bin/busctl` call with standard input from
/dev/null, an environment of `LC_ALL=C` alone, a 10 s bound and a real
4096-byte output bound. The static security gate admits its subprocess
import and that one call at their exact lines, while the module matches
its reviewed digest.

An unsigned V2 caller's evaluation time can now be qualified without
authority, by the consistency of its own NTP records. For an
`unsigned_declared` acceptance that names no issuer, the class's
authority and time holds when synchronization and the uncertainty
budget both hold as recomputed; other classes keep it unavailable. With
all six checks holding, the verdict is accepted, the report drops the
evaluation-time refusal and states instead, as `time_consistency_only`,
that the time is qualified only by that consistency, with no authority
and no server identity shown. That reason, like `historical_only` and
`domain_verifier_required`, is stated after common eligibility is
decided, so the common mode is eligible and `verify` exits 0, while
authenticity stays unsigned and current eligibility refused. The CLI
documentation lists the three reasons that do not refuse.

The Clock verdict now reads synchronization and the uncertainty budget
from the Clock calculation. Synchronization and mapping holds once that
calculation completes, since it already refuses every inconsistent
exchange, sample claim and window; the server's identity is not
captured, so it shows that the recorded exchange is consistent, not whom
it was with. The uncertainty budget holds when the drift record's rate
is at least RFC 5905's 15/1000000, when every sample's declared holdover
covers its age since its NTP exchange plus its post-exchange adjustment
at that rate, and when the whole interval lies within the profile's
maximum uncertainty around the evaluation origin. A declared pass that
does not hold is refused at its check. The calculation now also refuses
a sample whose NTP exchange completed after the sample. The class's
authority and time still has no rule, so no verdict is accepted yet and
report bytes are unchanged.

A verification with a bound Clock subject now computes a Clock verdict
over the six checks its acceptance declares. The three relational checks
(whole sources, controller identity, acyclic whole target) are
recomputed, and a declared pass that the evidence contradicts is refused
at that check; a declared fail or unavailable is kept, and a repeated
check or evidence reference is an invalid acceptance. The other three
checks have no rule yet and stay unavailable, so no verdict is accepted
and every report keeps the evaluation-time qualification reason; the
report drops it only for an accepted verdict.

An unsigned V2 verification now returns the original fifteen-field
report instead of a configuration refusal at /trust. The report is
composed without any authority state: authenticity is unsigned, the
domain verdict is not evaluated and current eligibility is always
refused. While no accepted Clock verdict exists, it keeps the
evaluation-time qualification reason and its common result is refused;
the command publishes it and exits 2. Software and delegated V2 callers
are still refused at /trust, and legacy reports are byte for byte
unchanged.

The conformance vectors gain their signed-statement part: real envelopes
from the repository's verification fixture, changed copies of them, and
the two published test-vector public keys. Its cases cover key identity,
the scope digest with claim ids in UTF-16 order, envelope parsing and its
refusals, the domain-prefixed message and Ed25519 verification. No
private key is part of the pack.

The evidence core conformance vectors, version 1, are one language-neutral
JSON pack of 118 cases: the admission order the contract states and the
reference cases for canonical bytes and both byte-reference bases. Each
case is bytes, limits and the expected result, and the pack states its own
case semantics, so another implementation can run it. A runner checks the
pack's digest and its sources and runs every case through the public
operations.

The evidence core contract, version 1, states the canonical form, byte
identity, the evidence-manifest schema and the legacy signed-statement
profile as the source implements them. A contract test binds every value
the page states to its source. The page is a specification only; it
changes no inventory and claims no capability.

The workflow guard accepts an optional bounded local six-role outcome file.
Passing requires both the complete static graph and six successful outcomes;
adverse states emit the existing refusal report. Other guards retain their
existing invocation contracts.

Bounded input reads retain one descriptor owner through cancellation, preserving
the interruption result while closing the file exactly once.

The dependency guard reports parsed TOML container drift with its authored
policy reason, including scalar and array values for `tool` and `mypy`.

The prepared test workflow acquires its pinned native fixtures, original
interpreter wheels and real strict audit input before invoking tests.

The provenance guard runs the installed REUSE tool in isolated Python mode,
so a received repository module cannot replace or execute as that producer.


Native licence checking now receives a complete byte-verified public tree, so
ignored cache discovery cannot consume the licence deadline and received Git
ignore rules cannot conceal public files. Global licences, sidecars, nested
policies, native findings and the existing time limit remain enforced.
