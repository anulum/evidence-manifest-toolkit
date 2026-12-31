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

## [0.2.0] - 2026-12-31

### Security

- The development lock moves `pymdown-extensions` from 14.0.1 to 14.1, which repairs four advisories
  on denial of service through crafted Markdown. Only the documentation build uses the package.

### Added

- The README shows the DOI of the archived 0.1.0 release, 10.5281/zenodo.25539421
  for all versions. `CITATION.cff` carries the version, the release date and both
  DOIs, and the documentation check accepts only these two.
- Commit hooks refuse American spelling, faulty Markdown, YAML and TOML, a staged secret and a commit
  subject without the Conventional Commits form. `make text` checks the spelling and the three file
  formats over every tracked file, and `make quality` ends with it.
- `codemeta.json` describes the software in the CodeMeta 2.0 vocabulary. A test holds it to
  `CITATION.cff`, `.zenodo.json` and `repository-domain.json`.
- `MAINTAINERS.md` names the sole maintainer and states a bus factor of one.
- `SECURITY-INSIGHTS.yml` describes the repository in the OpenSSF Security Insights 2.2.0 form.
  A test holds its links to present files and its tools to the workflows that run them.
- The inventory check requires these files, and the licence record of `codemeta.json`.
- Every hosted job first runs `step-security/harden-runner` 2.24.1 in audit mode, which records its
  outgoing connections and blocks none.
- A workflow reviews the dependency changes of every pull request with
  `actions/dependency-review-action` 5.0.1 and fails at an advisory of any severity.
- The lint refuses a function with a cyclomatic complexity above 35 in `src` and `tools` and above 98
  in the tests, the highest values in the source. A test holds both ceilings to these values.
- Hosted CI runs the domain test modules that take less than two minutes each on Python 3.14.11 and
  3.15.3 as well. The package now declares Python 3.13.18 up to 3.15 instead of Python 3.13 alone.
- `make code-rules` holds the source to six Semgrep rules, among them no shell, no `eval` and no
  pickle. It runs with every change.
- `make lock-advisories` asks the OSV database about every package of the three locks, with
  osv-scanner. It runs with every change.
- `make link-check` asks the external links of the documentation. It runs every Monday.
- The README opens with the header of the project, shows the hosted check, the licence and two ways to
  support the work, and closes with the owner's marks. The marks lie in `docs/assets/brand/`.

### Changed

- The three logos stand under `LicenseRef-Owner-Supplied-Emblem` instead of the AGPL, as in the other
  repositories of the group. Copies from earlier releases keep the licence they came with.
- Texts, messages and own names use British spelling. The two commands that prepare the development
  environment take `--artefacts` instead of `--artifacts`. Fields and values of records keep their
  published spelling.
- The installed descriptors of the entry method and of the native launch name the new digests of the
  changed sources. A caller that selects either of them by its digest selects the new one.
- The runtime dependency `pycryptodome` moves from 4.8.0 to 4.8.1, and the signature module accepts only
  this version.
- The package declares `rfc8785==0.1.4` instead of the maintained build `0.1.4+emt.1`, which no package
  index holds. The locks still install the maintained build, and both write the same canonical bytes.
- The runtime and development locks move `rpds-py`, which the schema check uses, from 2026.9.1 to
  2026.12.2.
- The development lock moves `markdown`, which renders the documentation, from 3.11.4 to 3.11.5.
- The development and interpreter locks move `coverage`, which measures the tests, from 7.18.0 to 7.18.1.
- The development lock moves `webcolors`, which jsonschema loads for its colour formats, from 25.10.0
  to 26.12.1.
- The development lock moves `jsonpointer` from 3.12 to 3.13, `python-debian` from 1.1.1 to 1.2.0,
  `zizmor` from 1.33.1 to 1.34.0, the type stubs of jsonschema and PyYAML to their release of
  30 December 2026, and those of Markdown to 29 December.
- The development lock adds conventional-pre-commit 4.5.0, rumdl 0.4.5, taplo 0.9.3, typos 1.53.0
  and yamllint 1.38.0. None is a runtime dependency.
- The readiness check of the environment inputs reads at most 192 MiB instead of 128 MiB, because the
  selected development wheels alone take 125 MiB.
- The development lock moves `chardet` from 7.7.0 to 7.8.0 and `python-discovery` from
  1.9.15 to 1.9.16.
- The downloads of the Makefile repeat a request up to four times within two minutes after a time-out,
  a refused connection or an answer of 408, 429, 500, 502, 503 or 504. A missing file still fails at
  once.
- The coverage role of the preflight reports the data of the last `make test` run instead of
  starting the whole test suite, which could not end within the 120 seconds of a role. It
  refuses missing data and data older than a source, tool or test file.
- `SECURITY.md` names the package operations and the `emt` commands in its scope. It described a
  repository without a package.
- `GOVERNANCE.md` states that the maintainer reviews every change, and `CONTRIBUTING.md` how
  changes reach the public repository.
- The source and documentation checks accept a notice whose end year is any year from 2026 to the
  current one, in UTC.
- `emt verify-self-bound` and `verify_self_bound` accept as evidence of a check only the roles
  of records that the check's computation reads. Another role, and a check identifier outside the
  six, is refused at its own pointer before anything is captured. The guide lists the roles of
  each check.
- `emt verify-self-bound` creates its report file empty before it captures anything and holds it
  until the finished report replaces it in one step. No other writer can take the name in
  between, and a file that another writer put in its place is left unchanged. A file system
  that cannot exchange two names is refused at the start; reports there worked before.
- `REUSE.toml` says why a path has another licence than the repository, and cites the recorded decision of the rights holder for the marks, the emblem and the logos.

### Fixed

- `seal`, the self-bound launch and every reader of a local path refuse a path with a NUL character as
  a storage error. Before, `seal` wrote its output under the part of the name before that character
  and reported success; the other operations named a missing implementation as the reason. A command
  line cannot carry the character, so only programs that call the package were concerned.
- The self-bound launch writes its new records into the directory that verification read. Before, it
  opened the store's path a second time, so a directory or link put there during the launch received
  the records.
- `admit_detached_assertion` refuses with `kind_unresolved` when a policy's pointer steps into a list
  with a superscript digit or with a number of more than 4300 digits. It ended with a `ValueError`
  before.
- `inspect` refuses with `limit_exceeded` when a claim is nested too deeply for the interpreter to
  copy it, `verify` when an envelope is nested too deeply to write its canonical form, and `seal`
  refuses such a field of a signing request at `/signing/statement_fields`. All three ended with a
  `RecursionError` before. Only a caller whose `max_json_depth` admits several hundred levels meets
  this.
- Two logo files no longer name in their metadata the program that wrote them.
- A text that ends with a line feed no longer passes a pattern that ends before it. JSON Schema
  takes `$` as the end of the text, but Python's matcher also accepts it before a last line feed, so
  `seal` admitted a claim's subject digest with one. This also holds for a caller's own schemas,
  wherever a pattern stands outside `const` and `enum`. There `$` is the end of the text also in a
  pattern that begins with Python's `(?m)`, which JSON Schema does not know.
  Such a text in a caller's configuration was already refused; the refusal now names the field
  instead of its reference, and a registry's entry instead of the reference in it. The published
  schemas and their digests are unchanged.
- A self-bound launch counts a record as present when another writer stored the same bytes under
  its digest while the launch ran. It refused before. Other bytes, a link or a pipe there still
  refuse.
- The hosted test jobs ask up to three time servers for the host's clock sample, a minute each. Before,
  one server that stayed silent for two minutes ended the job.
- Each test that launches the toolkit on the host's clock first waits for a usable reply of
  `systemd-timesyncd`, so a reply that the host ignored in between no longer fails it. The
  check at the start of a session also covers the modules that use the self-bound launch.
- The page of evidence-core version 3 shows its lists as lists. Eight followed their
  sentence without a blank line and two inner lists had too little indentation, so the
  site ran 39 points into the text around them.
- The tests that read a record of system calls join a call which the record splits when
  another process reports before the call ends. Such a call counted as missing before.
- The tests give a child process ten minutes before it counts as hung. Two tests check that a
  call ends before its own deadline; that deadline now lies above the limit of the test.
- The tests of the runner's own time limits use 4 to 60 seconds instead of 0.2 to 10.
- The register of coverage exclusions holds the present digest of the source check, which changed
  with the accepted end years.
- Four further guards are registered there, twenty-five in all. The schema check now refuses the
  texts that they were reached with, those with a line feed at the end.
- The tests no longer rely on a software authorisation table that ended on 1 January 2027. Cases
  that compare it with the host's clock would have failed from that day on.
- The cases with an authorisation window of a few seconds declare a clock radius of two seconds
  instead of four. Of the five seconds of uncertainty that the clock profile states, almost
  three now remain for the work between the first sample and the entry. Less than one was
  left before.
- The runner of the checks closes both pipes of a child whose output it refuses, and of a child
  that has not ended when the time for its cleanup is over. They stayed open until the garbage
  collector found them.
- A test that ends a child also closes the pipes of that child. An open one can make a later test
  fail.
- A preflight role with less than two seconds of the shared time left does not start and is
  recorded as not run. Before, it was started and killed, and nothing waited for its end.
- The lint in the preflight accepts the complexity ceiling of the tests. It applied the lower one of
  the source folders to them and refused five functions. Its one command now has this ceiling for all
  folders; `make quality` and the commit hook hold the source folders to theirs.
- The tests that act while a check runs stop the process first. Before, they had one or two seconds
  for it, or had to be faster than the next step, which a busy machine does not always allow.
- `make fetch-environment-inputs` keeps one connection for all artefacts and repeats a request that
  loses it, twice at most and after a wait. Before, it opened a new connection for each of more than a
  hundred artefacts, and a single refused one ended the command.
- The copy of the audit records for a test waits until no other test writes to them.

### Removed

- The repository descriptor and its schema no longer name a validation profile and its
  digests, which belonged to a document that is not published. A descriptor that still
  carries the field is refused.

## [0.1.0] - 2026-12-22

First archived source release. No package is published to a package index, and no
capability is qualified.

### Security

- The CodeQL actions move from 4.39.4 to 4.39.7, which fixes GHSA-r4rr-x8p7-qv2x.
  The workflow sets neither affected input.
- The CodeQL analysis uses the command-line tool 2.27.7 instead of 2.27.1, which fixes
  GHSA-xxjw-29hm-5vc9.
- The development lock moves `filelock` from 4.2.9 to 4.7.0, which fixes its
  open advisories of medium and low severity.
- The provenance guard runs the installed REUSE tool in isolated Python mode, so
  a received repository module cannot replace it.
- Native licence checking receives a complete byte-verified public tree, so
  received Git ignore rules cannot conceal public files.

### Added

- Evidence runtime with a Python API and the `emt` offline commands. The package
  root exports 42 names and seven operations.
- Evidence-core contract version 1 in `docs/contracts/evidence-core-v1.md`, with a
  conformance pack of 118 cases, signed-statement vectors and a runner.
- Evidence-core contract version 2 in `docs/contracts/evidence-core-v2.md`, with
  conformance pack version 2. The package version becomes `0.0.0.dev1`, which
  implements version 2; `0.0.0.dev0`, from commit `da9e904b`, implements version 1.
- Evidence-core contract version 3 in `docs/contracts/evidence-core-v3.md`, with a
  conformance pack of 38 cases. The package version becomes `0.0.0.dev2`, which
  implements version 3. Versions 1 and 2 keep their pages, packs and contract
  tests byte for byte, except one release check of the version 2 contract test
  (erratum R1).
- Operation `admit_detached_assertion`, which admits a detached assertion for a
  stated role, kind and scope, with the types `AdmissionExpectation` and
  `AdmissionDecision`.
- Schemas `signed_statement.v2`, `assertion_policy.v1`, `assertion_grant.v1` and
  `admission_receipt.v1`.
- Module `evidence_manifest_toolkit.offline` with `OfflineStore`,
  `decode_registry`, `decode_policy`, `decode_trust`, `decode_limits`,
  `acquire_document` and `AcquiredDocument`.
- Command `emt verify-self-bound` and module
  `evidence_manifest_toolkit.self_bound`, which build and verify an unsigned V2
  request inside one process.
- Clock verdict over the six checks that an acceptance declares, with recomputed
  whole sources, controller identity, acyclic target, synchronisation and
  uncertainty budget.
- Reason `time_consistency_only` for an unsigned V2 caller whose time is qualified
  only by the consistency of its own NTP records.
- Module `_signer_associations.py` for the signers that a trusted installation
  owns. The published package associates none.
- Optional bounded outcome file with the six workflow roles for the workflow guard.
- `docs/coverage-debt.md` and a registered inventory of every coverage exclusion,
  with a reason and an invariant test for each. Twenty-one guards are registered.
- Local repository validation tooling, described in `docs/validation-tooling.md`.

### Changed

- The package version becomes `0.1.0`. It implements version 3 of the evidence-core
  contract.
- The archive description, the roadmap and the support page describe the runtime
  as present and unqualified.
- The archive metadata titles the record "SC NEUROMORPHIC COMPUTING SYSTEMS
  Evidence Manifest Toolkit".
- A number spelling is admitted only when its exact decimal value equals that of
  the shortest spelling of the same binary64 value. Other spellings are refused
  as `unsupported_canonical_number` at acquisition.
- An unsigned V2 verification returns the fifteen-field report instead of a
  configuration refusal at `/trust`.
- The Clock calculation refuses a sample whose NTP exchange completed after the
  sample.
- The hosted suite runs in sixteen shards that are balanced by recorded durations.
  The `Infrastructure tests` job requires every shard and applies the 100 %
  coverage threshold to the combined data.
- The development lock moves 58 packages to their newest compatible releases and gains
  `ast-serialize`, which mypy requires. The runtime lock moves `rpds-py` from 2026.6.3
  to 2026.9.1.
- The runtime dependency `pycryptodome` moves from 3.24.0 to 4.8.0. The signature module
  accepts this version only.
- The CodeQL analysis uses four threads and 12 GiB of memory.
- The shard plan reads `tools/ci_test_timings_seed.json` when the Actions cache
  holds no duration record.
- The Clock subject conditions run in eight test modules and the native possession
  conditions in four. A test requires each condition to be selected exactly once.
- The prepared test workflow acquires its pinned native fixtures, interpreter
  wheels and strict audit input before it runs the tests.

### Fixed

- `9007199254740993` and `1e-400` are no longer canonicalised as
  `9007199254740992` and `0`, which gave documents with different values one
  content digest.
- The native implementation descriptor lists `offline.py`, so an installed
  self-bound launch accepts the installation.
- Four valid Ed25519 encodings, those with the y coordinates 3 and 4, are decoded as
  RFC 8032 requires. The former signature provider refused them.
- Bounded input reads close their file exactly once when they are cancelled.
- The dependency guard reports a scalar or an array in place of the `tool` and
  `mypy` tables with its policy reason.
- Ignored cache directories no longer use up the time limit of the licence check.
- Two defensive guards are back: the extractor's refusal of a relative pointer and
  the provenance check's skip of private document names.
- The environment-failure tests name the CPython 3.13 coverage wheel and select
  the failing call by its path.
- The licence change tests give the licence checker at least 56 seconds instead of
  four, so a busy machine no longer fails them.
- The test of the audit producer works in its own copy. Before, checks that ran at the
  same time found the audit of the checkout unavailable.
- Two tests that watch system calls have wider time limits, so a busy machine no
  longer fails them.
- The tests of the native installation and of the native rules give their measured
  child process 300 seconds instead of 90.

### Repository hygiene

- The API page describes all 42 public names, and the public pages count seven
  operations and five commands. A test holds the API page to the exported names.
- The prose of the documents, tools and tests uses British spelling.
- New tests reach 302 statements and 112 branches that had none.
- The tests rebuild the maintained `rfc8785` wheel from the upstream wheel in
  `tests/fixtures` and require the same bytes as the vendored wheel.
