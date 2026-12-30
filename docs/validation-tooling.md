<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
-->

# Validation tooling

Public guard commands are documented in `VALIDATION.md` in the source root. Each leaf emits the exact seven-field local diagnostic report. Inventory has separate generation and verification operations; preflight never generates or recursively invokes itself. The process API accepts explicitly trusted argument lists and qualifies only orchestration when tested with finite child programs.

`make quality` and the native documentation role enforce the full Ruff `D`
rules with the NumPy convention over `src`, `tools` and `tests`. The same three
directories are enrolled in Make, pre-commit and configured preflight lint,
format, strict typing and native documentation commands. `make test` defaults to serial execution
(`TEST_WORKERS=0`) at niceness 10. A caller with allocated resources may set
`TEST_WORKERS` explicitly. The coverage role of the local preflight does not run
the suite. It reports the combined data of the last `make test` or
`make test-coverage` run and refuses missing data and data older than any
source, tool or test file, so `make test` comes first. Full-suite runs remain
separate from focused local checks.
The full test role requires 100% statement and branch coverage for both tooling
and `evidence_manifest_toolkit`. [Coverage debt](coverage-debt.md) lists the few
guards that no input reaches, each with its reason and test. The prepared SAST
command includes runtime and tooling sources. Command configuration alone does not
establish a passing run.

`make quality` ends with `make text`. It runs four hooks of the commit
configuration over every tracked file: `typos` for British spelling, `rumdl`
for Markdown, `yamllint` for YAML and `taplo` for the layout of TOML. Their
settings are in `pyproject.toml`, `.yamllint.yaml` and `.taplo.toml`. Names
that other programs or published records define keep their spelling; the
settings list each of them. The pages of versions 1 and 2 of the evidence core
contract are not checked as Markdown, because their bytes are fixed.

`run_process` terminates and reaps only descendants that stay in the child's
original process group. Trusted commands must preserve that membership.
Session-escaping descendants require separate caller-owned cleanup. The Linux
subreaper flag remains enabled on the calling process after the operation;
unrelated children are outside the runner's wait and signal scope. See the
threat model for this execution boundary.

The native documentation configuration excludes private working documents and
assets from the generated site and search index. The documentation guard checks
the actual renderer output for private paths before accepting its native success.

The search dialog is named `Search`. The documentation guard accepts only the
exact maintained override and configuration, and renders captured copies.
Additional or changed executable templates are refused before rendering.
The complete captured configuration binds the actual `docs`, `tools` and `src`
directories to absolute paths while retaining navigation, plugins, strict mode,
private-page exclusions and disabled runtime inspection. Paths with spaces are
supported. The inventory excludes the exact private document directory after
checking its entry kind; symbolic links and tracked private files remain refused.

The metadata guard checks the accepted standard and profile digests independently of the generated inventory. The repository schema is also digest-bound; replacing it with an older or permissive schema is refused. Inventory generation records the exact metadata bytes only after metadata acceptance.

The dependency guard treats received TOML as data. A malformed document is
invalid configuration (exit 4); a parsed `tool` or `mypy` value that is not a
table is policy drift (exit 2, `dependency_alignment.hook-drift`). These refusals
preserve input bytes and do not echo received values or execute configuration.
Its ten local hooks have exact commands, source selections or file types, order
and native Boolean controls. Removing `src`, dropping a hook, changing its command
or replacing a Boolean with zero or one retains the hook-drift refusal.

The same guard accepts either the original scaffold declaration or the complete
known development package declaration. Package name, development version, Python
range, build backend, console entrypoint, exact runtime dependencies, licenses and
included resources must agree. A changed or incomplete declaration retains
`dependency_alignment.runtime-dep` (exit 2). Declaration agreement does not clear
the independent lock, installed-producer, provenance or audit checks.

The package declares `rfc8785==0.1.4`, because an index holds no version with a
local part. The locks install the maintained build `0.1.4+emt.1`, which satisfies
that declaration. Tests hold every declared dependency to a form that an index can
serve, and compare the canonical bytes of the upstream wheel and the maintained build.

Direct requirements include the exact local `requirements-runtime.in` selection
from `requirements-dev.in`. That runtime file may name the maintained local wheel
directory `vendor/rfc8785`. Unknown includes or options, unpinned requirements,
malformed names or versions and duplicate canonical package names are invalid
configuration (exit 4); no received include path or download URL is followed.

The maintained RFC 8785 wheel has a separate local-artefact declaration. Its exact
wheel, provenance, annotation patch, builder and Apache license bytes are checked
against their source bindings, and its hash remains in the development lock. A
received artefact descriptor cannot choose another path or pretend the local
build is an upstream download. These checks read data only; they do not rebuild,
install, download or qualify an audit result.

The workflow leaf accepts one optional `--outcomes ROOT_RELATIVE_JSON_FILE`.
This bounded local JSON projection has exactly seven flat string members:
`pre-commit`, `docs`, `codeql`, `security-audit`, `sbom`, `scorecard`, `interpreters`.
Each value must be `success`, `failure`, `cancelled`, `skipped` or `not_run`.
The complete static graph is checked first; the supplied projection then passes
only when all seven values are `success`. An admitted adverse input returns the
normal local report with exit 2 and `workflow_policy.aggregate-skipped`.
The no-input operation checks the static graph. Neither operation authenticates
a hosted run, and preflight does not accept the optional flag.

::: local_scaffold.reports

::: local_scaffold.inputs

::: local_scaffold.processes

::: local_scaffold.metadata

::: local_scaffold.inventory

::: local_scaffold.production_names

::: local_scaffold.provenance

::: local_scaffold.dependencies

::: local_scaffold.package_metadata

::: local_scaffold.maintained_dependency

::: local_scaffold.quality_configuration

::: local_scaffold.workflows

::: local_scaffold.documentation

::: local_scaffold.orchestration

::: local_scaffold.cli

::: local_scaffold.ownership_header

::: local_scaffold.source_materials

::: local_scaffold.documentation_projection

::: local_scaffold.actionlint_view

::: local_scaffold.security

::: local_scaffold.yaml_inputs

The prepared workflow references use the dedicated same-repository syntax on github.com. GitHub Enterprise Server is outside this prepared profile. References bind the caller commit and accept neither an explicit ref nor an expression. This is checked locally; no hosted run or service configuration is inferred.

After `make environment`, run `make prepare-test-inputs` before tests on a clean checkout. It acquires the pinned native archives, CodeQL input, strace fixture and unsupported-patch interpreter, then runs the real strict dependency audit. The prepared test workflow uses this order. Fixture acquisition uses the original HTTPS URLs and verifies the retained artefact digests. The separate explicit audit operation queries OSV for the exact 110 registry distributions and publishes its original output with a private, source-bound current admission receipt. The historical audit declaration in dependency provenance remains unchanged; it cannot renew current trust. Current admission binds all 111 installed metadata bodies, the interpreter, registry population and trusted tooling policy, with the same one-day freshness and five-minute future limits. An altered, stale, incomplete or failed current attempt remains unavailable or refused.

The POSIX publication tests use the pinned Ubuntu strace 6.8 fixture on Linux amd64. `make prepare-test-fixtures` prepares that fixture independently. Preparation verifies the package, executable and original third-party copyright; `dpkg-deb` extracts into the repository cache without installing a host package. The fixture traces only its own child processes and exercises real syscall errors and interruption boundaries. A missing fixture is unavailable, and cannot yield a passing test result.

The current development graph has 111 genuine installed producers. Environment refusal fixtures verify their interpreter, complete installed versions and original METADATA digests before use. A cache from an earlier graph remains unavailable until coherently renewed. Exclusive locks protect intentional producer changes, and each case restores and rechecks the complete graph. Package and maintained-wheel declaration cases start from genuine current native admission, alter one actual source or declaration, require refusal, and verify byte-exact recovery. The local RFC fork is not assigned a registry clean result: its separately recorded upstream query and source security review have distinct scope.

Run `make prepare-interpreter-fixture` for the genuine unsupported-patch case. It first acquires the two required original wheel artefacts through `make prepare-test-wheels`. Its independently pinned CPython 3.13.15 archive and copied executable exercise refusal below the reviewed `>=3.13.18,<3.14` range. The isolated environment contains only the two real producers needed for that early boundary: packaging and coverage, both installed from verified wheel bytes. The dependency guard refuses the actual interpreter before treating missing package producers as an availability problem.

`make prepare-major-interpreter-fixture` prepares the independently pinned
CPython 3.14.7 artefact and its genuine coverage wheel. The metadata and
dependency tests exercise this actual unsupported major version as well as
the older patch version. Each isolated interpreter has exactly packaging and
coverage with the original producer metadata. `make prepare-test-inputs`
prepares both interpreters; their presence does not extend the supported range.

The provenance guard uses isolated Python module discovery for its real REUSE
producer. Received modules or packages with the producer's name remain data;
the checker never imports them from the inspected repository.

Native ownership headers retain six fixed owner, license and contact lines,
followed by this project's nonempty file description. Source comments, bare
notices and invisible document headers use their respective native syntax.
The end year is any year from 2026 to the current one in UTC, the same in both lines
and in the copyright records of a JSON attribution.
Every ordinary source declaration retains its separate SPDX conflict check.

The exact maintained wheel, patch and original Apache notices are checked as
licensed byte artefacts. The typing marker must remain empty. Original raw
fixture objects retain their hash filenames and required notices; they are not
decoded as source code. Whole strict JSON fixture vectors may have array roots.
The recognised original fixture notice stays byte-identical and native REUSE
still checks the complete licensing cohort. Four original BlobRef, empty Signer,
inspection and JSON-reference vector datasets retain exact byte lengths, hashes
and original notices. Their intentional refusal inputs remain opaque test data;
production Unicode, depth and value limits stay unchanged. Other files keep
ordinary checks.

`analyse_reuse` preserves every public relative path and byte in a temporary
licence-check tree. It runs the installed REUSE CLI, including global and nested
licensing and unused-licence checks, then verifies both the original and copied
inputs. Received Git ignore rules cannot suppress public files. Cached and
private inputs remain outside the existing public ownership scope. All stages
share the unchanged inclusive 120-second limit.

The temporary tree respects the caller's `TMPDIR`, `TMP` and `TEMP` settings.
Git discovery for the native licence producer stops at the temporary parent,
so an ignored workspace inside another repository cannot conceal its inputs.
The absolute isolated Python producer also receives a closed executable search
path. Native licence discovery cannot select received programs through the
caller's `PATH`; the caller's environment remains unchanged. Original producer
code, licence rules, source bytes and native findings remain in force.

## Offline development environment

The primary development interpreter is CPython 3.13.18 on Linux x86-64.
The development lock contains 111 distributions: 110 registry packages and
the separately maintained RFC 8785 fork. The four declared application
dependencies remain exact pins; declaration agreement grants no domain
qualification.

Supply a flat directory containing every selected artefact from
dependency-provenance.json, including the maintained RFC wheel, or let the
first command below create it. It is the one networked step: registry
artefacts come only over verified HTTPS from files.pythonhosted.org, any status
other than 200 is unavailable, the declared length and the bytes must equal
the pins, a request that loses its connection is repeated twice at most, the
maintained wheel is copied from its tracked path, and a failure leaves no
directory. Then run:

~~~sh
make fetch-environment-inputs BASE_PYTHON=/path/to/python3.13 ENVIRONMENT_INPUTS=/path/to/artefacts
make check-environment-inputs BASE_PYTHON=/path/to/python3.13 ENVIRONMENT_INPUTS=/path/to/artefacts
make environment BASE_PYTHON=/path/to/python3.13 ENVIRONMENT_INPUTS=/path/to/artefacts
~~~

The check command reads only data. The same check runs before environment or
installer preparation. It binds the original lock and provenance, every
selected artefact and all maintained RFC derivation inputs under one total
byte budget. Missing, altered, linked or incompatible inputs refuse before
writes. Installation is offline, hash required and followed by the native
compatibility and package hardlink checks. The installer cache and environment
must share a filesystem.

Prepared workflow definitions select the same interpreter and run
`make fetch-environment-inputs` before the environment target, so each hosted
job acquires the pinned artefacts itself. No first-party artefact download
URL or hosted execution result is implied by these definitions.

Every hosted job with steps of its own begins with `step-security/harden-runner`
in audit mode. It records the outgoing connections of the job and blocks none, so
it is a record and no network boundary. The workflow policy pins its revision and
the complete step sequence of each job.

The `interpreters` workflow runs domain test modules on the two interpreters that
the workflow policy names, with a deprecation warning as an error. It takes every
module whose recorded duration lies below 120 seconds or that has no record yet. It installs `requirements-interpreters.txt`, which repeats
the versions of the development lock and adds the files of each package for other
interpreters. `make interpreter-environment INTERPRETER=PATH` and
`make interpreter-tests INTERPRETER=PATH` do the same in a checkout. The package
declares Python 3.13.18 up to 3.15; the development environment stays at 3.13.18.

The `dependency-review` workflow runs on pull requests alone. It compares their
dependencies with those of the base and fails at an advisory of any severity.

`make code-rules` holds every tracked Python file to the six rules of
`.semgrep.yml`: no shell, no `eval` or `exec`, no unsafe YAML loader, no pickle,
no `tempfile.mktemp` and no `os.system`. Each rule first has to find a planted
fault and to admit the safe form. The check needs Docker. Its container is
selected by digest and has no network, so it runs in the `security-audit`
workflow and not in `make preflight`.

`make lock-advisories` asks the OSV database about every package of
`requirements-dev.txt`, `requirements-runtime.txt` and
`requirements-interpreters.txt` with osv-scanner 2.8.1. It first has to find the
advisories of an old `urllib3`. `make produce-audit` asks the same database with
pip-audit about the registry packages that the tools have on record. This check
reads the three locks themselves. The maintained build of `rfc8785` is on no
public index, so the database knows nothing about it.

`make link-check` asks every external link of the tracked Markdown files with
lychee 0.24.2. The `link-check` workflow runs it every Monday and by hand. It
stands outside the required result, because the answer comes from the hosts of
others. The documentation guard checks local links and anchors with every change.

The hosted suite runs in sixteen duration-balanced shards. One plan job assigns
every test module under `tests/` to exactly one shard (`make test-plan`, which
runs `tools/ci_test_shards.py`). It assigns the longest modules first to the
least-loaded shard, using the module durations recorded by the last successful
run on main. Until the Actions cache holds such a record, the plan uses the
committed snapshot `tools/ci_test_timings_seed.json`: the hosted durations of the
run of 2026-12-21, with a quarter of the original module's duration for each of
the four native possession modules, which that run still had as one. A module without a record weighs the median, and
without any record the plan is a deterministic round robin and says so. The
plan also checks that the workflow's shard matrix has exactly the planned count,
and it warns when the projected longest shard exceeds ten minutes of test time.
Durations order the assignment only; they never add, drop or select a module.

The whole Clock subject conditions run in eight modules,
`tests/domain/test_clock_subject_sources.py` and its `_part_1` to `_part_7`
companions, each taking every eighth condition from its own offset through the
same assertion. One module of all 521 conditions took longer than a shard's
twenty-minute limit allows. The 78 native possession conditions run in four
modules in the same way, `tests/domain/test_native_possession_sources.py` and its
`_part_1` to `_part_3` companions; as one module they needed eighteen minutes.

Each shard job provides the host clock sample that the whole-workflow Clock tests
read: it installs systemd-timesyncd, sets its poll interval to 2048 seconds so no
exchange replaces the sample during the job, and waits for a sample that is not
ignored. It asks three public time servers in turn, a minute each, because one of
them can stay silent. It then runs `make test-shard` with `TEST_WORKERS=4`, which verifies the
plan, runs the shard's modules with coverage and records each executed module's
duration through the `ci_shard_timings` pytest plugin. The `Infrastructure tests`
job requires every shard to have run exactly its planned modules, combines all
coverage data and applies the 100% threshold once (`make test-coverage`). Only a
push to main saves the new duration record, in the Actions cache; pull requests
read it but never write it. `make test` still runs the whole suite in one process
for local use.

Dependabot updates the pinned GitHub Actions only. The development lock pins
the maintained RFC wheel by a local version that the public registry does not
serve, so a pip lane could resolve no update. Dependency versions change
through a reviewed lock change that re-pins `dependency-provenance.json` and
passes the environment input check.
