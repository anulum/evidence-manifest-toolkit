# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance

PYTHON := .venv/bin/python
BASE_PYTHON ?= python
ENVIRONMENT_DIR ?= .venv
ENVIRONMENT_INPUTS ?= .tool-cache/environment-inputs
ENVIRONMENT_INPUT_BYTES ?= 201326592
UV := .tool-cache/bootstrap-uv/uv
UV_WHEEL := uv-0.14.0-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
UV_SHA256 := e930174cfb1365088be3adfe0c11fc34bf7416696210a38d696fc028c9b0d001
UNPACK_UV := -B -I -c 'import pathlib,shutil,sys,zipfile; destination=pathlib.Path(sys.argv[2]); archive=zipfile.ZipFile(sys.argv[1]); names=[n for n in archive.namelist() if n.endswith("/scripts/uv")]; assert len(names)==1; source=archive.open(names[0]); target=destination.open("xb"); shutil.copyfileobj(source,target); target.close(); source.close(); archive.close(); destination.chmod(0o755)'
UV_CACHE ?= .tool-cache/uv-cache
DOWNLOAD := curl --fail --silent --show-error --location --proto '=https' --retry 4 --retry-connrefused --retry-max-time 120 --max-time 90
TEST_WORKERS ?= 0
TEST_SHARDS := 16
SHARD ?=
SHARD_PLAN := .tool-cache/shard-plan
SHARD_TIMINGS := .tool-cache/shard-timings/timings.json
SHARD_TIMINGS_SEED := tools/ci_test_timings_seed.json
SHARD_REPORTS := .tool-cache/shard-reports
SHARD_COVERAGE := .tool-cache/shard-coverage
INTERPRETER ?=
INTERPRETER_ENVIRONMENT ?= .tool-cache/interpreter-environment
INTERPRETER_MODULES := .tool-cache/interpreter-modules.txt
INTERPRETER_INPUTS ?= .tool-cache/interpreter-inputs
INTERPRETER_LIMIT_SECONDS ?= 120

.PHONY: quality text test test-plan test-shard test-coverage interpreter-environment interpreter-tests docs preflight inventory-generate inventory source-analysis static-security dependency-security lock-advisories secret-scan code-rules link-check workflow-security sbom supply-chain

quality:
	$(PYTHON) -m ruff check src tools tests
	$(PYTHON) -m ruff format --check src tools tests
	$(PYTHON) -m mypy src tools tests
	$(PYTHON) -m ruff check --select D src tools tests
	$(MAKE) --no-print-directory text

text: export PRE_COMMIT_HOME ?= $(CURDIR)/.tool-cache/pre-commit
text:
	test ! -L .tool-cache
	$(PYTHON) -m pre_commit run --all-files typos
	$(PYTHON) -m pre_commit run --all-files markdown
	$(PYTHON) -m pre_commit run --all-files yaml
	$(PYTHON) -m pre_commit run --all-files toml

test:
	nice -n 10 $(PYTHON) -m pytest -n $(TEST_WORKERS) --dist=worksteal --basetemp=.tool-cache/tests --cov=tools --cov=evidence_manifest_toolkit --cov-branch --cov-fail-under=100 --cov-report=term-missing tests

test-plan:
	$(PYTHON) tools/ci_test_shards.py plan --count $(TEST_SHARDS) --timings $(if $(wildcard $(SHARD_TIMINGS)),$(SHARD_TIMINGS),$(SHARD_TIMINGS_SEED)) --output $(SHARD_PLAN)
	$(PYTHON) tools/ci_test_shards.py verify-matrix --workflow .github/workflows/pre-commit.yml --job test-shard --count $(TEST_SHARDS)

test-shard:
	test -n "$(SHARD)"
	$(PYTHON) tools/ci_test_shards.py verify --plan $(SHARD_PLAN) --count $(TEST_SHARDS)
	mkdir -p $(SHARD_COVERAGE) $(SHARD_REPORTS)
	COVERAGE_FILE=$(CURDIR)/$(SHARD_COVERAGE)/data.shard-$(SHARD) EMT_SHARD_REPORT=$(CURDIR)/$(SHARD_REPORTS)/shard-$(SHARD).json nice -n 10 $(PYTHON) -m pytest -p ci_shard_timings -n $(TEST_WORKERS) --dist=worksteal --basetemp=.tool-cache/tests --cov=tools --cov=evidence_manifest_toolkit --cov-branch --cov-report= --cov-fail-under=0 $$(cat $(SHARD_PLAN)/shard-$(SHARD).txt)

test-coverage:
	$(PYTHON) tools/ci_test_shards.py record --plan $(SHARD_PLAN) --reports $(SHARD_REPORTS) --count $(TEST_SHARDS) --previous $(SHARD_PLAN)/timings-used.json --output $(SHARD_TIMINGS)
	COVERAGE_FILE=$(CURDIR)/.tool-cache/coverage/data $(PYTHON) -m coverage combine --keep $(SHARD_COVERAGE)
	COVERAGE_FILE=$(CURDIR)/.tool-cache/coverage/data $(PYTHON) -m coverage report --fail-under=100

interpreter-environment:
	test -n "$(INTERPRETER)"
	test ! -L .tool-cache
	test ! -L .tool-cache/bootstrap-uv
	test ! -L "$(UV)"
	test ! -e "$(INTERPRETER_ENVIRONMENT)"
	"$(INTERPRETER)" -I -m pip download --quiet --disable-pip-version-check --no-deps --only-binary :all: --require-hashes --dest "$(INTERPRETER_INPUTS)" -r requirements-interpreters.txt
	mkdir -p .tool-cache/bootstrap-uv "$(UV_CACHE)"
	if test ! -e "$(UV)"; then "$(INTERPRETER)" $(UNPACK_UV) "$(INTERPRETER_INPUTS)/$(UV_WHEEL)" "$(UV)"; fi
	printf '%s  %s\n' $(UV_SHA256) "$(UV)" | sha256sum --check --status
	$(UV) --no-config venv --python "$(INTERPRETER)" --no-python-downloads "$(INTERPRETER_ENVIRONMENT)"
	$(UV) --no-config pip install --python "$(INTERPRETER_ENVIRONMENT)/bin/python" --cache-dir "$(UV_CACHE)" --link-mode hardlink --require-hashes --no-deps --no-build --no-index --find-links "$(INTERPRETER_INPUTS)" -r requirements-interpreters.txt
	$(UV) --no-config pip check --python "$(INTERPRETER_ENVIRONMENT)/bin/python"

interpreter-tests:
	test -n "$(INTERPRETER)"
	"$(INTERPRETER_ENVIRONMENT)/bin/python" -B -I -c 'import subprocess,sys; asked=subprocess.run([sys.argv[1],"-B","-I","-c","import sys; print(sys.version)"],capture_output=True,check=True,text=True).stdout.strip(); assert asked==sys.version, (asked,sys.version)' "$(INTERPRETER)"
	"$(INTERPRETER_ENVIRONMENT)/bin/python" tools/ci_test_shards.py short --prefix tests/domain/ --limit-seconds $(INTERPRETER_LIMIT_SECONDS) --timings $(SHARD_TIMINGS_SEED) --output $(INTERPRETER_MODULES)
	EMT_TEST_ENVIRONMENT_ARTEFACTS=$(abspath $(INTERPRETER_INPUTS)) nice -n 10 "$(INTERPRETER_ENVIRONMENT)/bin/python" -m pytest -n $(TEST_WORKERS) --dist=worksteal --basetemp=.tool-cache/tests-interpreter -W error::DeprecationWarning $$(cat $(INTERPRETER_MODULES))

docs:
	$(PYTHON) tools/check_documentation.py --root . --json

inventory-generate:
	$(PYTHON) tools/check_repository_inventory.py --root . --mode generate --output capability-inventory.json --json

inventory:
	$(PYTHON) tools/check_repository_inventory.py --root . --mode verify --json

preflight:
	$(PYTHON) tools/preflight.py --root . --profile local-scaffold --json

source-analysis:
	$(PYTHON) tools/check_static_security.py --root . --json

static-security: source-analysis

dependency-security:
	$(PYTHON) tools/check_dependency_alignment.py --root . --json

lock-advisories:
	test ! -L .tool-cache
	test ! -L .tool-cache/osv
	mkdir -p .tool-cache/osv
	if test ! -e .tool-cache/osv/osv-scanner-2.8.1; then $(DOWNLOAD) --max-time 180 --max-filesize 62931104 --output .tool-cache/osv/osv-scanner-2.8.1 https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64; fi
	printf '%s  %s\n' 57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f .tool-cache/osv/osv-scanner-2.8.1 | sha256sum --check --status
	chmod u+x .tool-cache/osv/osv-scanner-2.8.1
	printf 'urllib3==1.26.4\n' > .tool-cache/osv/known-fault.txt
	.tool-cache/osv/osv-scanner-2.8.1 scan source --config=/dev/null --no-resolve --all-vulns --lockfile requirements.txt:.tool-cache/osv/known-fault.txt > .tool-cache/osv/known-fault.log 2>&1; test $$? -eq 1
	grep -q GHSA- .tool-cache/osv/known-fault.log
	.tool-cache/osv/osv-scanner-2.8.1 scan source --config=/dev/null --no-resolve --all-vulns --lockfile requirements.txt:requirements-dev.txt --lockfile requirements.txt:requirements-runtime.txt --lockfile requirements.txt:requirements-interpreters.txt

secret-scan:
	.tool-cache/native/gitleaks/gitleaks dir --redact --no-banner --log-level error --ignore-gitleaks-allow --gitleaks-ignore-path /dev/null --config gitleaks.toml .

code-rules:
	test ! -L .tool-cache
	bash tools/semgrep_check.sh

link-check:
	test ! -L .tool-cache
	test ! -L .tool-cache/lychee
	mkdir -p .tool-cache/lychee
	if test ! -e .tool-cache/lychee/lychee-0.24.2.tar.gz; then $(DOWNLOAD) --max-filesize 7626970 --output .tool-cache/lychee/lychee-0.24.2.tar.gz https://github.com/lycheeverse/lychee/releases/download/lychee-v0.24.2/lychee-x86_64-unknown-linux-gnu.tar.gz; fi
	printf '%s  %s\n' 1f4e0ef7f6554a6ed33dd7ac144fb2e1bbed98598e7af973042fc5cd43951c9a .tool-cache/lychee/lychee-0.24.2.tar.gz | sha256sum --check --status
	tar --extract --gzip --file .tool-cache/lychee/lychee-0.24.2.tar.gz --directory .tool-cache/lychee --strip-components=1 lychee-x86_64-unknown-linux-gnu/lychee
	printf '%s  %s\n' 87e6e75195df5753f08c53b5c0a13694b8328edd8df009914ae9e29b5000162d .tool-cache/lychee/lychee | sha256sum --check --status
	.tool-cache/lychee/lychee --config lychee.toml --no-progress -- $$(git ls-files '*.md')

workflow-security:
	$(PYTHON) -I -c 'import sys;sys.path.insert(0,"tools");from local_scaffold.actionlint_view import main;sys.exit(main())'
	.venv/bin/zizmor --no-config --no-ignores --strict-collection --persona auditor --offline .github/workflows/*.yml

sbom:
	.venv/bin/cyclonedx-py environment --output-format JSON --output-file .tool-cache/sbom.json $(PYTHON)

supply-chain:
	$(PYTHON) tools/check_source_provenance.py --root . --json
	$(PYTHON) tools/check_workflow_policy.py --root . --json
	$(PYTHON) tools/check_dependency_alignment.py --root . --json


.PHONY: environment prepare-native prepare-codeql prepare-test-fixtures prepare-test-wheels prepare-interpreter-fixture prepare-major-interpreter-fixture prepare-test-inputs produce-audit prepare-uv check-environment-inputs fetch-environment-inputs

environment:
	test ! -L "$(ENVIRONMENT_DIR)"
	test ! -L .tool-cache
	test ! -L .tool-cache/bootstrap-builders.lock
	$(BASE_PYTHON) -B -I -c 'import platform; assert platform.python_version() == "3.13.18"'
	$(MAKE) --no-print-directory prepare-uv
	$(BASE_PYTHON) -B -I -c 'import pathlib; pathlib.Path("$(ENVIRONMENT_DIR)").parent.mkdir(parents=True,exist_ok=True)'
	mkdir -p "$(UV_CACHE)"
	$(BASE_PYTHON) -B -I -c 'import os,sys; assert os.stat(sys.argv[1]).st_dev == os.stat(sys.argv[2]).st_dev, "uv cache and environment must share a filesystem"' "$(UV_CACHE)" "$(dir $(ENVIRONMENT_DIR))"
	if test ! -e "$(ENVIRONMENT_DIR)/pyvenv.cfg"; then $(UV) --no-config venv --python "$(BASE_PYTHON)" --no-python-downloads --link-mode hardlink "$(ENVIRONMENT_DIR)"; fi
	"$(ENVIRONMENT_DIR)/bin/python" -B -I -c 'import platform; assert platform.python_version() == "3.13.18"'
	$(BASE_PYTHON) -B -I -c 'import pathlib,re; text=pathlib.Path("requirements-dev.txt").read_text(); blocks=re.findall(r"(?m)^((?:pip|poetry-core)==[^\n]+\n(?:    [^\n]*\n)*)",text); assert len(blocks)==2; pathlib.Path(".tool-cache/bootstrap-builders.lock").write_text("".join(blocks))'
	$(UV) --no-config pip install --python "$(ENVIRONMENT_DIR)/bin/python" --cache-dir "$(UV_CACHE)" --link-mode hardlink --require-hashes --no-deps --no-index --find-links "$(ENVIRONMENT_INPUTS)" -r .tool-cache/bootstrap-builders.lock
	$(UV) --no-config pip install --python "$(ENVIRONMENT_DIR)/bin/python" --cache-dir "$(UV_CACHE)" --link-mode hardlink --require-hashes --no-deps --no-build-isolation --no-index --find-links "$(ENVIRONMENT_INPUTS)" -r requirements-dev.txt
	$(UV) --no-config pip check --python "$(ENVIRONMENT_DIR)/bin/python"
	"$(ENVIRONMENT_DIR)/bin/python" -B -I -c 'import pathlib,sys; files=list(pathlib.Path(sys.prefix).glob("lib/python3.13/site-packages/*.dist-info/METADATA")); assert files and all(p.stat().st_nlink>1 for p in files), "Package hardlink verification failed"'

fetch-environment-inputs:
	test ! -L .tool-cache
	test ! -L "$(ENVIRONMENT_INPUTS)"
	$(BASE_PYTHON) -B -I -c 'import platform; assert platform.python_version() == "3.13.18"'
	mkdir -p .tool-cache
	$(BASE_PYTHON) -B -I tools/fetch_environment_inputs.py --root . --artefacts "$(ENVIRONMENT_INPUTS)" --json

check-environment-inputs:
	$(BASE_PYTHON) -B -I -c 'import platform; assert platform.python_version() == "3.13.18"'
	$(BASE_PYTHON) -B -I tools/check_environment_inputs.py --root . --artefacts "$(ENVIRONMENT_INPUTS)" --environment "$(ENVIRONMENT_DIR)" --max-input-bytes "$(ENVIRONMENT_INPUT_BYTES)" --json

prepare-uv:
	test ! -L .tool-cache
	test ! -L .tool-cache/bootstrap-uv
	test ! -L "$(UV)"
	$(MAKE) --no-print-directory check-environment-inputs
	mkdir -p .tool-cache/bootstrap-uv
	if test ! -e "$(UV)"; then $(BASE_PYTHON) $(UNPACK_UV) "$(ENVIRONMENT_INPUTS)/$(UV_WHEEL)" "$(UV)"; fi
	printf '%s  %s\n' $(UV_SHA256) "$(UV)" | sha256sum --check --status


prepare-native:
	test ! -L .tool-cache
	test ! -L .tool-cache/native
	test ! -L .tool-cache/native-artifacts
	test ! -L .tool-cache/native/actionlint
	test ! -L .tool-cache/native/gitleaks
	test ! -L .tool-cache/native/actionlint/actionlint
	test ! -L .tool-cache/native/gitleaks/gitleaks
	test ! -L .tool-cache/native-artifacts/actionlint.tar.gz
	test ! -L .tool-cache/native-artifacts/gitleaks.tar.gz
	mkdir -p .tool-cache/native-artifacts .tool-cache/native/actionlint .tool-cache/native/gitleaks
	test ! -L .tool-cache/native-artifacts
	$(DOWNLOAD) --max-filesize 2353908 --output .tool-cache/native-artifacts/actionlint.tar.gz https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
	printf '%s  %s\n' 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 .tool-cache/native-artifacts/actionlint.tar.gz | sha256sum --check --status
	tar --no-same-owner --no-same-permissions -xzf .tool-cache/native-artifacts/actionlint.tar.gz -C .tool-cache/native/actionlint actionlint
	$(DOWNLOAD) --max-filesize 8230402 --output .tool-cache/native-artifacts/gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
	printf '%s  %s\n' 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb .tool-cache/native-artifacts/gitleaks.tar.gz | sha256sum --check --status
	tar --no-same-owner --no-same-permissions -xzf .tool-cache/native-artifacts/gitleaks.tar.gz -C .tool-cache/native/gitleaks gitleaks

prepare-codeql:
	test ! -L .tool-cache
	test ! -L .tool-cache/native-artifacts
	test ! -L .tool-cache/native-artifacts/codeql-bundle-python-linux64.tar.zst
	mkdir -p .tool-cache/native-artifacts
	test ! -L .tool-cache/native-artifacts
	$(DOWNLOAD) --max-filesize 111376644 --output .tool-cache/native-artifacts/codeql-bundle-python-linux64.tar.zst https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-python-linux64.tar.zst
	printf '%s  %s\n' b64de518545115d428d2acce0f500bf9e34e29f29f92c782863cce59e4f290e8 .tool-cache/native-artifacts/codeql-bundle-python-linux64.tar.zst | sha256sum --check --status

prepare-test-fixtures:
	test ! -L .tool-cache
	test ! -L .tool-cache/native-fixtures
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/strace_6.8-0ubuntu2_amd64.deb
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/bin
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/bin/strace
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/share
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/share/doc
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/share/doc/strace
	test ! -L .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/share/doc/strace/copyright
	mkdir -p .tool-cache/native-fixtures/strace-6.8-0ubuntu2
	if test ! -e .tool-cache/native-fixtures/strace-6.8-0ubuntu2/strace_6.8-0ubuntu2_amd64.deb; then $(DOWNLOAD) --max-filesize 584172 --output .tool-cache/native-fixtures/strace-6.8-0ubuntu2/strace_6.8-0ubuntu2_amd64.deb https://archive.ubuntu.com/ubuntu/pool/main/s/strace/strace_6.8-0ubuntu2_amd64.deb; fi
	printf '%s  %s\n' d588810ae26b06fee6678dc81e5b54f6efcde8e718e4589adb4d11d254b9820b .tool-cache/native-fixtures/strace-6.8-0ubuntu2/strace_6.8-0ubuntu2_amd64.deb | sha256sum --check --status
	if test ! -e .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted; then dpkg-deb --extract .tool-cache/native-fixtures/strace-6.8-0ubuntu2/strace_6.8-0ubuntu2_amd64.deb .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted; fi
	printf '%s  %s\n' 28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001 .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/bin/strace | sha256sum --check --status
	printf '%s  %s\n' 40e4ca01654c733c06fabee65168da4c177117b1bd084f3a752bc8a989736e04 .tool-cache/native-fixtures/strace-6.8-0ubuntu2/extracted/usr/share/doc/strace/copyright | sha256sum --check --status

prepare-test-wheels:
	test ! -L .tool-cache
	test ! -L .tool-cache/wheelhouse
	test ! -L .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl
	test ! -L .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl
	mkdir -p .tool-cache/wheelhouse
	if test ! -e .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl; then $(DOWNLOAD) --max-filesize 140049 --output .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl https://files.pythonhosted.org/packages/ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56/packaging-26.4-py3-none-any.whl; fi
	printf '%s  %s\n' 81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2 .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl | sha256sum --check --status
	if test ! -e .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; then $(DOWNLOAD) --max-filesize 265689 --output .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl https://files.pythonhosted.org/packages/2b/9e/3a9ca115461fdad123d1a0673eb79b2dd50dcd6503938fe71bcd9e483184/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; fi
	printf '%s  %s\n' bc797797d9b49b89fe0bfa9dc6bf4b4cfdcb4744c65745d8dfdd3a22c139c367 .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl | sha256sum --check --status

prepare-interpreter-fixture:
	test ! -L .tool-cache
	test ! -L .tool-cache/native-fixtures
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/cpython-3.13.15+20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/extracted
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/extracted/python
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/extracted/python/bin
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/extracted/python/bin/python3.13
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/guard-environment
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/guard-environment/bin
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/guard-environment/bin/python
	test ! -L .tool-cache/native-fixtures/cpython-3.13.15/installer-cache
	$(MAKE) prepare-test-wheels
	mkdir -p .tool-cache/native-fixtures/cpython-3.13.15
	if test ! -e .tool-cache/native-fixtures/cpython-3.13.15/cpython-3.13.15+20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz; then $(DOWNLOAD) --max-filesize 35004265 --output .tool-cache/native-fixtures/cpython-3.13.15/cpython-3.13.15+20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz https://github.com/astral-sh/python-build-standalone/releases/download/20260929/cpython-3.13.15%2B20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz; fi
	printf '%s  %s\n' c552deaf9ed0e678dee4ccc760d6dcd7cab33f1bd43e8037123b4a4db8508e14 .tool-cache/native-fixtures/cpython-3.13.15/cpython-3.13.15+20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz | sha256sum --check --status
	if test ! -e .tool-cache/native-fixtures/cpython-3.13.15/extracted; then $(PYTHON) -I -c 'import pathlib,tarfile; root=pathlib.Path(".tool-cache/native-fixtures/cpython-3.13.15"); target=root/"extracted"; target.mkdir(); archive=tarfile.open(root/"cpython-3.13.15+20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"); archive.extractall(target,filter="data"); archive.close()'; fi
	printf '%s  %s\n' bb4d05c1f88e8568985e8704afe1822e82700a54bad9317c05c8eb96d3186701 .tool-cache/native-fixtures/cpython-3.13.15/extracted/python/bin/python3.13 | sha256sum --check --status
	printf '%s  %s\n' 81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2 .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl | sha256sum --check --status
	printf '%s  %s\n' bc797797d9b49b89fe0bfa9dc6bf4b4cfdcb4744c65745d8dfdd3a22c139c367 .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl | sha256sum --check --status
	if test ! -e .tool-cache/native-fixtures/cpython-3.13.15/guard-environment; then .tool-cache/native-fixtures/cpython-3.13.15/extracted/python/bin/python3.13 -I -m venv --without-pip --copies .tool-cache/native-fixtures/cpython-3.13.15/guard-environment && .venv/bin/uv --no-config pip install --python .tool-cache/native-fixtures/cpython-3.13.15/guard-environment/bin/python --no-index --no-deps --link-mode copy --cache-dir .tool-cache/native-fixtures/cpython-3.13.15/installer-cache .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl .tool-cache/wheelhouse/coverage-7.18.1-cp313-cp313-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; fi
	printf '%s  %s\n' bb4d05c1f88e8568985e8704afe1822e82700a54bad9317c05c8eb96d3186701 .tool-cache/native-fixtures/cpython-3.13.15/guard-environment/bin/python | sha256sum --check --status
	.tool-cache/native-fixtures/cpython-3.13.15/guard-environment/bin/python -I -c 'import hashlib,importlib.metadata,json,platform; expected={"packaging":("26.4","f2fe7a3440ed0e67f703ec9cf0275c9f9b27be0eae3844258606caa7b0c56d62"),"coverage":("7.18.1","bd6c50e7099a64c0dae6544d623f9614e7cdb3a192bff649bdf7f25542c550f6")}; observed=list(importlib.metadata.distributions()); actual={d.metadata["Name"]:(d.version,hashlib.sha256(d.read_text("METADATA").encode()).hexdigest()) for d in observed}; assert platform.python_version()=="3.13.15" and actual==expected and len(observed)==2; print(json.dumps({"actual_python":platform.python_version(),"qualified_fixture_producers":actual},sort_keys=True))'

prepare-major-interpreter-fixture:
	test ! -L .tool-cache
	test ! -L .tool-cache/native-fixtures
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/cpython-3.14.7+20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/extracted
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/extracted/python
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/extracted/python/bin
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/extracted/python/bin/python3.14
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/guard-environment
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/guard-environment/bin
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/guard-environment/bin/python
	test ! -L .tool-cache/native-fixtures/cpython-3.14.7/installer-cache
	test ! -L .tool-cache/wheelhouse
	test ! -L .tool-cache/wheelhouse/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl
	$(MAKE) prepare-test-wheels
	if test ! -e .tool-cache/wheelhouse/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; then $(DOWNLOAD) --max-filesize 266651 --output .tool-cache/wheelhouse/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl https://files.pythonhosted.org/packages/c9/e6/f12b59d8abef97a75b9c142a2f0ec1d76965e84a98ff74cb9eff6f1e2315/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; fi
	mkdir -p .tool-cache/native-fixtures/cpython-3.14.7
	if test ! -e .tool-cache/native-fixtures/cpython-3.14.7/cpython-3.14.7+20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz; then $(DOWNLOAD) --max-filesize 35945651 --output .tool-cache/native-fixtures/cpython-3.14.7/cpython-3.14.7+20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz https://github.com/astral-sh/python-build-standalone/releases/download/20260901/cpython-3.14.7%2B20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz; fi
	printf '%s  %s\n' 3959f92825141e04adf44982d3a83ee57af0877e893b0796e04c1468749d9b04 .tool-cache/native-fixtures/cpython-3.14.7/cpython-3.14.7+20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz | sha256sum --check --status
	if test ! -e .tool-cache/native-fixtures/cpython-3.14.7/extracted; then $(PYTHON) -I -c 'import pathlib,tarfile; root=pathlib.Path(".tool-cache/native-fixtures/cpython-3.14.7"); target=root/"extracted"; target.mkdir(); archive=tarfile.open(root/"cpython-3.14.7+20260901-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"); archive.extractall(target,filter="data"); archive.close()'; fi
	printf '%s  %s\n' 241bf774a81580bb760adf960b48df7e6b23b1de026c9c912d4ca6be1a08241e .tool-cache/native-fixtures/cpython-3.14.7/extracted/python/bin/python3.14 | sha256sum --check --status
	printf '%s  %s\n' 81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2 .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl | sha256sum --check --status
	printf '%s  %s\n' 163e0836e1f2539060f78aea4053597990cefb2a86ce98eb800704de3f7be80a .tool-cache/wheelhouse/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl | sha256sum --check --status
	if test ! -e .tool-cache/native-fixtures/cpython-3.14.7/guard-environment; then .tool-cache/native-fixtures/cpython-3.14.7/extracted/python/bin/python3.14 -I -m venv --without-pip --copies .tool-cache/native-fixtures/cpython-3.14.7/guard-environment && .venv/bin/uv --no-config pip install --python .tool-cache/native-fixtures/cpython-3.14.7/guard-environment/bin/python --no-index --no-deps --link-mode copy --cache-dir .tool-cache/native-fixtures/cpython-3.14.7/installer-cache .tool-cache/wheelhouse/packaging-26.4-py3-none-any.whl .tool-cache/wheelhouse/coverage-7.18.1-cp314-cp314-manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64.whl; fi
	printf '%s  %s\n' 241bf774a81580bb760adf960b48df7e6b23b1de026c9c912d4ca6be1a08241e .tool-cache/native-fixtures/cpython-3.14.7/guard-environment/bin/python | sha256sum --check --status
	.tool-cache/native-fixtures/cpython-3.14.7/guard-environment/bin/python -I -c 'import hashlib,importlib.metadata,json,platform; expected={"packaging":("26.4","f2fe7a3440ed0e67f703ec9cf0275c9f9b27be0eae3844258606caa7b0c56d62"),"coverage":("7.18.1","bd6c50e7099a64c0dae6544d623f9614e7cdb3a192bff649bdf7f25542c550f6")}; observed=list(importlib.metadata.distributions()); actual={d.metadata["Name"]:(d.version,hashlib.sha256(d.read_text("METADATA").encode()).hexdigest()) for d in observed}; assert platform.python_version()=="3.14.7" and actual==expected and len(observed)==2; print(json.dumps({"actual_python":platform.python_version(),"qualified_fixture_producers":actual},sort_keys=True))'

prepare-test-inputs:
	$(MAKE) prepare-native
	$(MAKE) prepare-codeql
	$(MAKE) prepare-test-fixtures
	$(MAKE) prepare-interpreter-fixture
	$(MAKE) prepare-major-interpreter-fixture
	$(MAKE) produce-audit

produce-audit:
	$(PYTHON) tools/check_dependency_alignment.py --root . --produce-audit --json
