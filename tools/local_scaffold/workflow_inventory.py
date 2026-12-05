# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance


"""Reviewed workflow inventory constants for local repository validation."""

from typing import Final, TypedDict


class WorkflowSpec(TypedDict):
    """The exact trigger and job inventory for one reviewed analysis workflow."""

    triggers: list[str]
    jobs: list[str]


class JobSpec(TypedDict, total=False):
    """One owned job and its fixed command or same-revision reusable call."""

    owner: str
    category: int
    needs: list[str]
    command: str
    uses: str


class StepSource(TypedDict):
    """Explicit algorithm and digest for one complete parsed step sequence."""

    sha256: str


class WorkflowPolicy(TypedDict):
    """Closed build-time workflow parameters; input cannot weaken safety policy."""

    schema_revision: str
    workflows: dict[str, WorkflowSpec]
    jobs: dict[str, JobSpec]
    actions: dict[str, str]
    python_version: str
    job_timeout_minutes: int
    workflow_max_bytes: int
    workflow_max_lines: int
    permissions: dict[str, str]
    concurrency_group: str
    cancel_in_progress: bool
    platform: str
    step_inputs_sha256: dict[str, StepSource]
    workflow_inputs_sha256: dict[str, StepSource]


WORKFLOW_POLICY: Final[WorkflowPolicy] = {
    "workflow_inputs_sha256": {
        "ci.yml": {"sha256": "64445a0ef5fe296928ae6f30370aaf2626703dfe06bc2d8c8f8f17500b45baaa"},
        "codeql.yml": {
            "sha256": "3d72af96b7eda26eb404d94aed9a4d03e61854671628438a25f12f2ec0779131"
        },
        "docs.yml": {"sha256": "597d976e9e4c6e1feccb56cfe11bf1d57d5bfd9391bac4baf2d8cadf1a8688be"},
        "pre-commit.yml": {
            "sha256": "ac104c71a1985859661ed0775427838f7dd966b9f8f58ddf145e6020266c0b6c"
        },
        "sbom.yml": {"sha256": "900424e2f79173fe8f6262fbd21788c0b96a3dd3930571e84379f1f548b0175f"},
        "scorecard.yml": {
            "sha256": "ee07d493d3241f85036494ac92492c45ecf5efe4ae4ad9f88b622175198303d0"
        },
        "security-audit.yml": {
            "sha256": "65cf32b51d6cf5dba460afa6aa4fb19d9d5cab60dadb8a10ae087ccab036de35"
        },
    },
    "platform": "github.com",
    "step_inputs_sha256": {
        "ci.yml/complete": {
            "sha256": "27a8d67d28e7c37496270963292e378b2f9afa3bafdf3f98948e101a0851c1aa"
        },
        "codeql.yml/analysis": {
            "sha256": "5300daffa1d898fdc862745f3c461d8849019db291bd08571cf518c2c4a6bb37"
        },
        "docs.yml/render": {
            "sha256": "0424e10468f0e170bf708893879b6d5ced83f7030cf77bf7f707edfde85363b4"
        },
        "pre-commit.yml/quality": {
            "sha256": "dd1bb9a7108f1605c3cebf8baf7134b4c3f6643feedc485b8483ec3024a7a237"
        },
        "pre-commit.yml/test-plan": {
            "sha256": "1eabc98774deb10a3c127eb8c61b296d676456465d457d8c6484b67973619cd5"
        },
        "pre-commit.yml/test-shard": {
            "sha256": "904913b73408af08e54391193b637e45128e07b36f1801eb297567351bcc0d02"
        },
        "pre-commit.yml/tests": {
            "sha256": "e3a8576cbf028e4f65619bf2f27b179e2fbe70c20c57dff1af1461144b94d62b"
        },
        "sbom.yml/inventory": {
            "sha256": "bdb9bf5ac2f809bc34fd9536617aaca0351897996dfcb7b3375c51f2cf8789f3"
        },
        "scorecard.yml/configuration": {
            "sha256": "5f213607b6292be4823930ffa884edc9b58924bcb10f9b8a0f03c1510094bd94"
        },
        "security-audit.yml/dependency": {
            "sha256": "6fc06a209be4740da625c3141e72239e475cd445535041ed09b6cf25072a7257"
        },
        "security-audit.yml/secrets": {
            "sha256": "562f28d5fcbbefce67099fcb16f1a7ecf1ce21da53a623bde7af3a32013844ba"
        },
        "security-audit.yml/static": {
            "sha256": "6e0217fabfa9953ebfd80de2a140421d27259b3789301043142ee3b5aff91879"
        },
        "security-audit.yml/workflow": {
            "sha256": "0b4b534811ded9174c1bc9acd9e8de82ed8b01d8994cb7dcf0571fa05151c416"
        },
    },
    "schema_revision": "emt.local-workflow-policy.v1",
    "workflows": {
        "pre-commit.yml": {
            "triggers": ["workflow_call", "workflow_dispatch"],
            "jobs": ["quality", "test-plan", "test-shard", "tests"],
        },
        "docs.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["render"]},
        "codeql.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["analysis"]},
        "security-audit.yml": {
            "triggers": ["workflow_call", "workflow_dispatch"],
            "jobs": ["dependency", "static", "secrets", "workflow"],
        },
        "sbom.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["inventory"]},
        "scorecard.yml": {
            "triggers": ["workflow_call", "workflow_dispatch"],
            "jobs": ["configuration"],
        },
        "ci.yml": {
            "triggers": ["push", "pull_request", "workflow_dispatch"],
            "jobs": [
                "pre-commit",
                "docs",
                "codeql",
                "security-audit",
                "sbom",
                "scorecard",
                "complete",
            ],
        },
    },
    "jobs": {
        "pre-commit.yml/quality": {
            "owner": "local-validation-maintainer",
            "category": 2,
            "needs": [],
            "command": "make quality",
        },
        "pre-commit.yml/test-plan": {
            "owner": "local-validation-maintainer",
            "category": 4,
            "needs": [],
            "command": "make test-plan",
        },
        "pre-commit.yml/test-shard": {
            "owner": "local-validation-maintainer",
            "category": 4,
            "needs": ["test-plan"],
            "command": "make test-shard",
        },
        "pre-commit.yml/tests": {
            "owner": "local-validation-maintainer",
            "category": 4,
            "needs": ["test-shard"],
            "command": "make test-coverage",
        },
        "docs.yml/render": {
            "owner": "local-validation-maintainer",
            "category": 9,
            "needs": [],
            "command": "make docs",
        },
        "codeql.yml/analysis": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make source-analysis",
        },
        "security-audit.yml/dependency": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make dependency-security",
        },
        "security-audit.yml/static": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make static-security",
        },
        "security-audit.yml/secrets": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make secret-scan",
        },
        "security-audit.yml/workflow": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make workflow-security",
        },
        "sbom.yml/inventory": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make sbom",
        },
        "scorecard.yml/configuration": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make supply-chain",
        },
        "ci.yml/pre-commit": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/pre-commit.yml",
        },
        "ci.yml/docs": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/docs.yml",
        },
        "ci.yml/codeql": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/codeql.yml",
        },
        "ci.yml/security-audit": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/security-audit.yml",
        },
        "ci.yml/sbom": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/sbom.yml",
        },
        "ci.yml/scorecard": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/scorecard.yml",
        },
        "ci.yml/complete": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": ["pre-commit", "docs", "codeql", "security-audit", "sbom", "scorecard"],
            "command": "aggregate_all_six",
        },
    },
    "actions": {
        "actions/cache/restore": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/cache/save": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "github/codeql-action/init": "1bd86f2fdb4b86187fa4059f16f31a3202acc9ea",
        "github/codeql-action/analyze": "1bd86f2fdb4b86187fa4059f16f31a3202acc9ea",
    },
    "python_version": "3.13.18",
    "job_timeout_minutes": 20,
    "workflow_max_bytes": 102400,
    "workflow_max_lines": 1000,
    "permissions": {},
    "concurrency_group": "${{ github.workflow }}-${{ github.ref }}",
    "cancel_in_progress": True,
}
