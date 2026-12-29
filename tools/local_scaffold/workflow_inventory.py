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
    """One owned job and its fixed command, action or same-revision reusable call."""

    owner: str
    category: int
    needs: list[str]
    command: str
    uses: str
    interpreters: list[str]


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
        "ci.yml": {"sha256": "bee4a8b9d8ecf1ff5cb8dd4781f8f888c81e0c8ab78c9570e3b3242cce1e34a0"},
        "codeql.yml": {
            "sha256": "174605386943b6a3769162725e320552746eb09265bcf57e47a8b2f747d77c79"
        },
        "dependency-review.yml": {
            "sha256": "e0fa11e69563e308035739025f946cb464aeb2f392a53d6477b12892d64a7956"
        },
        "interpreters.yml": {
            "sha256": "a08f37b6860af379b3bc0089da2d5aedc68e02dfd79866bed5a70364174196aa"
        },
        "docs.yml": {"sha256": "7c83b8bd3fe23ff7bd5ff5ebc8d1a5405824ef7d0d7c1945aedbaa428011dfdc"},
        "link-check.yml": {
            "sha256": "14962a9f102da46513f67d8edee27b840eff2bf3ffc8384e94f053231626ed15"
        },
        "pre-commit.yml": {
            "sha256": "d1af3c2026141cc4ebb0cdc8896e7e7b43d31020e63d29008cc00c611e672df8"
        },
        "sbom.yml": {"sha256": "c95d08ec0f2db78693fff8948db5bc5a96c8ec6e3537feb39b4a263680e98b35"},
        "scorecard.yml": {
            "sha256": "ce116e59375a8d2df21d81950c7bac67f5c8ee3679b71acec9fd3599da7a11f1"
        },
        "security-audit.yml": {
            "sha256": "8ec10a5e857fba7c430f753dac228680e09ebe27e21612deb84e986db70b026d"
        },
    },
    "platform": "github.com",
    "step_inputs_sha256": {
        "ci.yml/complete": {
            "sha256": "8080034c58687daacb2c8e724aa227058546584e06458be792e75e370fba6886"
        },
        "codeql.yml/analysis": {
            "sha256": "d47db5016ade799f9ec2bb41ab0a4414080b83b3e77f4077427183beaadf15ca"
        },
        "dependency-review.yml/review": {
            "sha256": "5c73e68c641144d1b68848ea88f4697c8f6bdc77bf9033ead90e80a5929d3c04"
        },
        "interpreters.yml/tests": {
            "sha256": "e2a080cf1b45ee2238ba210d766f32d3e73d3ecc225aa24ad148468775dc1b1e"
        },
        "docs.yml/render": {
            "sha256": "54750b22d2fefc9a672a07804c626876487c1aae0ebc4677f0d69c3e742c18bd"
        },
        "link-check.yml/links": {
            "sha256": "81ff8263a6cee53a4755e2bd283055f091e8968fd23737e6d524f2e230ac36e5"
        },
        "pre-commit.yml/quality": {
            "sha256": "25d1a236805cdb7332608e3e9d0c9c1b7e942a57a6ba28be8bad4b762a8f71a9"
        },
        "pre-commit.yml/test-plan": {
            "sha256": "c90155fce45c14fc91b83d5bb7996ee8f5eeafef666162aa3f437f51e53f5fe1"
        },
        "pre-commit.yml/test-shard": {
            "sha256": "8ff9b644c49264b9c4785bc61978937fe95fdb42604c453afc33bbd7499ffea4"
        },
        "pre-commit.yml/tests": {
            "sha256": "337a10a48571421969398e00697f912e44fe70783602038fe1f1d6b46c69291b"
        },
        "sbom.yml/inventory": {
            "sha256": "16ad7f5a687d3ecad02b9c30bc312690b800e485983a545cf7f49c65e0958c4e"
        },
        "scorecard.yml/configuration": {
            "sha256": "c52256bba3b49557728610786978d2dd7d53cd74d1b31df25664c51fec35aaba"
        },
        "security-audit.yml/dependency": {
            "sha256": "9fa738515c941889b01f3fccd161684eb1584f462dd1531f441fc3a6638b2a54"
        },
        "security-audit.yml/rules": {
            "sha256": "3614bdef7d487886d317ef386ea84ee0012120288394c55b4ddf5d32c827ac00"
        },
        "security-audit.yml/secrets": {
            "sha256": "f072a0c67eb6ada7cdbe2f318aaab5a242fc78109e716c9fa1e5db9d96897d4e"
        },
        "security-audit.yml/static": {
            "sha256": "687ef56ecb24114c6e3f06a621e74a8197ba917c89a7d6498dcf49ec8dc4cd59"
        },
        "security-audit.yml/workflow": {
            "sha256": "c5238fda6be0ff96b9f009fd049e93ccc25f35f6a781fa3ea5fcca858d074ab4"
        },
    },
    "schema_revision": "emt.local-workflow-policy.v1",
    "workflows": {
        "pre-commit.yml": {
            "triggers": ["workflow_call", "workflow_dispatch"],
            "jobs": ["quality", "test-plan", "test-shard", "tests"],
        },
        "interpreters.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["tests"]},
        "docs.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["render"]},
        "dependency-review.yml": {"triggers": ["pull_request"], "jobs": ["review"]},
        "link-check.yml": {"triggers": ["schedule", "workflow_dispatch"], "jobs": ["links"]},
        "codeql.yml": {"triggers": ["workflow_call", "workflow_dispatch"], "jobs": ["analysis"]},
        "security-audit.yml": {
            "triggers": ["workflow_call", "workflow_dispatch"],
            "jobs": ["dependency", "static", "secrets", "workflow", "rules"],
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
                "interpreters",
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
        "interpreters.yml/tests": {
            "owner": "local-validation-maintainer",
            "category": 4,
            "needs": [],
            "command": "make interpreter-tests",
            "interpreters": ["3.14.11", "3.15.3"],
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
        "security-audit.yml/rules": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "make code-rules",
        },
        "link-check.yml/links": {
            "owner": "local-validation-maintainer",
            "category": 9,
            "needs": [],
            "command": "make link-check",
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
        "ci.yml/interpreters": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [],
            "uses": "$/.github/workflows/interpreters.yml",
        },
        "dependency-review.yml/review": {
            "owner": "local-validation-maintainer",
            "category": 8,
            "needs": [],
            "command": "actions/dependency-review-action",
        },
        "ci.yml/complete": {
            "owner": "local-validation-maintainer",
            "category": 1,
            "needs": [
                "pre-commit",
                "docs",
                "codeql",
                "security-audit",
                "sbom",
                "scorecard",
                "interpreters",
            ],
            "command": "aggregate_all",
        },
    },
    "actions": {
        "actions/cache/restore": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/cache/save": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/dependency-review-action": "bbc44d14a204704ccc493733616cd1e93a0321ec",
        "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "github/codeql-action/init": "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
        "github/codeql-action/analyze": "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
        "step-security/harden-runner": "2729a7c62761011636927c1fdd6ae297c79cf96c",
    },
    "python_version": "3.13.18",
    "job_timeout_minutes": 20,
    "workflow_max_bytes": 102400,
    "workflow_max_lines": 1000,
    "permissions": {},
    "concurrency_group": "${{ github.workflow }}-${{ github.ref }}",
    "cancel_in_progress": True,
}
