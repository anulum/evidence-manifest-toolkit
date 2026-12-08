# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — evidence core contract, version 3

"""Bind every value the evidence core contract page, version 3, states to the source that implements it.

The page `docs/contracts/evidence-core-v3.md` adds section 5, scoped admission of detached assertions. Each test reads
the implementing source (a schema file, a module constant or call read from its syntax tree, the package's exported
names or a dataclass's fields) and requires the page to state exactly that value. A change on either side without the
other fails.

Versions 1 and 2 are frozen: their pages, conformance packs and contract tests keep their recorded bytes, and this
file checks that they do.
"""

import ast
import dataclasses
import hashlib
import json
import re

import pytest
from packaging.version import Version

import evidence_manifest_toolkit as toolkit
from tests.conftest import SOURCE

PAGE = SOURCE / "docs" / "contracts" / "evidence-core-v3.md"
PACKAGE = SOURCE / "src" / "evidence_manifest_toolkit"
SCHEMAS = PACKAGE / "_schemas"
MODULE = PACKAGE / "_detached_admission.py"
PACK = SOURCE / "conformance" / "evidence-core" / "v3" / "vectors.json"
VERSION_THREE_SCHEMAS = (
    "signed_statement_v2",
    "assertion_policy",
    "assertion_grant",
    "admission_receipt",
)


def page_text() -> str:
    """Return the contract page's text.

    Returns
    -------
    str
        The complete page as UTF-8 text.
    """
    return PAGE.read_text(encoding="utf-8")


def module_tree() -> ast.Module:
    """Return the syntax tree of the module that implements section 5.

    Returns
    -------
    ast.Module
        The parsed ``_detached_admission`` module.
    """
    return ast.parse(MODULE.read_text(encoding="utf-8"))


def module_constant(name: str) -> object:
    """Return the literal value assigned once to a module-level name of the admission module.

    Parameters
    ----------
    name : str
        The module-level name assigned once to a literal.

    Returns
    -------
    object
        The literal value.

    Raises
    ------
    AssertionError
        The name is not assigned exactly once at module level.
    """
    values = [
        statement.value
        for statement in module_tree().body
        if isinstance(statement, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == name for target in statement.targets)
    ]
    assert len(values) == 1, f"{name} is not assigned exactly once in {MODULE.name}"
    return ast.literal_eval(values[0])


def schema(name: str) -> dict[str, object]:
    """Return one packaged schema decoded from JSON.

    Parameters
    ----------
    name : str
        The schema file's stem under ``_schemas``.

    Returns
    -------
    dict[str, object]
        The decoded schema document.
    """
    decoded: dict[str, object] = json.loads((SCHEMAS / f"{name}.json").read_bytes())
    return decoded


@pytest.mark.parametrize("name", VERSION_THREE_SCHEMAS)
def test_the_page_states_each_new_schema_file_digest_and_identifier(name: str) -> None:
    """The stated SHA-256, ``$id`` and path of each version 3 schema equal the packaged file's."""
    text = page_text()
    digest = hashlib.sha256((SCHEMAS / f"{name}.json").read_bytes()).hexdigest()
    identifier = schema(name)["$id"]
    assert isinstance(identifier, str) and identifier.startswith("urn:gotm:schema:")
    row = f"| `src/evidence_manifest_toolkit/_schemas/{name}.json` | `{identifier}` | `{digest}` |"
    assert row in text


def test_the_module_schema_identifiers_are_the_schema_files_own() -> None:
    """The statement, policy and receipt identifiers the operation checks are the packaged ``$id`` values."""
    prefix = "urn:gotm:schema:"
    assert prefix + str(module_constant("STATEMENT_SCHEMA")) == schema("signed_statement_v2")["$id"]
    assert prefix + str(module_constant("POLICY_SCHEMA")) == schema("assertion_policy")["$id"]
    assert prefix + str(module_constant("RECEIPT_SCHEMA")) == schema("admission_receipt")["$id"]


@pytest.mark.parametrize("name", ["_STATEMENT_PREFIX", "_RECEIPT_PREFIX"])
def test_each_message_prefix_matches_the_module(name: str) -> None:
    """Each signed message prefix the page states is the module's, ending in one line feed."""
    prefix = module_constant(name)
    assert isinstance(prefix, bytes) and prefix.endswith(b"\n") and prefix.count(b"\n") == 1
    assert f"`{prefix[:-1].decode('ascii')}`, one line feed" in page_text()


STAGE_ROW = re.compile(r"^\| (\d+) \| (.+) \| (.+) \|$")


def stage_table() -> list[tuple[int, list[str]]]:
    """Return the page's stage table as stage numbers and the refusal codes of each.

    Returns
    -------
    list of tuple
        For each row in page order, the stage number and its refusal codes in stated order.
    """
    rows = []
    for line in page_text().splitlines():
        match = STAGE_ROW.match(line)
        if match is not None:
            stage, _, refusals = match.groups()
            rows.append((int(stage), re.findall(r"`([a-z_]+)`", refusals)))
    return rows


def code_parameters(tree: ast.Module) -> dict[str, int]:
    """Return, for each callable of the module that takes a refusal code, the code's argument position.

    Parameters
    ----------
    tree : ast.Module
        The parsed admission module.

    Returns
    -------
    dict[str, int]
        Function name, or class name for an ``__init__``, to the positional index of its ``code`` or ``stage``
        parameter, counted without ``self``.
    """
    positions: dict[str, int] = {}
    for node in tree.body:
        functions = [(node.name, node)] if isinstance(node, ast.FunctionDef) else []
        if isinstance(node, ast.ClassDef):
            functions = [
                (node.name, member)
                for member in node.body
                if isinstance(member, ast.FunctionDef) and member.name == "__init__"
            ]
        for name, function in functions:
            names = [argument.arg for argument in function.args.args if argument.arg != "self"]
            for parameter in ("code", "stage"):
                if parameter in names:
                    positions[name] = names.index(parameter)
    return positions


def refusal_codes_in_source() -> set[str]:
    """Return every code the module refuses with, wherever a literal code enters the module.

    Returns
    -------
    set of str
        Each literal passed as the ``code`` or ``stage`` argument of a module callable (``_Refusal``, ``_keep`` and
        the helpers that refuse on their caller's behalf), and each literal assigned to a local ``code``.
    """
    tree = module_tree()
    positions = code_parameters(tree)
    assert {"_Refusal", "_keep"} <= set(positions)
    codes: set[str] = set()
    for node in ast.walk(tree):
        literals: list[ast.expr] = []
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in positions
        ):
            index = positions[node.func.id]
            literals += node.args[index : index + 1]
            literals += [
                keyword.value for keyword in node.keywords if keyword.arg in ("code", "stage")
            ]
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "code" for target in node.targets
        ):
            literals.append(node.value)
        codes.update(
            literal.value
            for literal in literals
            if isinstance(literal, ast.Constant) and isinstance(literal.value, str)
        )
    return codes


def test_the_stage_table_runs_from_zero_to_twelve_and_only_the_last_stage_admits() -> None:
    """Thirteen consecutive stages; every stage but the last names at least one refusal."""
    rows = stage_table()
    assert [stage for stage, _ in rows] == list(range(13))
    assert all(codes for _, codes in rows[:-1])
    assert rows[-1][1] == []


def test_the_stage_table_names_exactly_the_codes_the_module_refuses_with() -> None:
    """Each refusal code appears once in the table, and the table's set is the source's set."""
    named = [code for _, codes in stage_table() for code in codes]
    assert len(named) == len(set(named)) == 19
    assert set(named) == refusal_codes_in_source()


def test_the_trust_classes_match_the_module() -> None:
    """Version 3 supports the software class; the two other known classes are named as refused."""
    supported = module_constant("SUPPORTED_CLASSES")
    known = module_constant("KNOWN_CLASSES")
    assert supported == ("software",)
    assert isinstance(known, tuple) and set(known) - set(supported) == {"delegated", "unsigned"}
    text = page_text()
    assert "Version 3 admits the software class only." in text
    assert "A delegated or unsigned caller refuses with `unsupported_trust_class`" in text


def test_the_purposes_match_the_module_and_the_statement_schema() -> None:
    """The page lists the statement purposes in the module's order, which the schema's enum repeats."""
    purposes = module_constant("PURPOSES")
    assert isinstance(purposes, tuple)
    properties = schema("signed_statement_v2")["properties"]
    assert isinstance(properties, dict) and properties["purpose"] == {"enum": list(purposes)}
    stated = ", ".join(f"`{purpose}`" for purpose in purposes[:-1]) + f" and `{purposes[-1]}`"
    assert f"The purposes are {stated}." in " ".join(page_text().split())


def test_the_operation_and_its_value_types_are_exported_under_the_page_names() -> None:
    """The page names the operation and its two value types, and the package exports each of them."""
    text = page_text()
    for name in ("admit_detached_assertion", "AdmissionExpectation", "AdmissionDecision"):
        assert f"`{name}`" in text
        assert name in toolkit.__all__


@pytest.mark.parametrize(
    ("value_type", "heading"),
    [(toolkit.AdmissionExpectation, "expectation"), (toolkit.AdmissionDecision, "decision")],
)
def test_the_page_lists_each_value_types_fields_in_order(value_type: type, heading: str) -> None:
    """The page's field list for each value type is the dataclass's field list, in order."""
    fields = [field.name for field in dataclasses.fields(value_type)]
    stated = ", ".join(f"`{name}`" for name in fields)
    assert f"The {heading} fields are, in order: {stated}." in " ".join(page_text().split())


def test_the_pack_named_by_the_page_is_the_version_three_pack() -> None:
    """The page names the pack, and the pack names this contract and this operation."""
    assert "`conformance/evidence-core/v3/vectors.json`" in page_text()
    pack = json.loads(PACK.read_bytes())
    assert pack["contract"] == "docs/contracts/evidence-core-v3.md" and pack["version"] == 3
    assert pack["operation"] == "admit_detached_assertion"


def test_the_page_states_its_non_claims() -> None:
    """The page says it is no capability claim, no freeze by itself, no verdict and no qualification."""
    text = page_text()
    assert "It is a specification, not a capability claim." in text
    assert "Being written here does not freeze the contract." in text
    assert "It does not give any domain a verdict." in text
    assert "It does not qualify a clock, a root or a policy." in text


FROZEN_EARLIER_VERSIONS = {
    "docs/contracts/evidence-core-v1.md": "33edc6b44a1b5f8086ee877ffa37191bd8878a28476b902c4582d902ebc1f35a",
    "conformance/evidence-core/v1/vectors.json": "0ab38dfbb46e0974868bf9e291926dc779301f8ceda741bbc35c8ea8649a665f",
    "conformance/evidence-core/v1/signed-statements.json": (
        "5bdb949f69304a78a100df442bd04a3c6bc0be0b624a6846015223474666df8d"
    ),
    "tests/test_evidence_core_contract.py": "ce79c6a17417ee3358cc04b6648b4d5a2d4ba47b621584d57202d2f476ae71f2",
    "docs/contracts/evidence-core-v2.md": "087a742118439e30fe33123d86b41b6ba059077f58e757c844f4e08f1dd16789",
    "conformance/evidence-core/v2/vectors.json": "0fd1c85755adfd21884cb27d41cfd3bd6a38f82e937e1c848bd96b649a81c00b",
    "tests/test_evidence_core_conformance_vectors_v2.py": (
        "dcc0ae1bfc59f0cdbfe53bdb8ca93a0fb3dd53ae9ffb4649ca1ea05e380a33be"
    ),
}


@pytest.mark.parametrize("path", sorted(FROZEN_EARLIER_VERSIONS))
def test_the_frozen_earlier_versions_keep_their_recorded_bytes(path: str) -> None:
    """Versions 1 and 2 keep the bytes they had at the version 2 freeze commit ``8d76a839``."""
    assert hashlib.sha256((SOURCE / path).read_bytes()).hexdigest() == FROZEN_EARLIER_VERSIONS[path]


V2_CONTRACT_TEST = "tests/test_evidence_core_contract_v2.py"
V2_CONTRACT_TEST_AT_FREEZE = "7fd84084bf581a56be21f1d96aa955d1c0439b8ccf66495a8fcede387f52546c"
V2_RELEASE_CHECK_AT_FREEZE = '    assert version is not None and version.group(1) == "0.0.0.dev1"\n'
V2_RELEASE_CHECK_HISTORICAL = """    assert (
        version is not None
        and version.group(1) != "0.0.0.dev0"
        and "becomes `0.0.0.dev1`, which implements version 2"
        in " ".join((SOURCE / "CHANGELOG.md").read_text(encoding="utf-8").split())
    )
"""


def test_the_version_two_contract_test_differs_from_its_frozen_bytes_only_in_its_release_check() -> (
    None
):
    """The version 2 contract test carries one erratum, and putting the frozen line back restores its frozen bytes.

    Notes
    -----
    At the freeze the test required the live package version to be ``0.0.0.dev1``, which no later release can
    satisfy. The erratum checks the historical statement instead: the changelog says ``0.0.0.dev1`` implements
    version 2, and the live version is not the earlier ``0.0.0.dev0``. Nothing else in the file changes.
    """
    text = (SOURCE / V2_CONTRACT_TEST).read_text(encoding="utf-8")
    assert text.count(V2_RELEASE_CHECK_HISTORICAL) == 1
    assert V2_RELEASE_CHECK_AT_FREEZE not in text
    restored = text.replace(V2_RELEASE_CHECK_HISTORICAL, V2_RELEASE_CHECK_AT_FREEZE)
    assert hashlib.sha256(restored.encode("utf-8")).hexdigest() == V2_CONTRACT_TEST_AT_FREEZE


def test_the_page_and_the_changelog_name_the_one_version_two_erratum() -> None:
    """Neither public text claims that every version 2 artefact kept its bytes; both name erratum R1.

    Notes
    -----
    The version 2 contract test changed in exactly one release check. A statement that all version 2 artefacts are
    unchanged would contradict the repository, so the page and the changelog state that one exception.
    """
    exception = "except one release check of the version 2 contract test (erratum R1)"
    page = " ".join(page_text().split())
    changelog = " ".join((SOURCE / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert exception in page and exception in changelog
    assert "every version 1 and version 2 artefact." not in page
    assert "contract tests keep their recorded bytes." not in changelog


def test_the_page_states_what_changed_and_which_release_implements_it() -> None:
    """The page names the change from version 2 and the release that implements version 3.

    Notes
    -----
    The release statement is historical: a later release still has ``0.0.0.dev2`` implementing version 3, so the
    live package version is only required not to be earlier than it.
    """
    text = page_text()
    assert "## What changed from version 2" in text
    assert "Package `0.0.0.dev2` implements version 3" in text
    changelog = " ".join((SOURCE / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert "`0.0.0.dev2`, which implements version 3" in changelog
    pyproject = (SOURCE / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"$', pyproject, re.MULTILINE)
    assert version is not None and Version(version.group(1)) >= Version("0.0.0.dev2")
