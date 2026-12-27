<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
-->

# Coverage debt

The combined hosted coverage of `src/evidence_manifest_toolkit` and `tools`
must be 100 % of statements and branches. No file is omitted and no pattern is
excluded.

Twenty-five guards carry a `pragma: no cover` or `pragma: no branch`, because no
input reaches them: an earlier check already guarantees what they check. They
stay in the code in case that check changes, and are never removed for
coverage.

Each guard has an entry in `tests/fixtures/coverage_exclusions.json` and a test
that proves the behaviour it relies on. `tests/test_coverage_exclusions.py`
refuses any other exclusion, a changed function with an old entry and any
difference between the inventory and this table.

| File | Function | Why no input reaches the guard | Invariant test |
| --- | --- | --- | --- |
| `src/evidence_manifest_toolkit/_cli.py` | `_path` | The argument parser requires every path option that an operation reads and refuses the command before the operation starts. | `test_the_parser_requires_every_path_that_an_operation_reads` |
| `src/evidence_manifest_toolkit/_closure.py` | `traverse_closure` | A cycle would need a document that contains its own SHA-256 digest. Every document's bytes are compared with its reference before its own references are followed. | `test_no_document_contains_its_own_digest` |
| `src/evidence_manifest_toolkit/_detached_admission.py` | `_resolve` | The admission refuses a policy whose extractor pointers are not absolute before it reads any content. | `test_each_policy_defect_refuses_policy_invalid` |
| `src/evidence_manifest_toolkit/_directory_publication.py` | `renameat2` | The tests run on Linux. Any other platform lacks `renameat2`, and the next statement gives a C library without it the same refusal. | `test_a_c_library_without_renameat2_is_unsupported` |
| `src/evidence_manifest_toolkit/_directory_publication.py` | `publish_directory` | Only a failed open of the parent leaves the descriptor negative. That failure leaves the block as an exception, which coverage does not count as an exit of this branch. | `test_a_missing_parent_directory_is_a_storage_refusal` |
| `src/evidence_manifest_toolkit/_format_sources.py` | `validate_fixed_source` | The format states the closed reference form at the end of each of its paths and refuses any other value before. | `test_every_fixed_reference_path_ends_at_the_closed_reference_form` |
| `src/evidence_manifest_toolkit/_json.py` | `_validate_decoded` | The JSON decoder gives every object member a string name. | `test_the_parser_yields_only_json_values` |
| `src/evidence_manifest_toolkit/_json.py` | `_validate_decoded` | The JSON decoder yields only null, Booleans, number tokens, strings, arrays and objects, and each of them is handled before. | `test_the_parser_yields_only_json_values` |
| `src/evidence_manifest_toolkit/_json.py` | `canonicalize_json` | The strict parser already refuses each number and string that has no RFC 8785 form. | `test_a_value_without_a_canonical_form_is_refused_by_the_parser` |
| `src/evidence_manifest_toolkit/_policy_selection.py` | `acquire_policy_selection` | A missing or invalid policy was returned or refused before, so a policy that reaches the comparison has a parsed declaration. The condition narrows the type. | `test_only_a_missing_policy_has_no_declaration` |
| `src/evidence_manifest_toolkit/_reference_paths.py` | `select_positions` | When every instance is required, each step refuses an absent, null or empty value itself, so the walk selects a position or has already refused. | `test_a_required_path_ends_at_a_position_or_a_refusal` |
| `src/evidence_manifest_toolkit/_schema_paths.py` | `validate_schema_path` | The expansion that supplies the nodes leaves out Boolean schemas. The condition narrows the type. | `test_a_boolean_schema_offers_no_position` |
| `src/evidence_manifest_toolkit/_schema_paths.py` | `validate_schema_path` | The expansion that supplies the nodes leaves out Boolean schemas. The condition narrows the type. | `test_a_boolean_schema_offers_no_position` |
| `src/evidence_manifest_toolkit/_signing_authority.py` | `signing_public_key` | A control link that is neither missing nor refused has a reference and a document. The condition narrows the types. | `test_a_control_link_needs_an_admitted_field_and_digest` |
| `src/evidence_manifest_toolkit/_signing_authority.py` | `signing_public_key` | The trust state already authenticated every delegated certificate with the same key and envelopes and refused a failure. | `test_a_certificate_without_its_root_envelope_delegates_nothing` |
| `src/evidence_manifest_toolkit/_software_sources.py` | `_history` | A repeated table would need to contain its own SHA-256 digest. Every table's bytes are compared with its reference before its predecessor is read. | `test_no_software_table_precedes_itself` |
| `src/evidence_manifest_toolkit/_successor_configuration.py` | `decode_successor_trust` | The caller grammar applies the same UTC check to the field before the value is constructed. | `test_the_caller_grammar_refuses_every_instant_that_utc_refuses` |
| `src/evidence_manifest_toolkit/_successor_envelopes.py` | `parse_successor_statement` | The statement grammar states the same three forms and refuses any other text before. | `test_the_statement_grammar_refuses_every_text_outside_the_identifier_forms` |
| `src/evidence_manifest_toolkit/_successor_signing_request.py` | `validate_successor_signing_request` | The statement grammar states the same form of a key identifier and refuses any other text before. | `test_the_statement_grammar_refuses_every_text_outside_the_identifier_forms` |
| `src/evidence_manifest_toolkit/_successor_trust.py` | `_validate` | The caller grammar states the same decimal form and refuses any other text before. | `test_the_caller_grammar_refuses_every_floor_that_is_no_decimal` |
| `src/evidence_manifest_toolkit/_verification_report.py` | `compose_verification_report` | The claim schema requires the record reference of an independently reproduced claim, and an inventory that violates the schema has no obligations. The condition narrows the type. | `test_a_reproduced_claim_without_a_record_reference_has_no_obligations` |
| `tools/local_scaffold/provenance.py` | `verify` | The walk that supplies the names never enters the private document directory. | `test_the_owned_tree_never_names_a_private_document` |
| `tools/vendor_rfc8785.py` | `build_wheel` | The digest of the whole upstream wheel is checked first, which fixes its members. | `test_another_source_or_name_builds_nothing` |
| `tools/vendor_rfc8785.py` | `build_wheel` | The digest of the whole upstream wheel is checked first, which fixes its implementation. | `test_another_source_or_name_builds_nothing` |
| `tools/vendor_rfc8785.py` | `build_wheel` | The digest of the whole upstream wheel is checked first, which fixes the corrected implementation. | `test_another_source_or_name_builds_nothing` |
