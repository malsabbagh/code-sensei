"""Golden and adversarial vectors for the standalone context records."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator

from code_sensei.context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest, _path
from code_sensei.context_contracts import validate_context_path_uniqueness
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import digest, loads

FIXTURES = Path(__file__).parent / "fixtures" / "context-v1"


class ContextContractTests(unittest.TestCase):
    def setUp(self):
        self.request_doc = loads((FIXTURES / "request.json").read_bytes())
        self.manifest_doc = loads((FIXTURES / "manifest.json").read_bytes())
        self.request = ContextRequest(self.request_doc)
        self.files = {"src/service.py": PinnedFile("a" * 64, 24), "src/client.py": None,
                      "tests/test_service.py": PinnedFile("b" * 64, 32)}

    def inventory(self):
        return PinnedInventory("app", "1" * 40, "2" * 40, self.files)

    def request_body(self, **changes):
        return {**{k: copy.deepcopy(v) for k, v in self.request_doc.items() if k != "digest"}, **changes}

    def rows(self):
        return [{k: v for k, v in row.items() if k != "id"} for row in self.manifest_doc["evidence"]]

    def seal(self, evidence=None, request=None):
        return SelectionManifest.seal(self.rows() if evidence is None else evidence,
                                      request=request or self.request, inventory=self.inventory())

    def test_golden_round_trip_and_package_resources(self):
        self.assertEqual(self.request.to_document(), self.request_doc)
        self.assertEqual(self.request_doc["digest"], "f00f1cc8a86db7755c5c4840fb6057e22725617eb4770d700e377216f1c19b36")
        result = SelectionManifest(self.manifest_doc, request=self.request, inventory=self.inventory())
        self.assertEqual(result, self.seal())
        self.assertEqual(result.to_document(), self.manifest_doc)
        self.assertEqual(self.manifest_doc["digest"], "066836bc2f37cd1685ebf4593fed99b07f42338baa03aa00a7cca5abe50db5bd")
        result.require_ready()
        directory = files("code_sensei.resources").joinpath("schemas", "context-v1")
        for name, example in (("context-request", self.request_doc), ("selection-manifest", self.manifest_doc)):
            schema = loads(directory.joinpath(name + ".schema.json").read_bytes())
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(example)
            validate_context_path_uniqueness(example)

    def test_packaged_path_rules_match_native_literal_paths(self):
        schemas = files("code_sensei.resources").joinpath("schemas", "context-v1")
        request = loads(schemas.joinpath("context-request.schema.json").read_bytes())
        manifest = loads(schemas.joinpath("selection-manifest.schema.json").read_bytes())
        for name in ("path", "scope_path"):
            self.assertEqual(request["$defs"][name], manifest["$defs"][name])
        validator = Draft202012Validator(request)
        rejected = (
            "", ".", "..", "../private", "src/../private", "./src", "src/./module.py",
            "/src", "src//module.py", "src//", "src\\module.py", "C:/src", "src/file:name",
            "~/src", "-src", "src/*", "src/a?.py", "src/[ab].py", "src/a\nb.py",
            "src/a\tb.py", "src/a\x00b.py", "src/a\u2028b.py",
            "src/.GiT/config", ".ENV.local", ".ssh", "src/AGENTS.MD", "src/Gemini.md",
        )
        accepted = (
            "src", "src/naïve work.py", "src/🧪.py", "src/-nested/~name",
            "src/.env-example", "src/AGENTS.md.example", "src/.../module.py",
        )
        cases = [(path, False) for path in rejected] + [(path, True) for path in accepted]
        scope_fields = ("read_scopes", "required_reads", "write_scopes")
        for field in (*scope_fields, "candidates", "include_hints", "edit_targets"):
            directory = field in scope_fields
            for path, expected in [*cases, ("src/nested/", directory)]:
                with self.subTest(field=field, path=path):
                    if expected:
                        self.assertEqual(_path(path, directory=directory), path)
                    else:
                        with self.assertRaises(CodeSenseiError):
                            _path(path, directory=directory)
                    value = [{"path": path, "operation": "modify"}] if field == "edit_targets" else [path]
                    self.assertEqual(validator.is_valid(self.request_doc | {field: value}), expected)
        evidence = Draft202012Validator(manifest)
        row = self.manifest_doc["evidence"][0]
        for path, expected in [*cases, ("src/nested/", False)]:
            with self.subTest(field="evidence.path", path=path):
                document = self.manifest_doc | {"evidence": [row | {"path": path}]}
                self.assertEqual(evidence.is_valid(document), expected)

    def test_packaged_request_requires_matching_git_object_widths(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "context-request.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        for commit_width, tree_width in ((40, 40), (64, 64), (40, 64), (64, 40)):
            with self.subTest(commit_width=commit_width, tree_width=tree_width):
                body = self.request_body(base_commit="1" * commit_width, base_tree="2" * tree_width)
                document = body | {"digest": digest(body)}
                if commit_width == tree_width:
                    self.assertEqual(ContextRequest(document), ContextRequest.seal(body))
                    validator.validate(document)
                else:
                    with self.assertRaises(CodeSenseiError):
                        ContextRequest(document)
                    self.assertFalse(validator.is_valid(document))

    def test_native_request_requires_one_edit_operation_per_path(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "context-request.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        targets = self.request_doc["edit_targets"]
        new_file = next(row for row in targets if row["operation"] == "create")
        for operation in ("create", "modify", "delete"):
            with self.subTest(operation=operation):
                repeated = new_file | {"operation": operation}
                body = self.request_body(edit_targets=[*targets, repeated])
                document = body | {"digest": digest(body)}
                same_row = operation == "create"
                self.assertEqual(validator.is_valid(document), not same_row)
                expected = "context_schema_invalid" if same_row else "context_duplicate"
                with self.assertRaises(CodeSenseiError) as portable:
                    validate_context_path_uniqueness(document)
                self.assertEqual(portable.exception.code, expected)
                with self.assertRaises(CodeSenseiError) as seal_error:
                    ContextRequest.seal(body)
                self.assertEqual(seal_error.exception.code, expected)
                with self.assertRaises(CodeSenseiError) as load_error:
                    ContextRequest(document)
                self.assertEqual(load_error.exception.code, expected)

    def test_manifest_evidence_rejects_repeated_rows_paths_and_identities(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        rows = self.manifest_doc["evidence"]
        excluded = next(row for row in rows if row["disposition"] == "excluded").copy()
        excluded["path"] = rows[0]["path"]
        excluded["id"] = digest({key: value for key, value in excluded.items() if key != "id"})
        for evidence, expected in (
            ([*rows, rows[0]], "context_schema_invalid"),
            ([*rows, excluded], "context_duplicate"),
            ([*rows, rows[0] | {"id": "0" * 64}], "context_duplicate"),
            ([rows[0], rows[1] | {"id": rows[0]["id"]}, *rows[2:]], "context_digest_mismatch"),
        ):
            with self.subTest(expected=expected):
                document = self.manifest_doc | {"evidence": evidence}
                document["digest"] = digest(document)
                self.assertEqual(validator.is_valid(document), expected != "context_schema_invalid")
                if expected != "context_digest_mismatch":
                    with self.assertRaises(CodeSenseiError) as portable:
                        validate_context_path_uniqueness(document)
                    self.assertEqual(portable.exception.code, expected)
                with self.assertRaises(CodeSenseiError) as refused:
                    SelectionManifest(document, request=self.request, inventory=self.inventory())
                self.assertEqual(refused.exception.code, expected)

    def test_packaged_selection_schema_rejects_remediation_for_ready_outcome(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        validator.validate(self.manifest_doc)
        contradictory = self.manifest_doc | {"remediation": ["supply_required_source"]}
        contradictory["digest"] = digest(contradictory)
        self.assertFalse(validator.is_valid(contradictory))
        with self.assertRaises(CodeSenseiError) as refused:
            SelectionManifest(contradictory, request=self.request, inventory=self.inventory())
        self.assertEqual(refused.exception.code, "context_schema_invalid")

    def test_packaged_selection_schema_requires_source_action_for_needs_evidence(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        request = ContextRequest.seal(self.request_body(allow_partial=False))
        for path, action in (("src/service.py", "supply_required_source"), ("src/client.py", "supply_candidate_source")):
            with self.subTest(path=path):
                rows = self.rows()
                missing = next(row for row in rows if row["path"] == path)
                missing.update(disposition="missing", reason="source_unavailable", coverage="unavailable",
                               sha256=None, bytes=0)
                manifest = self.seal(rows, request).to_document()
                self.assertEqual((manifest["outcome"], manifest["remediation"]), ("needs_evidence", [action]))
                validator.validate(manifest)
                SelectionManifest(manifest, request=request, inventory=self.inventory())

                for actions in ([], ["review_source_budget"], ["review_evidence_budget"]):
                    with self.subTest(actions=actions):
                        contradictory = manifest | {"remediation": actions}
                        contradictory["digest"] = digest(contradictory)
                        with self.assertRaises(CodeSenseiError):
                            SelectionManifest(contradictory, request=request, inventory=self.inventory())
                        self.assertFalse(validator.is_valid(contradictory))

    def test_packaged_schema_requires_complete_selected_evidence_with_digest(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        selected = next(row for row in self.manifest_doc["evidence"] if row["disposition"] == "selected")
        for changes in (
            {"coverage": "unavailable", "sha256": None}, {"coverage": "unavailable"}, {"coverage": "omitted"},
            {"sha256": None}, {"reason": "source_unavailable"}, {"reason": "not_selected"},
        ):
            with self.subTest(changes=changes):
                document = {**self.manifest_doc, "evidence": [selected | changes]}
                self.assertFalse(validator.is_valid(document))

    def test_packaged_schema_requires_unavailable_missing_evidence(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        rows = self.rows()
        required = next(row for row in rows if row["path"] == "src/service.py")
        required.update(disposition="missing", reason="source_unavailable",
                        coverage="unavailable", sha256=None, bytes=0)
        manifest = self.seal(rows).to_document()
        validator.validate(manifest)
        missing = next(row for row in manifest["evidence"] if row["disposition"] == "missing")
        for changes in ({"coverage": "complete"}, {"sha256": "a" * 64}, {"bytes": 1}, {"reason": "not_selected"}):
            with self.subTest(changes=changes):
                evidence = [row | changes if row == missing else row for row in manifest["evidence"]]
                self.assertFalse(validator.is_valid(manifest | {"evidence": evidence}))

    def test_packaged_schema_requires_omitted_excluded_evidence(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        validator.validate(self.manifest_doc)
        excluded = next(row for row in self.manifest_doc["evidence"] if row["disposition"] == "excluded")
        for changes in (
            {"coverage": "complete"}, {"coverage": "unavailable"}, {"sha256": "a" * 64}, {"bytes": 1},
            {"reason": "selected_for_task"}, {"reason": "source_unavailable"},
        ):
            with self.subTest(changes=changes):
                evidence = [row | changes if row == excluded else row for row in self.manifest_doc["evidence"]]
                self.assertFalse(validator.is_valid(self.manifest_doc | {"evidence": evidence}))

    def test_empty_required_file_can_be_selected(self):
        path = "tests/test_service.py"
        request = ContextRequest.seal(self.request_body(required_reads=[*self.request_doc["required_reads"], path]))
        pin = PinnedFile(hashlib.sha256(b"").hexdigest(), 0)
        self.files[path] = pin
        rows = self.rows()
        required = next(row for row in rows if row["path"] == path)
        required.update(reason="required_read", sha256=pin.sha256, bytes=pin.bytes)
        self.seal(rows, request).require_ready()

    def test_canonical_order_and_identity_boundaries(self):
        reordered = {key: list(reversed(value)) if isinstance(value, list) else value
                     for key, value in reversed(list(self.request_doc.items()))}
        self.assertEqual(ContextRequest(reordered), self.request)
        reordered = {**self.manifest_doc, "evidence": list(reversed(self.manifest_doc["evidence"]))}
        result = SelectionManifest(reordered, request=self.request, inventory=self.inventory())
        for _runtime in ({"cache_hit": True, "elapsed_ms": 1, "wire_digest": "1" * 64},
                         {"cache_hit": False, "elapsed_ms": 8, "wire_digest": "f" * 64}):
            self.assertEqual(result.to_document(), self.manifest_doc)

        for changes in ({"task_digest": "e" * 64}, {"acceptance_digest": "e" * 64}, {"attempt": 2},
                        {"stage": "ImplementationPlanner"},
                        {"policy": {"digest": "e" * 64, "scope_digest": "6" * 64}},
                        {"input_refs": [{"port": "plan", "digest": "e" * 64}]}):
            with self.subTest(changes=changes):
                altered = ContextRequest.seal(self.request_body(**changes))
                self.assertNotEqual(altered, self.request)
                self.assertNotEqual(self.seal(request=altered), result)

        changed = self.rows()
        test = next(row for row in changed if row["path"] == "tests/test_service.py")
        test.update(sha256="e" * 64)
        self.files[test["path"]] = PinnedFile("e" * 64, 32)
        self.assertNotEqual(self.seal(changed), result)
        test.update(disposition="excluded", sha256=None, bytes=0, reason="not_selected", coverage="omitted")
        self.assertNotEqual(self.seal(changed), result)

    def test_rejects_unknown_types_ambiguous_or_unauthorized_scope(self):
        for changes in (
            {"debug": "private"}, {"budget": {**self.request_doc["budget"], "debug": "private"}}, {"attempt": True},
            {"candidates": ["src/service.py", "src/service.py"]}, {"read_scopes": ["src", "src/"]},
            {"candidates": ["src/service.py", "other/private.py"]}, {"required_reads": ["other/private.py"]},
            {"candidates": ["src/service.py", "../private.py"]}, {"candidates": ["/private/file", "src/service.py"]},
            {"candidates": ["C:/private/file", "src/service.py"]}, {"include_hints": ["src/other.py"]},
            {"edit_targets": [{"path": "src/", "operation": "modify"}]}, {"write_scopes": ["src/", "other/"]},
            {"read_scopes": ["src/a/../", "tests/"]}, {"mode": "full"},
            {"index": {**self.request_doc["index"], "interface": "sensei.knowledge/0"}},
        ):
            with self.subTest(changes=changes), self.assertRaises(CodeSenseiError) as error:
                ContextRequest.seal(self.request_body(**changes))
            self.assertNotIn("private", str(error.exception.to_dict()))
        with self.assertRaises(CodeSenseiError):
            loads(b'{"mode":"full","mode":"selected"}')

    def test_rejects_forged_request_row_manifest_and_pins(self):
        with self.assertRaisesRegex(CodeSenseiError, "canonical record"):
            ContextRequest({**self.request_doc, "policy": {"digest": "0" * 64, "scope_digest": "6" * 64}})
        with self.assertRaisesRegex(CodeSenseiError, "canonical record"):
            SelectionManifest({**self.manifest_doc, "digest": "0" * 64}, request=self.request, inventory=self.inventory())
        altered = copy.deepcopy(self.manifest_doc)
        altered["evidence"][0]["id"] = "0" * 64
        altered["digest"] = digest(altered)
        with self.assertRaisesRegex(CodeSenseiError, "canonical row"):
            SelectionManifest(altered, request=self.request, inventory=self.inventory())
        with self.assertRaisesRegex(CodeSenseiError, "pinned request subject"):
            SelectionManifest(self.manifest_doc, request=self.request,
                              inventory=PinnedInventory("app", "1" * 40, "9" * 40, self.files))
        self.files["src/service.py"] = PinnedFile("0" * 64, 24)
        with self.assertRaisesRegex(CodeSenseiError, "complete pinned source"):
            self.seal()

    def test_required_and_edit_coverage_is_independently_checked(self):
        for occupied in ("src/report.py", "src/report.py/existing", "src"):
            with self.subTest(occupied=occupied), self.assertRaisesRegex(CodeSenseiError, "new-file target"):
                self.files[occupied] = None
                try:
                    self.seal()
                finally:
                    del self.files[occupied]
        request = ContextRequest.seal(self.request_body(required_reads=["src/"]))
        self.files["src/ignored.py"] = None
        with self.assertRaisesRegex(CodeSenseiError, "candidate set omits"):
            self.seal(request=request)
        rows = self.rows()
        service = next(row for row in rows if row["path"] == "src/service.py")
        service.update(disposition="excluded", sha256=None, bytes=0, reason="not_selected", coverage="omitted")
        with self.assertRaisesRegex(CodeSenseiError, "cannot be excluded"):
            self.seal(rows)
        service.update(disposition="missing", reason="source_unavailable", coverage="unavailable")
        result = self.seal(rows)
        self.assertEqual(result.redacted()["outcome"], "needs_evidence")
        with self.assertRaises(CodeSenseiError) as error:
            result.require_ready()
        self.assertEqual(error.exception.recovery, [{"action": "supply_required_source"}])
        forged = {**result.to_document(), "outcome": "ready", "remediation": []}
        forged["digest"] = digest(forged)
        with self.assertRaisesRegex(CodeSenseiError, "reported outcome"):
            SelectionManifest(forged, request=self.request, inventory=self.inventory())

    def test_partial_and_budget_block_are_non_admissible_and_redacted(self):
        resource = files("code_sensei.resources").joinpath("schemas", "context-v1", "selection-manifest.schema.json")
        validator = Draft202012Validator(loads(resource.read_bytes()))
        rows = self.rows()
        client = next(row for row in rows if row["path"] == "src/client.py")
        client.update(disposition="missing", reason="source_unavailable", coverage="unavailable")
        partial = self.seal(rows)
        self.assertEqual(partial.redacted(), {"outcome": "partial", "remediation": ["supply_candidate_source"],
                                             "counts": {"selected": 2, "excluded": 0, "missing": 1}})
        validator.validate(partial.to_document())
        with self.assertRaises(CodeSenseiError):
            partial.require_ready()
        unapproved = ContextRequest.seal(self.request_body(allow_partial=False))
        self.assertEqual(self.seal(rows, unapproved).redacted()["outcome"], "needs_evidence")
        small = ContextRequest.seal(self.request_body(budget={**self.request_doc["budget"], "max_source_bytes": 23}))
        blocked = self.seal(rows, small)
        self.assertEqual(blocked.redacted()["outcome"], "blocked")
        self.assertEqual(blocked.redacted()["remediation"], ["review_source_budget", "supply_candidate_source"])
        validator.validate(blocked.to_document())
        self.assertNotIn("src/", json.dumps(blocked.redacted()))

    def test_evidence_budget_counts_create_targets_with_source_rows(self):
        only_creates = {
            "read_scopes": [], "required_reads": [], "candidates": [], "include_hints": [],
            "edit_targets": [{"path": path, "operation": "create"} for path in ("src/new.py", "src/other.py")],
        }
        for rows, changes, items in (([], only_creates, 2), (self.rows(), {}, 4)):
            for limit, expected in ((items - 1, "blocked"), (items, "ready")):
                with self.subTest(source_rows=len(rows), limit=limit):
                    budget = self.request_doc["budget"] | {"max_evidence_items": limit}
                    request = ContextRequest.seal(self.request_body(budget=budget, **changes))
                    document = self.seal(rows, request).to_document()
                    self.assertEqual(len(document["evidence"]), len(rows))
                    self.assertEqual(document["outcome"], expected)
                    manifest = SelectionManifest(document, request=request, inventory=self.inventory())
                    if expected == "blocked":
                        with self.assertRaises(CodeSenseiError) as refused:
                            manifest.require_ready()
                        self.assertEqual(refused.exception.recovery, [{"action": "review_evidence_budget"}])
                        forged = document | {"outcome": "ready", "remediation": []}
                        forged["digest"] = digest(forged)
                        with self.assertRaisesRegex(CodeSenseiError, "reported outcome"):
                            SelectionManifest(forged, request=request, inventory=self.inventory())
                    else:
                        manifest.require_ready()

    def test_default_full_accounts_for_every_file_and_preserves_write_baselines(self):
        body = self.request_body(index=None, candidates=[], include_hints=[], allow_partial=False)
        del body["mode"]
        request = ContextRequest.seal(body)
        self.assertEqual(request.to_document()["mode"], "full")
        self.files["src/client.py"] = PinnedFile("d" * 64, 8)
        rows = self.rows()
        with self.assertRaisesRegex(CodeSenseiError, "cannot be excluded"):
            self.seal(rows, request)
        for row in rows:
            if row["path"] == "src/client.py":
                row.update(disposition="selected", sha256="d" * 64, bytes=8, coverage="complete")
            if row["path"] != "src/service.py":
                row["reason"] = "full_inventory"
        self.seal(rows, request).require_ready()
        self.files["src/more.py"] = PinnedFile("c" * 64, 2)
        with self.assertRaisesRegex(CodeSenseiError, "every permitted candidate"):
            self.seal(rows, request)
