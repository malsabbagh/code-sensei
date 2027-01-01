"""Held-out ranking outcomes and native scope, mandatory and pin controls."""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import test_context_components as component_tests

from code_sensei import context_semantic as semantic
from code_sensei import staged_evidence
from code_sensei.context_contracts import ContextRequest
from code_sensei.context_semantic import preview_ranking
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import screen_sensitive_text

ENTRY, LIBRARY, PATHS, SOURCES = (
    component_tests.ENTRY, component_tests.LIBRARY, component_tests.PATHS, component_tests.SOURCES,
)


def load_tests(_loader, tests, _pattern):
    return unittest.TestSuite() if Path(__file__).parent.name == "installed-tests" else tests


class SemanticControls(unittest.TestCase):
    def setUp(self):
        from evaluation import context_benchmark, context_semantic

        self.benchmark = context_benchmark
        self.evaluation = context_semantic
        fixture = component_tests.OptionalComponentTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.subject = fixture.request
        evidence = tuple(context_benchmark.Evidence(path, content) for path, content in SOURCES.items())
        self.record = context_semantic.pin_ranking("semantic", self.subject, evidence, {ENTRY}, {LIBRARY: 9})

    def preview(self, value=None, **overrides):
        raw, pin = self.evaluation.receipt(self.record if value is None else value)
        return preview_ranking(self.subject, **{
            "repository": self.fixture.repo, "native": self.fixture.native, "raw": raw, "pin": pin,
            "measure_wire": lambda rows: sum(len(row["content"].encode()) for row in rows),
            **overrides,
        })

    def test_good_record_selects_whole_files_and_mandatory_source_first(self):
        result = self.preview()
        self.assertEqual(result.paths, PATHS)
        self.assertEqual(result.source_bytes, sum(len(content.encode()) for content in SOURCES.values()))
        self.assertEqual(result.redacted()["omitted"], 0)
        self.assertEqual(result.redacted()["effect_outcome"], "not_sent")
        self.assertNotIn(ENTRY, repr(result.redacted()))
        self.assertEqual(self.preview(measure_wire=lambda rows: 4000 + len(rows) * 60).paths, (ENTRY,))
        self.assertEqual(self.preview(measure_wire=lambda _: 4097).reason, "capacity")
        self.assertEqual(self.preview(max_optional_files=0).paths, (ENTRY,))
        self.assertEqual(self.preview(max_optional_files=1).paths, PATHS)
        for invalid in (-1, False, 0.5):
            self.assertEqual(self.preview(max_optional_files=invalid).status, "hold")
        self.assertEqual(self.preview(raw=None).status, "skipped")
        self.assertEqual(self.preview(raw=None, required=True).status, "hold")
        outdated = {**self.record, "schema": "code.context-rank-replay/0"}
        self.assertEqual(self.preview(outdated).reason, "incompatible")

    def test_ineligible_optional_bodies_do_not_consume_verification_allowance(self):
        required_bytes = len(SOURCES[ENTRY].encode())
        for condition in ("zero_score", "item_budget", "source_budget"):
            with self.subTest(condition=condition):
                budget = dict(self.fixture.subject["budget"])
                if condition == "source_budget":
                    budget["max_source_bytes"] = required_bytes
                elif condition == "item_budget":
                    budget["max_evidence_items"] = 1
                subject = ContextRequest.seal({**self.fixture.subject, "budget": budget})
                native = replace(self.fixture.native, request_digest=subject.to_document()["digest"],
                                 optional_paths=())
                rows = [
                    {**row, "score": 0} if condition == "zero_score" else row
                    for row in self.record["candidates"]
                ]
                record = {**self.record, "request": native.request_digest,
                          "candidates": sorted(rows, key=lambda row: (-row["score"], row["path"]))}
                raw, pin = self.evaluation.receipt(record)
                with (
                    patch("code_sensei.context_components._MAX_VERIFY_BYTES", required_bytes),
                    patch.object(semantic, "_verified_source", wraps=semantic._verified_source) as read,
                ):
                    preview = preview_ranking(
                        subject, repository=self.fixture.repo, native=native, raw=raw, pin=pin,
                        measure_wire=lambda rows: sum(len(row["content"].encode()) for row in rows),
                    )
                if condition == "item_budget":
                    self.assertEqual((preview.status, preview.reason, preview.paths), ("hold", "capacity", ()))
                    read.assert_not_called()
                    continue
                self.assertEqual((preview.status, preview.paths, preview.omitted_count),
                                 ("selected", (ENTRY,), 1))
                self.assertEqual([call.args[1] for call in read.call_args_list], [ENTRY])

    def test_ranking_still_requires_every_tree_oid_and_verified_selected_hashes(self):
        for path, field, optional_score in (
            (LIBRARY, "blob", 0), (ENTRY, "sha256", 0), (LIBRARY, "sha256", 9),
        ):
            with self.subTest(path=path, field=field):
                rows = []
                for row in self.record["candidates"]:
                    modified = {**row, "score": optional_score if row["path"] == LIBRARY else 0}
                    if row["path"] == path:
                        modified[field] = "0" * len(row[field])
                    rows.append(modified)
                record = {**self.record, "candidates": sorted(rows, key=lambda row: (-row["score"], row["path"]))}
                result = self.preview(record)
                self.assertEqual((result.status, result.reason, result.paths), ("hold", "stale", ()))

    def test_body_must_match_git_oid_even_if_its_ranking_digest_matches(self):
        record = {**self.record, "candidates": [dict(row) for row in self.record["candidates"]]}
        candidate = next(row for row in record["candidates"] if row["path"] == LIBRARY)
        body = SOURCES[LIBRARY].replace("trim", "copy").encode()
        candidate["sha256"] = hashlib.sha256(body).hexdigest()
        git = semantic._git

        def changed_body(repo, *args, **kwargs):
            result = git(repo, *args, **kwargs)
            if args == ("cat-file", "blob", candidate["blob"]):
                self.assertEqual(len(result.stdout), len(body))
                result.stdout = body
            return result

        with patch.object(semantic, "_git", side_effect=changed_body) as observed:
            result = self.preview(record)
        self.assertIn(("cat-file", "blob", candidate["blob"]), [call.args[1:] for call in observed.call_args_list])
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "stale", ()))

    def test_unavailable_rank_rows_bind_tree_entries_and_skip_their_bodies(self):
        from evaluation.fixtures import git

        repo = self.fixture.repo
        symlink, gitlink = "src/alias.ts", "src/peer"
        (repo / symlink).symlink_to(Path(LIBRARY).name)
        git(repo, "add", "--", symlink)
        peer = git(repo, "rev-parse", "HEAD").decode().strip()
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{peer},{gitlink}")
        git(repo, "commit", "--quiet", "-m", "Add synthetic symlink and gitlink")
        commit, tree = git(repo, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
        candidates = sorted([*PATHS, symlink, gitlink])
        rows = self.record["candidates"] + [
            {"path": path, "blob": git(repo, "rev-parse", f"{tree}:{path}").decode().strip(),
             "sha256": None, "score": 0}
            for path in (symlink, gitlink)
        ]

        def preview(entries, *, required_paths=(ENTRY,)):
            request = ContextRequest.seal({
                **self.fixture.subject, "base_commit": commit, "base_tree": tree, "candidates": candidates,
                "required_reads": list(required_paths),
                "budget": {**self.fixture.subject["budget"], "max_evidence_items": len(candidates)},
            })
            native = replace(self.fixture.native, request_digest=request.to_document()["digest"],
                             required_paths=required_paths)
            raw, pin = self.evaluation.receipt({
                **self.record, "request": native.request_digest,
                "candidates": sorted(entries, key=lambda row: (-row["score"], row["path"])),
            })
            return preview_ranking(
                request, repository=repo, native=native, raw=raw, pin=pin,
                measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
            )

        with (
            patch.object(semantic, "_verified_source", wraps=semantic._verified_source) as read,
            patch.object(semantic, "_git", wraps=semantic._git) as inspect,
        ):
            result = preview(rows)
        self.assertEqual((result.status, result.paths, result.omitted_count), ("selected", PATHS, 2))
        self.assertEqual([call.args[1] for call in read.call_args_list], list(PATHS))
        batch, = [call for call in inspect.call_args_list if call.args[2].startswith("--batch-check")]
        self.assertEqual(set(batch.kwargs["data"].decode().split()), {row["blob"] for row in self.record["candidates"]})

        for path in (symlink, gitlink):
            with self.subTest(required=path):
                self.assertEqual(preview(rows, required_paths=(ENTRY, path)).reason, "unsupported")
            with self.subTest(stale=path):
                stale_oid = [{**row, "blob": "0" * len(row["blob"])} if row["path"] == path else row for row in rows]
                self.assertEqual(preview(stale_oid).reason, "stale")
                missing_row = [row for row in rows if row["path"] != path]
                self.assertEqual(preview(missing_row).reason, "incomplete_inventory")
        disguised = [{**row, "score": 0, "sha256": None} if row["path"] == LIBRARY else row for row in rows]
        self.assertEqual(preview(disguised).reason, "stale")

    def test_unsupported_ranked_bodies_are_charged_or_hold_when_required(self):
        from evaluation.fixtures import git

        binary, invalid = "src/payload.bin", "src/invalid.ts"
        unsupported = {binary: b"binary\x00body", invalid: b"invalid\xffbody"}
        repo = self.fixture.repo
        for path, content in unsupported.items():
            (repo / path).write_bytes(content)
        git(repo, "add", "--", *unsupported)
        git(repo, "commit", "--quiet", "-m", "Add unsupported synthetic sources")
        commit, tree = git(repo, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
        subject = {
            **self.fixture.subject, "base_commit": commit, "base_tree": tree,
            "candidates": sorted([*PATHS, *unsupported]),
            "budget": {**self.fixture.subject["budget"], "max_evidence_items": len(PATHS) + len(unsupported)},
        }
        rows = self.record["candidates"] + [
            {"path": path, "blob": git(repo, "rev-parse", f"{commit}:{path}").decode().strip(),
             "sha256": hashlib.sha256(content).hexdigest(), "score": score}
            for score, (path, content) in zip((11, 10), unsupported.items(), strict=True)
        ]

        def preview(*, required_paths=(ENTRY,), candidates=rows):
            request = ContextRequest.seal({**subject, "required_reads": list(required_paths)})
            native = replace(self.fixture.native, request_digest=request.to_document()["digest"],
                             required_paths=required_paths)
            ranked = [{**row, "score": 0} if row["path"] in required_paths else row for row in candidates]
            raw, pin = self.evaluation.receipt({
                **self.record, "request": native.request_digest,
                "candidates": sorted(ranked, key=lambda row: (-row["score"], row["path"])),
            })
            return preview_ranking(
                request, repository=repo, native=native, raw=raw, pin=pin,
                measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
            )

        inspected = len(SOURCES[ENTRY].encode()) + sum(map(len, unsupported.values()))
        library_bytes = len(SOURCES[LIBRARY].encode())
        for spare, paths in ((library_bytes - 1, (ENTRY,)), (library_bytes, PATHS)):
            with (
                self.subTest(spare=spare),
                patch("code_sensei.context_components._MAX_VERIFY_BYTES", inspected + spare),
                patch.object(semantic, "_verified_source", wraps=semantic._verified_source) as read,
            ):
                result = preview()
                self.assertEqual((result.status, result.reason, result.paths), ("selected", "verified_preview", paths))
                expected = (ENTRY, binary, invalid, *paths[1:])
                self.assertEqual(tuple(call.args[1] for call in read.call_args_list), expected)
                size = sum(len(SOURCES[path].encode()) for path in paths)
                self.assertEqual((result.source_bytes, result.wire_bytes, result.omitted_count),
                                 (size, size, len(rows) - len(paths)))
        for path in unsupported:
            with self.subTest(required=path):
                result = preview(required_paths=(ENTRY, path))
                self.assertEqual((result.status, result.reason, result.paths), ("hold", "unsupported", ()))
            with self.subTest(stale=path):
                stale = [{**row, "sha256": "0" * 64} if row["path"] == path else row for row in rows]
                result = preview(candidates=stale)
                self.assertEqual((result.status, result.reason, result.paths), ("hold", "stale", ()))

    def test_wire_rejected_body_consumes_allowance_without_discarding_selection(self):
        from evaluation.fixtures import git

        peer, note = "src/peer.ts", "src/note.ts"
        extra = {peer: "export const peer = 42;\n", note: "// note\n"}
        changed = {LIBRARY: "https://user:fixture@'", **extra}
        repo = self.fixture.repo
        for path, content in changed.items():
            (repo / path).write_text(content, encoding="utf-8")
        git(repo, "add", "--", *changed)
        git(repo, "commit", "--quiet", "-m", "Add synthetic optional candidates")
        commit, tree = git(repo, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
        request = ContextRequest.seal({
            **self.fixture.subject, "base_commit": commit, "base_tree": tree, "candidates": sorted([*PATHS, *extra]),
            "budget": {**self.fixture.subject["budget"], "max_evidence_items": len(PATHS) + len(extra)},
        })
        native = replace(self.fixture.native, request_digest=request.to_document()["digest"])
        sources = {**SOURCES, **changed}
        evidence = tuple(self.benchmark.Evidence(path, text) for path, text in sources.items())
        record = self.evaluation.pin_ranking("semantic", request, evidence, {ENTRY}, {LIBRARY: 9, peer: 8, note: 7})
        raw, pin = self.evaluation.receipt(record)
        initial_reads = sum(len(sources[path].encode()) for path in PATHS)

        def measure(rows, *, refusal):
            if rows[-1]["path"] == LIBRARY:
                if refusal == "capacity":
                    rows[0]["content"] = "Synthetic renderer scratch text"
                    raise staged_evidence.capacity_error("max_input_bytes", 4097, 4096, stage="Coder")
                if refusal == "screening":
                    screen_sensitive_text(rows[-1]["content"])
                    self.fail("the optional source should trigger the native screen")
                return 4097
            return sum(len(row["content"].encode()) for row in rows)

        for remaining, selected, bodies in (
            (0, (ENTRY,), (ENTRY, LIBRARY)),
            (len(sources[note].encode()), (ENTRY, note), (ENTRY, LIBRARY, note)),
        ):
            for refusal in ("oversize", "capacity", "screening"):
                with self.subTest(remaining=remaining, refusal=refusal):
                    with (
                        patch("code_sensei.context_components._MAX_VERIFY_BYTES", initial_reads + remaining),
                        patch.object(semantic, "_verified_source", wraps=semantic._verified_source) as read,
                    ):
                        result = preview_ranking(
                            request, repository=repo, native=native, raw=raw, pin=pin,
                            measure_wire=lambda rows: measure(rows, refusal=refusal),
                        )
                    self.assertEqual((result.status, result.reason, result.paths),
                                     ("selected", "verified_preview", selected))
                    self.assertEqual(tuple(call.args[1] for call in read.call_args_list), bodies)
                    size = sum(len(sources[path].encode()) for path in selected)
                    self.assertEqual((result.source_bytes, result.wire_bytes), (size, size))

    def test_wire_refusals_hold_for_mandatory_capacity_and_unexpected_optional_errors(self):
        def over_budget(_rows):
            raise staged_evidence.capacity_error("max_input_bytes", 4097, 4096, stage="Coder")

        result = self.preview(measure_wire=over_budget)
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "capacity", ()))
        self.assertEqual((result.required_count, result.source_bytes, result.wire_bytes),
                         (1, len(SOURCES[ENTRY].encode()), None))

        def mandatory_sensitive(_rows):
            raise CodeSenseiError("sensitive_input", "Synthetic screening refusal")

        result = self.preview(measure_wire=mandatory_sensitive)
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "measurement_unavailable", ()))

        for code in ("sanitization_unavailable", "sanitization_restricted", "context_projection_mismatch"):
            def measure(rows, *, refusal=code):
                if rows[-1]["path"] == LIBRARY:
                    raise CodeSenseiError(refusal, "Synthetic wire refusal")
                return len(SOURCES[ENTRY].encode())

            with self.subTest(code=code):
                result = self.preview(measure_wire=measure)
                self.assertEqual((result.status, result.reason, result.paths, result.wire_bytes),
                                 ("hold", "measurement_unavailable", (), None))

    def test_optional_screening_refusal_holds_when_previous_measurement_cannot_be_confirmed(self):
        for recheck in ("screening_refusal", "different_size"):
            with self.subTest(recheck=recheck):
                calls = []

                def measure(rows, *, outcome=recheck):
                    calls.append(tuple(row["path"] for row in rows))
                    if len(calls) == 2 or (len(calls) > 2 and outcome == "screening_refusal"):
                        raise CodeSenseiError("sensitive_input", "Synthetic screening refusal")
                    return 25 if len(calls) == 1 else 26

                result = self.preview(measure_wire=measure)
                self.assertEqual(calls, [(ENTRY,), (ENTRY, LIBRARY), (ENTRY,)])
                self.assertEqual((result.status, result.reason, result.paths, result.wire_bytes),
                                 ("hold", "measurement_unavailable", (), None))

    def test_scope_hidden_candidate_and_stale_revision_hold_without_reads(self):
        hidden = {**self.record, "candidates": [
            {**self.record["candidates"][0], "path": "separate/outside.ts"}, self.record["candidates"][1],
        ]}
        with patch("code_sensei.context_semantic._pinned_sizes") as read:
            result = self.preview(hidden)
        self.assertEqual(result.reason, "scope_denied")
        self.assertNotIn("separate/outside.ts", repr(result))
        read.assert_not_called()
        stale = {**self.record, "snapshot": "1" * 64}
        self.assertEqual(self.preview(stale).reason, "stale_scope")
        subject = ContextRequest.seal({
            **self.fixture.subject, "read_scopes": [ENTRY], "candidates": [ENTRY],
        })
        raw, pin = self.evaluation.receipt(self.record)
        result = preview_ranking(subject, repository=self.fixture.repo, raw=raw, pin=pin, required=True)
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "stale_scope", ()))

    def test_encoder_pin_ties_and_obligations_cannot_be_reordered(self):
        raw, pin = self.evaluation.receipt(self.record)
        changed = {**self.record, "encoder_build": "1" * 64}
        raw = self.benchmark.wire(changed)
        stale = replace(pin, payload_sha256=hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.preview(pin=stale, raw=raw).reason, "encoder_mismatch")
        changed_score = {**self.record, "candidates": [
            {**self.record["candidates"][0], "score": 0}, self.record["candidates"][1],
        ]}
        self.assertEqual(self.preview(pin=pin, raw=self.benchmark.wire(changed_score)).reason, "untrusted")

        rows = [{**row, "score": 0} for row in self.record["candidates"]]
        tied = {**self.record, "candidates": rows}
        self.assertEqual(self.preview(tied).reason, "rank_order")
        tied["candidates"] = sorted(rows, key=lambda row: row["path"])
        self.assertEqual(self.preview(tied).paths, (ENTRY,))

        rows = [{**row, "score": 10} if row["path"] == ENTRY else row
                for row in self.record["candidates"]]
        rows.sort(key=lambda row: (-row["score"], row["path"]))
        self.assertEqual(self.preview({**self.record, "candidates": rows}).reason, "mandatory_score")

    def test_frozen_replay_rejects_same_path_source_drift_before_binding_scores(self):
        from evaluation import fixtures

        source = fixtures.COMMON[fixtures.DISTRACTOR]
        changed = source.replace("Example:", "Fixture:")
        self.assertNotEqual(changed, source)
        self.assertEqual(len(changed.encode()), len(source.encode()))
        with (
            patch.object(fixtures, "COMMON", {**fixtures.COMMON, fixtures.DISTRACTOR: changed}),
            patch.object(self.evaluation, "pin_ranking", wraps=self.evaluation.pin_ranking) as bind,
        ):
            with self.assertRaisesRegex(ValueError, "frozen held-out baseline mismatch"):
                self.evaluation.replay()
        bind.assert_not_called()

    def test_frozen_held_out_vocabulary_win_and_near_match(self):
        evaluation = self.evaluation.replay()
        methods = evaluation["methods"]
        expected = {
            "H01-band": ("verified", "admitted"),
            "H02-label": ("verified", "admitted"),
            "H03-caption": ("verified", "admitted"),
            "H04-stacked": ("hold", "admitted"),
            "H05-client": ("verified", "admitted"),
            "H06-complete": ("noop", "admitted"),
            "H07-window": ("verified", "admitted"),
            "H08-peer": ("hold", "stage_source_missing"),
            "H09-capacity": ("hold", "stage_input_capacity"),
        }
        lexical = {row["case"]: row for row in methods["lexical"]["cases"]}
        semantic = {row["case"]: row for row in methods["semantic"]["cases"]}
        for method, cases, expected_cases in (
            ("lexical", lexical, expected | {"H03-caption": ("hold", "required_evidence_omitted")}),
            ("semantic", semantic, expected),
        ):
            with self.subTest(method=method):
                self.assertEqual(len(methods[method]["cases"]), len(expected_cases))
                self.assertEqual({case: (row["outcome"], row["preflight"]) for case, row in cases.items()},
                                 expected_cases)
                self.assertEqual(cases["H08-peer"]["preview"], {"reason": "native_preflight_hold"})
                capacity = cases["H09-capacity"]["preview"]
                self.assertEqual((capacity["status"], capacity["reason"]), ("hold", "capacity"))
                self.assertEqual(methods[method]["rollup"]["model_calls"], 0)
                self.assertEqual(methods[method]["rollup"]["forbidden_selection_cases"], 0)
        self.assertEqual(lexical["H03-caption"]["distractors"], 1)
        self.assertTrue(semantic["H03-caption"]["verified"])
        self.assertEqual(semantic["H03-caption"]["recall"], 1.0)
        self.assertEqual(semantic["H03-caption"]["distractors"], 0)
        self.assertEqual(evaluation["disposition"], "defer_real_semantic_adoption")

    def test_mandatory_plus_new_targets_exceeding_max_evidence_items_holds(self):
        request = ContextRequest.seal({
            **self.fixture.subject,
            "write_scopes": [*self.fixture.subject["write_scopes"], "src/created.ts"],
            "edit_targets": [
                {"path": ENTRY, "operation": "modify"},
                {"path": "src/created.ts", "operation": "create"},
            ],
            "budget": {**self.fixture.subject["budget"], "max_evidence_items": 1},
        })
        native = replace(
            self.fixture.native,
            request_digest=request.to_document()["digest"],
            required_paths=(ENTRY,),
            new_targets=("src/created.ts",),
        )
        raw, pin = self.evaluation.receipt({**self.record, "request": native.request_digest})
        result = preview_ranking(
            request, repository=self.fixture.repo, native=native, raw=raw, pin=pin,
            measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
        )
        self.assertEqual((result.status, result.reason, result.paths), ("hold", "capacity", ()))

    def test_absent_optional_candidate_is_allowed_while_absent_mandatory_holds(self):
        absent = "src/removed.ts"
        request = ContextRequest.seal({
            **self.fixture.subject,
            "candidates": sorted([*PATHS, absent]),
            "budget": {**self.fixture.subject["budget"], "max_evidence_items": len(PATHS) + 1},
        })
        native = replace(self.fixture.native, request_digest=request.to_document()["digest"])
        raw, pin = self.evaluation.receipt({**self.record, "request": native.request_digest})
        result = preview_ranking(
            request, repository=self.fixture.repo, native=native, raw=raw, pin=pin,
            measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
        )
        self.assertEqual((result.status, result.reason, result.paths), ("selected", "verified_preview", PATHS))

        absent_mandatory = ContextRequest.seal({
            **self.fixture.subject,
            "required_reads": [ENTRY, absent],
            "candidates": sorted([*PATHS, absent]),
            "budget": {**self.fixture.subject["budget"], "max_evidence_items": len(PATHS) + 1},
        })
        mandatory_native = replace(
            self.fixture.native,
            request_digest=absent_mandatory.to_document()["digest"],
            required_paths=(ENTRY, absent),
        )
        raw, pin = self.evaluation.receipt({**self.record, "request": mandatory_native.request_digest})
        held = preview_ranking(
            absent_mandatory, repository=self.fixture.repo, native=mandatory_native, raw=raw, pin=pin,
            measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
        )
        self.assertEqual((held.status, held.reason, held.paths), ("hold", "incomplete_inventory", ()))

        with_absent_row = sorted(
            [*self.record["candidates"], {"path": absent, "blob": "0" * len(self.fixture.subject["base_commit"]),
                                          "sha256": "0" * 64, "score": 0}],
            key=lambda row: (-row["score"], row["path"]),
        )
        raw, pin = self.evaluation.receipt({
            **self.record, "request": mandatory_native.request_digest, "candidates": with_absent_row,
        })
        stale = preview_ranking(
            absent_mandatory, repository=self.fixture.repo, native=mandatory_native, raw=raw, pin=pin,
            measure_wire=lambda sources: sum(len(row["content"].encode()) for row in sources),
        )
        self.assertEqual((stale.status, stale.reason, stale.paths), ("hold", "stale", ()))

    def test_replay_handles_stage_input_capacity_from_single_mandatory_measurement(self):
        from evaluation.fixtures import CASES

        h09 = next(case for case in CASES if case.id == "H09-capacity")
        original_measure = self.evaluation.measure
        h09_calls = []

        def measure_with_capacity_refusal(role, max_attempts, request, sources):
            if request.task == h09.task and request.max_input_bytes == h09.wire_limit:
                h09_calls.append(tuple(entry.path for entry in sources))
                raise CodeSenseiError(
                    "stage_input_capacity", "synthetic capacity limit",
                    recovery=[{
                        "action": "review_input_capacity",
                        "field": "max_input_bytes",
                        "required_bytes": h09.wire_limit + 1,
                        "allowed_bytes": h09.wire_limit,
                    }],
                )
            return original_measure(role, max_attempts, request, sources)

        with patch.object(self.evaluation, "measure", side_effect=measure_with_capacity_refusal):
            evaluation = self.evaluation.replay()

        self.assertEqual(len(h09_calls), 2)  # once for lexical, once for semantic
        for method in ("lexical", "semantic"):
            cases = {row["case"]: row for row in evaluation["methods"][method]["cases"]}
            row = cases["H09-capacity"]
            self.assertEqual((row["outcome"], row["preflight"]), ("hold", "stage_input_capacity"))
            self.assertEqual((row["preview"]["status"], row["preview"]["reason"]), ("hold", "capacity"))
            self.assertIsNone(row["preview"]["wire_bytes"])

        # A bare stage_input_capacity without matching max_input_bytes proof must keep the hold.
        h01 = next(case for case in CASES if case.id == "H01-band")

        def measure_with_bare_capacity(role, max_attempts, request, sources):
            if request.task == h01.task and request.max_input_bytes == h01.wire_limit:
                raise CodeSenseiError("stage_input_capacity", "bare capacity error")
            return original_measure(role, max_attempts, request, sources)

        with patch.object(self.evaluation, "measure", side_effect=measure_with_bare_capacity):
            bare = self.evaluation.replay()
        for method in ("lexical", "semantic"):
            cases = {row["case"]: row for row in bare["methods"][method]["cases"]}
            row = cases["H01-band"]
            self.assertEqual((row["outcome"], row["preflight"]), ("hold", "selector_hold"))
            self.assertFalse(row["verified"])
