# Optional context component preview

Code can compare an already prepared optional component result with a native
selected-mode plan. Full-scope execution takes its existing path. The preview
uses bounded JSON bytes and runs no parser, indexer, model or provider.

```python
from code_sensei.context_components import ComponentPin, preview_component

pin = ComponentPin(
    "tree-sitter", approved_producer, approved_build_sha256,
    current_graph_sha256, approved_payload_sha256,
)
preview = preview_component(
    request, repository=repository_root, native=code_selection,
    raw=component_bytes, pin=pin, required=True,
    required_languages=frozenset({"typescript"}),
    native_links=corroborated_links, measure_wire=measure_complete_stage_input,
)
print(preview.redacted())
```

Use an independently approved receipt and the current native graph reference.
The receipt binds component, producer, build, snapshot and the exact payload
bytes. Code checks the closed payload, current request, candidate order and
independently corroborated links before reopening complete pinned regular
files. Source bytes, Git object IDs and reported line locations must agree.
The preview checks required language coverage, reports ambiguity and checks the
whole-source and native wire budgets. Agreement is an offline preview. The
normal Code preflight and manual patch boundary still apply.

| Capability | Decision |
| --- | --- |
| Python AST | Retain the native full-source baseline. |
| Tree-sitter | Defer installed adoption. The synthetic TypeScript adapter exercises complete, partial and ambiguous coverage. |
| SCIP | Defer producer and decoder qualification. The synthetic receipt exercises stale object and location rejection. |
| FTS5 | Reject the measured Core configuration. In Core's held-out component replay, it omitted required retry evidence. |
| Graph ranking | Retain the existing bounded signals. Defer alternate graph packages and ranking implementations. |

Run `PYTHONPATH=src python -B -m evaluation.context_components` from a source
checkout. The synthetic Python component matched the complete frozen baseline
on all nine held-out cases, including the capacity hold and the missing peer.
The other seven cases reached the agreement preview. The TypeScript fixture
reopened two complete pinned files even after a working-copy edit. Invalid
results returned redacted holds before any model call. The run measures
selection and scripted verification. Installed third-party adapters and live
provider quality are outside this result.

For new tasks, omit the component and keep the normal full-scope request. If
the selected task requires a component or language and its receipt is missing
or incompatible, it holds before inference.
