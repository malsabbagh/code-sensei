# Stage context preflight

`code_sensei.context_preflight` offers a local opt-in preflight for the context
plan. It keeps original required reads, existing write baselines and approved
governing evidence complete. New edit targets are separate absence markers.
The Coder projection checks that its concrete writable paths match the request.

Call `preflight_context(request, inventory, plan, sources=sources,
packet=packet, sanitizer=session, obligations=obligations)` after building a
[role profile](context-profiles.md). Supply trusted `Obligation` observations
from the host, with independently verified evidence alternatives where
applicable. A missing or ambiguous observation asks for evidence, a scope
hold asks the host to review the original grant, and a contradiction asks
for the requirements to be reconciled. A rank score supplies no coverage.
A no-change result requires a receipt pinned to the request, commit and tree,
plus an affirmative independent host verification.

Supply a `StagePacket` using the actual native stage builder and route
renderer. Bind current plan, diagnostics, schema and other stage inputs in
the callbacks. The projector receives ordered whole-file snippets, the
verified new-target markers, an isolated sanitizer session and the effective
budget. Use the native version 2 projection so Code can check source
coverage and page identity. The renderer returns the complete launch bytes
charged by the selected route, including prompt framing and any schema,
escaping and request envelope overhead. Supply a stage estimate separately
as an estimator name and function if useful for reporting.

For configured routes, the resolved `provider` determines the expected wire
format. The staged runner passes it as `StagePacket.wire_provider` and uses it
to select the renderer. The `route_id` identifies the route and can be any
valid configured ID, including `openai` for a route whose provider is
`gemini`. For direct `StagePacket` callers, omit `wire_provider` only when
the route is a known provider name or a default `provider/model` ID whose
prefix is known to be the provider. Supply the resolved provider explicitly
for a custom ID. Preflight and finalization hold if the renderer returns
the wrong wire format. The host still owns route authorization.

The required packet must fit before Code tries optional files. It tries
ranked options within the original permissions in a bounded pass. Code
records which files satisfy each obligation from the mandatory cover before
adding optional files and retains those evidence IDs through finalization.
Files that exceed the raw or wire limit are recorded as omissions. The
redacted result reports numeric limits and remediation codes. Detailed path
and evidence identities remain local.

If a later plan or repair diagnostic is unavailable, mark the preview
provisional and preview again with the final inputs. For a ready result call
`finalize_context(request, inventory, preview, packet=packet,
sources=sources, sanitizer=session)` immediately before ordinary admission
and dispatch. Finalization rechecks the selection manifest, resolved wire
provider and actual wire against the preview using the task session. A changed
route, provider or packet holds, even when a provider change leaves the wire
bytes identical.
The caller owns the launch and passes forward the checked packet. The
opt-in preview currently supports the built-in task sanitizer without custom
restriction hooks. A custom sanitizer requires an explicit isolated-preview
implementation before use here.

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p test_context_validation.py
```

The local caption fixtures pass at 1,677 CLI bytes and 2,067 API bytes.
They hold at 1,676 and 2,066 bytes respectively. The API fixture includes
UTF-8, JSON escaping, a response schema and a synthetic redaction that
increases the projected text size. The paging fixture reconstructs a complete
multibyte file and checks its original source digest. These checks use zero
inference calls and exercise the offline API boundary. The staged runner's
existing full-input default and admission path remain available for rollback
on new tasks. No installed Core or live route qualification follows from
these results.


New plans can use the lossless `projection-inherits-source/1` coverage
encoding. It carries an explicit projected hash whenever sanitization
changes a file and inherits the source hash only when they match. Code
checks each complete file and measures the encoded request, including
coverage metadata and route framing. Previously saved plans still validate
against the coverage format used when their exact wire digest was recorded.
