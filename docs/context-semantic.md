# Frozen semantic ranking replay

Code can preview an explicitly approved ranking against a current native
selection. The ranking contains pinned paths and scores. Code uses complete
originals from the authorized Git tree and puts independently established
requirements first. It checks the exact native byte measurement before each
optional file is added. The model, vectors and external retrieval stay in the
separate evaluator.

```python
from code_sensei.context_semantic import FrozenRankPin, preview_ranking

pin = FrozenRankPin(
    "semantic", approved_encoder, encoder_build_sha256,
    preprocessing_sha256, current_graph_sha256, approved_payload_sha256,
)
preview = preview_ranking(
    request, repository=repository_root, native=code_selection,
    raw=recorded_ranking, pin=pin, required=True,
    measure_wire=measure_complete_stage_input,
)
print(preview.redacted())
```

The receipt must come from trusted operator input. A changed request, scope,
graph, encoder, preprocessing identity or record requires a current approved
receipt. Code checks every candidate blob and orders equal scores by authorized
relative path. The manifest budget counts all candidates, including excluded
files, plus create targets. Set `max_optional_files` to limit how many optional
files a ranking can add. The limit leaves mandatory evidence and all native
budgets in force. A hold returns no selected paths and carries only fixed
diagnostics. For new tasks, omit the ranking and keep the normal full-scope
route. An explicitly required ranking holds when unavailable.

## Observed on the held-out coding fixtures

Run `PYTHONPATH=src python -B -m evaluation.context_semantic` from a source
checkout. Both methods use the same nine held-out tasks, source pins, native
requirements, one optional slot, input budgets and fixed proposal checks. The
captured ranking records are hand-authored. A synthetic scorer evaluates the
selection before its independent scripted verification.

| Metric | Frozen lexical | Frozen semantic |
| --- | ---: | ---: |
| Verified scripted cases | 4/9 | 5/9 |
| Correct holds | 3 | 3 |
| False holds | 1 | 0 |
| Selected distractors | 3 | 1 |
| Bytes across simulated stage submissions | 11,911 | 13,338 |
| Live model calls | 0 | 0 |

In the caption case, lexical order chose the same-name example and covered
one of two required evidence groups at 450 preview bytes. Semantic order
chose the renamed helper and covered both groups at 452 bytes. The independent
preflight held the lexical selection and the scripted check passed for the
semantic selection. The higher aggregate byte count includes the verified
case's simulated submissions. Live spend and aggregate scripted spend per
verified result were unavailable.

Defer rollout. The comparison shows Code can replay ordered records under
native constraints and exposes a vocabulary-related failure mode on known
fixtures. Real encoder quality, installed compatibility and provider outcomes
remain unmeasured. No model weights or optional package are required by the
Code wheel.
