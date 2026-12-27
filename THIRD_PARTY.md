# Dependency inventory

No dependency implementation source or wheel is vendored in Code Sensei's distribution. Runtime,
optional-review and locked development dependencies are installed separately.
The current lock/qualification inventory records:

| Component | Version | Declared/included license |
| --- | --- | --- |
| jsonschema | 4.26.0 | MIT |
| PyYAML | 6.0.3 | MIT |
| attrs | 26.1.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.6.3 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| ReviewSensei (optional, separately installed) | 0.9.5 | MIT |
| ReviewSensei raw-schema test fixtures (four unmodified JSON files, source distribution only) | 0.8.12 | MIT; included upstream notice |
| ReviewSensei correspondence test vector (seven unmodified files, source distribution only) | 0.9.4 | MIT; included upstream notice |
| build | 1.6.1 | MIT |
| pyproject_hooks | 1.2.0 | MIT (included license file) |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause |
| setuptools | 84.0.0 | MIT |
| certifi | 2026.7.22 | MPL-2.0 (included license file) |

This table is an inventory, not a claim to relicense dependencies or independent
legal clearance. Retain upstream license/attribution requirements when separately
redistributing dependencies. No vendor SDK implementation or private source is
adapted into the package. GitHub Actions are external pinned workflow uses, not
vendored package code. Code Sensei itself uses the [MIT License](LICENSE); dependency licenses are unchanged.

The four released 0.8.12 schemas in `tests/fixtures/reviewsensei-0.8.12/` are
offline validation inputs, not an embedded reviewer. Their `PROVENANCE.json`
pins each original wheel member, raw bytes and published wheel hash. The
adjacent upstream `LICENSE` retains the required MIT notice. They are included
in the source distribution for tests, not in the runtime wheel. The pinned 0.9.5
review extra is independent of this historical observation contract. No 0.8.12 engine
source is copied or imported by the new observation reader.

The seven files under `tests/fixtures/review-correspondence/v1` are an unmodified
[synthetic native correspondence vector](https://github.com/malsabbagh/review-sensei/tree/3c6564b7e008ed9c5cf51a563a20f67ce8d2d549/tests/fixtures/review-correspondence/v1)
from ReviewSensei. The adjacent `LICENSE` retains its MIT notice. The vector's
receipt recursively binds the original request, candidate, patch, inventory,
result and outcome. No runtime import or approval capability is conferred.

The architecture v1 request, baseline and report JSON schemas in
`src/code_sensei/resources/schemas/v2.14/` and the 17 golden JSON files in
`tests/fixtures/architecture/` are unmodified shared
[ReviewSensei R1](https://github.com/malsabbagh/review-sensei/tree/8899cf796637e1aaa1b80a04a9e681703199964d)
data. Only the three schemas ship in the runtime wheel. The reviewed 0.9.11
pilot wheel has SHA-256 `967a478e7301424887066846f31c32763e2c9ff172beddec35110b960d6cc35a`.
Its MIT notice is byte-identical to the included [LICENSE](LICENSE).
No ReviewSensei implementation is bundled. The optional published review
extra and the separately installed architecture verifier are independent.

The synthetic `tests/fixtures/architecture/qa-frozen.json` is the Q2
[QA Sensei](https://github.com/malsabbagh/qa-sensei/tree/67f872aac70fe5f6406f02dd7123ef5c76ae24a7)
pilot design for the disposable layer-pilot package. The included MIT
notice is identical. This test input ships only in the source distribution.
Its fixture approval confers no permission on a product repository.
