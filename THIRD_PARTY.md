# Dependency inventory

No dependency implementation source or wheel is vendored in Code Sensei's distribution. Runtime,
optional-review and locked development dependencies are installed separately.
The current lock/qualification inventory records:

| Component | Version | Declared/included license |
| --- | --- | --- |
| jsonschema | 4.26.0 | MIT |
| attrs | 26.1.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.6.3 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| ReviewSensei (optional, separately installed) | 0.9.4 | MIT |
| ReviewSensei raw-schema test fixtures (four unmodified JSON files, source distribution only) | 0.8.12 | MIT; included upstream notice |
| ReviewSensei correspondence test vector (seven unmodified files, source distribution only) | 0.9.4 | MIT; included upstream notice |
| ReviewSensei v1 protocol (two structural schemas in the wheel; eleven qualification files only in the sdist) | 1.0 | MIT; identical included notice |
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
in the source distribution for tests, not in the runtime wheel. The pinned 0.9.4
review extra is independent of this historical observation contract. No 0.8.12 engine
source is copied or imported by the new observation reader.

The seven files under `tests/fixtures/review-correspondence/v1` are an unmodified
[synthetic native correspondence vector](https://github.com/malsabbagh/review-sensei/tree/3c6564b7e008ed9c5cf51a563a20f67ce8d2d549/tests/fixtures/review-correspondence/v1)
from ReviewSensei. The adjacent `LICENSE` retains its MIT notice. The vector's
receipt recursively binds the original request, candidate, patch, inventory,
result and outcome. No runtime import or approval capability is conferred.

The two schema files under `src/code_sensei/resources/qualification/v1/review-protocol/`
and the examples under `tests/fixtures/review-protocol/v1/` are unmodified
[Review protocol examples](https://github.com/malsabbagh/review-sensei/tree/86cc3295595fbba37d18b9fd8a12204860c15f36/tests/fixtures/review-protocol/v1)
and [structural schemas](https://github.com/malsabbagh/review-sensei/tree/86cc3295595fbba37d18b9fd8a12204860c15f36/docs/protocol/review/v1).
The upstream MIT notice is byte-identical to Code Sensei's included `LICENSE`.
Only the structural schemas ship at runtime. No sample receipt or authority
is installed, and no producer implementation is copied.
