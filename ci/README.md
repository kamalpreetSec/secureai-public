# Source checks and synthetic tests

## Scope and execution boundary

`ci/source_checks.py` implements AST syntax checking, Bandit analysis and detect-secrets collection over Git-tracked source. It requires a clean Git checkout matching `GITHUB_SHA` and CI identity variables. An exported directory without Git metadata is not valid input for the complete source gate.

`.github/workflows/source-checks.yml` runs GitHub-hosted source checks and targeted CI tests. Hosted installation, execution and report upload passed for revision 8eac014 on 2 December 2026. It contains no OCI self-hosted workflow. OCI execution is to remain in a private pipeline that checks out an approved full public-source commit. Do not run untrusted contributor code on that private host. Ephemeral runner registration does not wipe a persistent VM.

## Tooling and policy

`requirements-source-checks.txt` pins Bandit 1.9.4, detect-secrets 1.5.0 and transitive dependencies with wheel hashes. It was originally validated for Oracle Linux ARM64/Python 3.11 and subsequently installed successfully on the GitHub-hosted Ubuntu 24.04 ARM64 runner with Python 3.11.18. Other platforms still require validation. `source-checks-toolchain.json` records reviewed tools/actions; the executed workflow references these pinned actions. The added setup-python action is also pinned to a full reviewed commit.

AST parsing does not import application modules. Bandit blocks MEDIUM/HIGH findings at any confidence and preserves LOW findings; scan errors are not clean passes. Descriptions derive dynamically from the pinned installed Bandit registries/docstrings. Missing structured remediation is explicitly unavailable rather than invented.

Secret detection covers tracked files except `.secrets.baseline`, disables remote verification and accepts only reviewed baseline entries with `is_secret: false`. New/unreviewed candidates or settings mismatch block the check. Never approve a real credential as a false positive.

## Evidence

The script creates a fresh restricted directory under `RUNNER_TEMP` with `source-checks.json`, `syntax.json`, `bandit.json` and `secrets.json`. It records source/run/tool identities. Source snippets and raw secrets are omitted, but operational metadata still needs review before public upload. The workflow uploads only these four named JSON reports with seven-day retention. The verified run uploaded all four reports; their ZIP digest and exact contents were checked.

Tracked-file hashes identify the bytes assessed, not an independent per-file approval catalogue. A source PASS does not approve dependencies, models, runtime behavior, provenance or deployment. Historical private passes are not fresh runs of this sanitized candidate.

## Targeted tests

`ci/test_bandit_reporting.py` covers dynamic finding metadata and sanitized reporting. `ci/test_explicit_validation.py` uses mocked service dependencies and blocked real networking; run it normally and with Python `-O`. `tests/` contains synthetic assurance fixtures. Avoid broad discovery of service-directory diagnostic/ingestion scripts, which can contact services or modify database data.

The hosted run described below is fresh source-check evidence for revision 8eac014. Earlier preparation-copy tests retain their own scope and manifests. Private dual-checkout implementation remains pending.

- [Bandit](https://bandit.readthedocs.io/)
- [detect-secrets](https://github.com/Yelp/detect-secrets)
- [GitHub self-hosted runner guidance](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners)

## Hosted workflow

Events are manual dispatch, pushes to main and pull requests targeting main. The job requests Ubuntu 24.04 ARM64 and Python 3.11. It creates a fresh tool venv under RUNNER_TEMP, requires wheel hashes and binary distributions, and runs pip check. The existing wheel lock was validated on Oracle Linux ARM64 and installed successfully in the cited Ubuntu hosted run. Runner image and Python patch versions are not immutable identities; execution evidence records the Python version and reviewed action commits.

The workflow runs unittest discovery only under ci/ with test_*.py, normally and under -O. It does not discover service diagnostic/ingestion scripts or run the larger tests/ assurance suites. The final source gate requires a clean checkout matching GITHUB_SHA. On pull_request events the default checkout and GITHUB_SHA identify GitHub's test merge commit. No pull_request_target event, OCI credentials, model downloads, inference, deployment, OIDC write permission or self-hosted runner is configured.

Checkout credentials are not persisted. All three actions use full commit SHAs. Artifact upload runs even on failure; missing reports produce a warning, not a fabricated PASS. Raw source, baseline, model files and private VM evidence are not included in the upload allowlist.

## Observed hosted result and repository controls

[Run 46850223528, attempt 2](https://github.com/kamalpreetSec/secureai-public/actions/runs/46850223528/attempts/2) passed on revision 8eac014 on 2 December 2026. All 13 locked distributions installed, and pip check passed. The two targeted suites passed 31 cases normally and the same 31 under optimization. AST parsing passed for 39 Python files. Bandit retained 15 LOW findings with zero MEDIUM/HIGH blockers. Detect-secrets scanned 70 files excluding the baseline, matched 128 reviewed false positives and found zero new candidates. Source identity covered all 71 tracked files. This historical result is not evidence for a later revision unless that revision has its own successful run.

Repository Actions settings were read back after applying an allowlist containing the exact three action commits declared in the toolchain manifest. Full SHA pinning is required; broad allowances for GitHub-owned actions and verified creators are disabled. Default token permissions are read-only and workflows cannot approve PR reviews. The successful second attempt exercised the workflow under those restrictions. These settings restrict action references, not arbitrary shell commands.

The repository remains private pending publication review. Branch protection/rulesets are unavailable for this private repository under the current plan; public fork-contributor approval configuration also remains pending. No enforced main protection or completed publication is claimed.
