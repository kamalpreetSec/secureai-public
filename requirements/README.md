# Dependency inputs

The service `.in` files identify direct runtime dependencies from reviewed imports and the Uvicorn service runner. Their versions preserve the observed deployment baseline. `runtime.in` combines these inputs for the initial shared runtime. This is not a validated dependency lock or a claim that the listed versions are secure.

Use a pinned resolver to generate a transitive requirements lock with SHA-256 hashes for the target Python/platform, then verify installation in a fresh ARM64 Linux/Python 3.11 environment and run dependency consistency checks. Record the package index and artifact identities. Resolve explicitly requested extras, including PyJWT cryptography support and Psycopg binary packages. Never copy an existing virtual environment into a release.

The source deployment uses Oracle Linux on ARM64. Compatibility must be demonstrated on the intended runtime, especially for PyTorch, tokenizers, NumPy and Psycopg wheels. An x86-only validation is insufficient. Decline unexpected source builds unless a reviewed build process and evidence are provided.

GitHub Actions tools such as Trivy, Bandit and detect-secrets belong to a separate pinned tooling definition, not the application runtime inputs. Vulnerability findings and dependency changes require review; preserve the initial observed baseline for comparison.

No resolved lockfile or fresh-install validation is included at this stage. The application build must require these prerequisites before producing a release candidate.
