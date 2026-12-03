# SecureAI

SecureAI is a personal security engineering project for a multi-tenant AI application. It combines tenant-scoped retrieval, local language-model inference and policy-controlled tool execution.

## Services

| Service | Port | Responsibility |
| --- | --- | --- |
| Application API | 8000 | Authenticate API keys, identify tenants, validate requests and sign downstream requests |
| Orchestrator | 8001 | Coordinate retrieval, answer generation and proposed tool actions |
| RAG | 8002 | Embed queries, retrieve tenant-scoped documents and resolve tool resources |
| Tools | 8003 | Resolve trusted resource metadata and authorize email actions before execution |
| Ollama | 11434 | Serve the configured local generation model |

PostgreSQL with pgvector stores documents and embeddings. The application uses a local MiniLM embedding model and a Qwen generation model. Exact model identities are deployment inputs, rather than artifacts trained by this project.

## Repository contents

- `app/`, `orchestrator/`, `rag/`, `tools/`: service modules and identified support scripts.
- `tools/policies/email_policy.json`: email authorization policy.
- `rag/attack_document.txt`: synthetic indirect prompt-injection fixture, intentionally untrusted.
- `requirements/`: direct dependency inputs; validated resolved locks are a build prerequisite.
- `assurance/`: model-intake evidence collection and scoped MiniLM/Ollama static validators.
- `config/`: candidate identities, consumer contracts and evidence schemas.
- `policy/model-intake/`: Conftest/Rego intake rules and policy tests.
- `tests/`: synthetic assurance unit tests.
- `docs/MODEL_INTAKE.md`: public implementation guidance, historical result scope and remaining gates.
- `docs/BUILD.md`: release construction and provenance requirements.
- `docs/EVALUATION.md`: isolated runtime evaluation and evidence requirements.
- `docs/SUPPLY_CHAIN.md`: tools, attestation boundaries and acceptance decisions.
- `docs/source-baseline.json`: SHA-256 identities of the initially staged application files.

## Security design

Tenant identity originates from authenticated API credentials. Service requests carry JWTs scoped to their audience and operation. Retrieved document text is untrusted reference data. Tool authorization uses trusted request context and resolved resource metadata; document content and model output do not grant permission to execute an action.

These are design mechanisms, not evidence that every security property has passed evaluation. Supply-chain checks and runtime results must be tied to the exact release and model identities.

## Model intake assurance

The assurance implementation verifies declared artifact inventories and identities, checks MiniLM module/tokenizer configuration, and checks Ollama package configuration and bounded GGUF metadata. Conftest evaluates model-intake evidence against Rego rules. Configuration profiles and intake readiness remain DRAFT.

Scoped static checks and their synthetic functional tests have passed. Native template interpretation, complete evidence integration and candidate-linked runtime evaluation remain unfinished. The reviewed Ollama ARM64 container image currently fails its vulnerability assessment; it has not been executed. See [model intake checkpoints](docs/MODEL_INTAKE.md) for scope and results.

`ci/source_checks.py` implements tracked-source checks. `.github/workflows/source-checks.yml` runs source checks and targeted CI tests on GitHub-hosted ARM64 runners. [The verified run on revision 8eac014](https://github.com/kamalpreetSec/secureai-public/actions/runs/46850223528/attempts/2) passed on 2 December 2026. No OCI self-hosted workflow is included. Historical private passes describe their original source/configuration; fresh preparation-copy checks have their own manifests and scope. Committing source does not grant model admission or release approval.

## Development and deployment

The current source layout runs the services from their individual working directories. It depends on PostgreSQL/pgvector, provisioned model files, external credentials and service configuration. Some modules still use absolute deployment paths. See the build and evaluation documents before constructing a fresh environment.

Service-directory diagnostic `test*.py`, ingestion and preparation scripts are retained as support source. They may contact services or write database data and must not be automatically executed as unit tests. The separate `tests/` directory contains synthetic assurance unit tests. No automatic deployment workflow is included.

Secrets, model weights, virtual environments, generated embeddings, operational logs and private evaluation evidence do not belong in Git. See `.gitignore` for exclusions.

## Source and pipeline separation

This repository, `kamalpreetSec/secureai-public`, is the source of truth for application code, validators, policies and synthetic tests. The existing private `kamalpreetSec/secureai` repository is intended for OCI workflows/deployment configuration and an approved full public-source commit reference. The source repository is public. The private OCI source-check workflow checks out a reviewed full application commit separately from its pipeline instructions; that integration passed on 3 December 2026 against source revision c183f0a. Private pipeline evidence remains private. Release builds, model runtime evaluation and attestations are separate unfinished stages. Do not independently maintain application files in both repositories.

Public runtime profiles remain DRAFT and use the sanitized `application-reference` label. The tokenizer profile is rebound to the sanitized loader file. Historical private reports retain their original bindings and do not certify edited public profiles. Model files, consumer-source snapshots and private reports are not included.

## License

Copyright 2026 kamalpreetSec. SecureAI project code is licensed under the [Apache License 2.0](LICENSE), except where otherwise noted. Third-party dependencies, model artifacts and referenced upstream material retain their respective licenses; the project license does not relicense them.
