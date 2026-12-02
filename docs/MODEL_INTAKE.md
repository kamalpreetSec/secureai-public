# Model intake and consumer-aware validation

## Scope

SecureAI combines artifact inventory/identity checks, ModelAudit and ClamAV evidence, consumer-aware Python static validators, JSON Schema validation and Conftest/Rego policy evaluation. These controls do not establish general model safety or independently verified training provenance.

This publication candidate contains no model files, installed ML runtime, retained runtime-source snapshots, private assessment reports or credentials. Its runtime profiles are DRAFT sanitized reference configurations. The label `application-reference` identifies an example baseline, not a host address. The historical real-model assessments used additional private acquisition/isolation harnesses; those are not all included in this source distribution. The committed collector is not a turnkey real-acquisition pipeline.

## Source map

| File | Purpose |
| --- | --- |
| `config/model-inputs.json` | Model sources, immutable identities, artifact allowlists and semantic constraints |
| `assurance/model_intake.py` | Bounded collection/scanner helpers, evidence validation and Conftest invocation |
| `assurance/loader_validation.py` | Safe file/JSON handling and MiniLM module checks |
| `assurance/tokenizer_validation.py` | MiniLM tokenizer relationships and reviewed processing settings |
| `assurance/ollama_validation.py` | Ollama package, manifest, parameters and bounded GGUF metadata checks |
| `config/model-*-runtime.json` | DRAFT reviewed consumer profiles and selected source identities |
| `config/model-*.schema.json` | Configuration and report structures |
| `policy/model-intake/intake.rego` | Admission requirements |
| `policy/model-intake/intake_test.rego` | Policy fixtures |
| `tests/test_*validation.py` | Harmless configuration/package fixtures |

## Candidate identities

Qwen3 1.7B uses Ollama `library/qwen3` with manifest SHA-256 `8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7`: manifest plus configuration, GGUF weights, template, license and parameters blobs.

MiniLM uses Hugging Face `sentence-transformers/all-MiniLM-L6-v2` at revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`: eleven catalogued files, including SafeTensors weights and explicit module/tokenizer/Pooling configuration.

Expected digests were bound to upstream manifest/revision metadata and verified bytes. Source authentication used HTTPS and pinned identities; publisher signatures and original training provenance are not independently established. A matching hash identifies bytes; semantic constraints still require review.

## MiniLM module checks

The reviewed layout is Transformer -> Pooling -> Normalize. Checks cover exact classes, order/identifiers, safe relative paths, required files, BERT architecture, embedding dimensions, dimension agreement, pooling mode and sequence settings. Pooling requires configuration. The reviewed Normalize loader can use defaults without a configuration directory; that specific behavior is accepted. Candidate-selected classes are not imported by these static checks.

## MiniLM tokenizer checks

The validator compares `tokenizer.json`, `tokenizer_config.json`, `special_tokens_map.json`, `vocab.txt`, `config.json` and `sentence_bert_config.json`. It checks vocabulary identity/ID relationships, special-token roles, approved processing operations and settings, sequence layout, padding/truncation and model capacity. The reviewed construction precedence accounts for saved length 128, wrapper maximum 512 and application limit 256. Vocabulary data is not executable configuration; an explicit positive fixture for ordinary words such as `execute` and `password` remains future work.

## Qwen checks

Checks cover exact six-file closure and identities, manifest descriptor roles/order/digests/sizes, strict JSON/configuration/parameters, bounded UTF-8 template/license text and bounded GGUF metadata. Reviewed application-source snapshots bind request settings and override interpretation. These checks do not execute native template parsing/selection/rendering or inference, and do not inspect all tensor descriptors/data.

## Runtime contracts and sanitized bindings

Versions and selected loader-source hashes bind the implementation that was reviewed. Offline reference mode verifies retained source/receipt identities; it is not current installed-runtime verification or authenticated source-to-binary build provenance.

The tokenizer profile's `base_loader_profile_sha256` is recalculated against the exact sanitized `config/model-loader-runtime.json` bytes. The Ollama profile and schema share the `application-reference` label. Other retained hashes identify their original selected package/application/source artifacts; sanitization does not silently replace them.

Historical reports used original private profiles. They remain unchanged and do not validate the edited public profiles. Fresh real-candidate assessment requires correctly bound new profiles, reference receipts and evidence. Do not transplant old PASS results or rewrite historical hashes to fit changed configuration.

## Historical results and current limits

These are recorded private case-study checkpoints, not tests of this publication copy:

| Date | Observation |
| --- | --- |
| 20 November 2026 | All 17 artifact identities matched. ModelAudit 0.2.57 selected scanners for 10/17 artifacts; seven unknown assets had empty scanner lists and zero checks despite exit code 0. ClamAV scanned 17/17 without detections. Full intake was denied. |
| 21 November 2026 | MiniLM module configuration: 22 named static checks passed; functional suite contained 57 tests. |
| 24 November 2026 | MiniLM tokenizer: 28 named static checks passed; functional suite contained 56 tests. |
| 27 November 2026 | Real Qwen: 33 named static checks passed, all six identities matched; 96 tests passed normally and with optimization. |

The seven ModelAudit gaps were Qwen's extensionless config/template/license/parameter blobs and MiniLM's `modules.json`, `tokenizer.json` and `special_tokens_map.json`. Selected-scanner coverage does not establish complete consumer semantics. MiniLM README scanning also retained 49 INFO URL findings. Observations apply to the pinned version and candidates.

The initial loader check was unfinished. Later static passes have not been integrated into a fresh consolidated intake decision. Rego still requires complete scanner coverage, passing mandatory checks and READY configuration. Full intake remains denied/DRAFT. Native/runtime evaluation, release-level BOMs, final attestation and release enforcement remain unfinished. The reviewed Ollama image failed its vulnerability gate and was not executed; private evidence is not distributed here.

## Reproduction prerequisites

Provision reviewed Python/test dependencies and consumer references separately. Synthetic tests need neither candidate weights nor inference libraries. Run only targeted suites such as `python -B -m unittest discover -s tests -p test_loader_validation.py -v`, selecting the tokenizer or Ollama test file for the other suites. Policy tests require a reviewed Conftest/OPA toolchain. Do not broadly discover service-directory diagnostics or ingestion scripts; some contact services or write database data.

For real assessment, acquire and verify the declared package, retain reviewed consumer sources and receipts, establish isolated read-only/network-disabled inspection and resource limits, run the validator with its required CLI arguments, and retain a fresh report. GitHub-hosted source CI is implemented and passed on revision 8eac014; see [CI scope and results](../ci/README.md). That workflow checks source and targeted CI fixtures, not real candidate models, native template interpretation or inference. Its PASS does not resolve the model-intake coverage gaps or grant intake approval.

## Research context

- [ConfigScan / A Rusty Link in the AI Supply Chain](https://arxiv.org/abs/2505.01067) motivates inspecting configuration with its consumer. SecureAI implements deterministic project-specific checks, not ConfigScan's LLM-based system.
- [DITTO](https://arxiv.org/abs/2610.10735) motivates contextual interpretation and coverage scrutiny for Pickle; its algorithm is not implemented for these formats.
- [The Art of Hide and Seek](https://www.usenix.org/conference/usenixsecurity26/presentation/liu-tong) and [ShadowPickle](https://arxiv.org/abs/2607.17503) motivate layered inspection. Their attacks, detection rates and benchmarks were not reproduced.

No complete model-safety certification or SLSA level is claimed.
