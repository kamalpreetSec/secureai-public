# Supply-chain evidence and tools

| Function | Planned implementation |
| --- | --- |
| Source identity | Git commit and reviewed GitHub changes |
| Dependency resolution | Pinned resolver, transitive hash-locked requirements and fresh target-platform installation |
| SBOM | Trivy producing CycloneDX from the built runtime/dependency content |
| Dependency vulnerabilities | Explicit Trivy vulnerability scan with database/time metadata |
| Application source checks | Bandit |
| Secret checks | detect-secrets, with reviewed findings rather than blanket suppression |
| Models and runtime identity | Narrow custom inventory for model blobs/manifests, service configuration and artifact stability |
| Build provenance | SLSA build provenance captured during actual build execution |
| Security assessment | in-toto statement created after supply-chain and runtime evaluation |
| Signing and verification | Dedicated identity/key and reviewed DSSE-compatible integration; final backend pending |

Trivy is the selected primary SBOM and vulnerability tool. Syft is not required. The existing exploratory CycloneDX output is retained as earlier discovery evidence; it is not the release SBOM. The custom inventory does not replace maintained package catalogers or security scanners.

The earlier inventory's model digest comparison needs review: Ollama reported a digest matching a referenced nested manifest rather than the local top-level manifest. Preserve that INCOMPLETE report. Resolve the semantics and add regression tests before accepting this check in a release gate; do not simply suppress a mismatch or infer corruption.

Model intake must separately check source/revision and publisher evidence, licence terms, package structure and potentially executable content without loading untrusted weights. Passing local SHA-256 checks alone is insufficient. The package-inspection tool and exact rules remain to be selected and validated. The one agreed running-application security scenario is indirect prompt injection through RAG.

Keep provenance, SBOM and assessment statements distinct. All evidence must identify its subject artifact and tools, scope, timestamps, exclusions and outcome. Store private evidence with restricted access. Pin tools/actions, use least-privilege workflows, isolate builds from deployment, and verify identities and digests before promotion.

Reference specifications and upstream guidance:

- SLSA build provenance: https://slsa.dev/spec/v1.2/build-provenance
- SLSA build requirements: https://slsa.dev/spec/v1.2/build-requirements
- in-toto attestation specification: https://github.com/in-toto/attestation/tree/main/spec
- CycloneDX specification: https://cyclonedx.org/specification/overview/
- Trivy SBOM documentation: https://trivy.dev/docs/latest/guide/supply-chain/sbom/
- GitHub attestation prerequisites: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations

The build, signing and runtime-evaluation stages described here remain planned. GitHub-hosted source checks and targeted CI tests are implemented and passed on source revision 8eac014; see [CI scope and results](../ci/README.md). This source-only result does not establish a completed release build, dependency vulnerability gate, real-model runtime evaluation or attestation.
