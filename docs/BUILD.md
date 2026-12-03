# Release build design

## Current baseline

This repository begins with a reviewed source snapshot. It has no captured historical build provenance. Application dependency inputs are not yet transitive locks; the source-check toolchain has its own validated wheel lock. No build, deployment or provenance-generation workflow has been executed for this snapshot.

## Source and toolchain controls

Use Git commits as source identities. Review changes through pull requests; protect the release branch using controls supported by the chosen GitHub plan. Version the build instructions and dependency inputs/locks. Pin third-party actions to reviewed full commit SHAs, pin downloaded tool versions and verify their published integrity evidence. Restrict workflow token permissions to each job's needs.

The source-check workflow uses GitHub-hosted Ubuntu ARM64 runners and targeted ci/ tests. [Run 46850223528, attempt 2](https://github.com/kamalpreetSec/secureai-public/actions/runs/46850223528/attempts/2) passed on source revision 8eac014; larger assurance tests are outside that workflow. Public source/synthetic CI should use fresh GitHub-hosted runners. Trusted OCI builds belong to the separate private pipeline and must consume an approved full public-source commit. Do not execute untrusted contributor code on the private host. Do not register the running application VM as a general-purpose build runner. Untrusted pull-request builds must not receive deployment credentials or attestation signing authority. Avoid privileged pull-request execution patterns. Separate trusted release and signing jobs from untrusted source checks.

## Release sequence

1. Check out the approved source commit and verify the worktree inputs. Generate and validate dependency locks before enabling the release build.
2. Provision the pinned Python toolchain and target platform. Validate Linux ARM64 compatibility for the Oracle Linux/Python 3.11 runtime; account for native wheels and system prerequisites.
3. Install locked dependencies with required hashes into a fresh environment. Run meaningful isolated checks and dependency consistency validation. Do not import the deployed environment or silently reuse installed packages.
4. Package the application, policy, reviewed runtime assets and dependency/retrieval instructions into a versioned archive. Use an explicit runtime allowlist. Retain diagnostic and ingestion scripts in source but exclude them from runtime packaging unless specifically needed. Exclude credentials, model weights, caches and operational evidence. Normalize archive metadata where practical; do not claim bit-for-bit reproducibility until tested.
5. Calculate the final archive SHA-256. Generate SLSA build provenance from the actual build execution, recording the source commit, builder identity, invocation, relevant inputs and output artifact digest. The attestation must describe the produced artifact, not a reconstructed history of the existing VM.
6. Generate a CycloneDX SBOM with Trivy against the built runtime/dependency content. Run vulnerability scanning explicitly and retain separate results. Capture tool versions, scanner database identity/time, scope and exclusions. Run application source and secret checks as well; do not rely on dependency scanning to cover application logic.
7. Verify signatures and expected workflow/signer identity before accepting the artifact for isolated evaluation. Transfer the already built artifact; never rebuild it during deployment.

## Model identities

The application build does not train the generation or embedding models. Release metadata must reference exact manifests, blobs, tokenizer/configuration files and hashes. Upstream model provenance, source/revision and licence evidence are intake checks. A local hash identifies bytes but does not establish publisher trust.

## Private repository signing

The OCI pipeline repository remains private. Public source and public source/synthetic CI are separate from private build execution. Native GitHub artifact attestations require Enterprise Cloud for private repositories; do not enable that integration without confirming entitlement. The alternative is a reviewed SLSA-format provenance producer plus an in-toto/DSSE signing and verification integration with separately managed signing authority. OCI Vault is a possible signing backend, subject to explicit key/IAM configuration and end-to-end compatibility validation. Existing application JWT keys must not be reused.

Signing format and identity must be chosen before implementing the workflow. Do not assume Cosign has native OCI Vault support. Do not publish private repository metadata to a public transparency service without an explicit decision. No SLSA level is claimed merely because the JSON uses its predicate format.

## Build outputs

Expected outputs are a versioned release archive, SHA-256 digest, dependency lock/manifest identities, SBOM, scan reports and authenticated build provenance. Store output artifacts and evidence with explicit retention and access controls. Verify uploaded/downloaded bytes by digest. Automatic deployment remains disabled until runtime evaluation and promotion controls are implemented.

## Approved source consumption

The public source repository is `kamalpreetSec/secureai-public`; `kamalpreetSec/secureai` remains private for OCI execution/deployment material. The private source-check workflow versions the public repository URL and reviewed full commit SHA, checks out that exact application revision separately, and records both pipeline and application-source identities in evidence. Do not synchronize application files by copying them between repositories or build an unpinned moving branch.

The source-pin file and dual-checkout source-check workflow are implemented and completed a real OCI run on 3 December 2026 against application revision c183f0a. Legacy application files in the private repository remain historical and are not consumed by the migrated job. Build, packaging, release-level BOM/provenance generation and runtime evaluation remain unfinished. Sanitized public profiles have new identities; old reports remain bound to original private profiles.
