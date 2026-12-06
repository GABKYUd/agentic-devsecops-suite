# L1–L3: Image, CI/CD Pipeline & Supply-Chain Hardening

> Scope: Dockerfile & container builds (L1), CI/CD factories (L2), provenance & SBOMs (L3).
> Posture: A0 Observe by default; A2 changes require explicit approval.

## 1. L1 — Image & Build Hardening
- **Multi-stage builds**: Compile/bundle in a `builder` stage (`node:20-alpine` or `golang:1.23-alpine`), copy only runtime artifacts into a minimal runtime stage (`gcr.io/distroless/nodejs20-debian12:nonroot`, `cgr.dev/chainguard/static:latest`, or pinned `alpine` with non-root user).
- **Digest pinning**: Pin base images by immutable SHA-256 digest (`FROM node:20.18.1-alpine@sha256:<digest>`), never floating `:latest`.
- **Non-root by default**: Define `USER 65532:65532` (or dedicated UID >= 10001) in the Dockerfile; never leave `USER root`.
- **No build-time secrets in layers**: Use `RUN --mount=type=secret,id=...` with BuildKit instead of `ARG`/`ENV` or `COPY .env`.
- **Build hygiene**: Maintain `.dockerignore` excluding `.git`, `.env*`, `*.pem`, `*.key`, `node_modules`, and local test artifacts.
- **Lockfile integrity**: Use `npm ci --ignore-scripts` (or `pip install --require-hashes`) inside builds to block postinstall/preinstall supply-chain execution.

## 2. L2 — CI/CD Pipeline Hardening (MITRE ATT&CK T1195.002 / T1552.001)
- **Pin GitHub Actions by full 40-char commit SHA**:
  ```yaml
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  ```
- **Least-privilege `GITHUB_TOKEN`**: Set top-level `permissions: read-all` (or `contents: read`) and grant write scopes (`id-token: write`, `packages: write`, `attestations: write`) only on the specific job that needs them.
- **OIDC over static cloud keys**: Use workload identity federation (`aws-actions/configure-aws-credentials` with `role-to-assume` + `id-token: write`, or GCP/Azure OIDC) instead of long-lived `AWS_ACCESS_KEY_ID` / service account JSON keys.
- **Untrusted PR trigger protection**: Never run `pull_request_target` with checkout of `github.event.pull_request.head.sha` and write tokens/secrets. Separate unprivileged PR checks from privileged `workflow_run` / `main` release jobs.
- **Script injection prevention**: Never interpolate `${{ github.event.pull_request.title }}`, `head.ref`, or `comment.body` directly into `run:` bash/PowerShell blocks; pass via `env:` variables.
- **Scanner & tool supply-chain hygiene**: Pin scanners (`trivy`, `syft`, `cosign`, `semgrep`) by version + checksum/digest or verified container digest (lessons from the Trivy GitHub Action / tag-repointing supply-chain incident).

## 3. L3 — Provenance, Signing & SBOM
- **SBOM generation**: Emit CycloneDX 1.5+ (`sbom.cdx.json`) or SPDX on every release build (`syft` or `npm sbom` / `supply_chain_gate.mjs --emit-sbom`).
- **Cryptographic signing (keyless Cosign / Sigstore)**:
  ```bash
  cosign sign --yes "$IMAGE_REF@$IMAGE_DIGEST"
  ```
- **SLSA v1.0 Provenance**: Attach `actions/attest-build-provenance` (at pinned SHA) for artifacts and container images so admission controllers can verify builder identity, source repo, and commit SHA.
- **Vulnerability gating**: Fail CI on `CRITICAL`/`HIGH` with fixed versions available (`trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed`). Track accepted exceptions in VEX/policy with owner and expiry.

## 4. Verification Commands (A0/A2)
```bash
# Verify non-root user and no secrets in image history
docker inspect --format '{{.Config.User}}' "$IMAGE"
docker history --no-trunc "$IMAGE"

# Verify Cosign signature & provenance
cosign verify --certificate-identity-regexp '^https://github.com/ORG/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$IMAGE@$DIGEST"
```
