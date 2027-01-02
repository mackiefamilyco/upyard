# CI, Security Scanning & Runner Policy

Upyard uses three GitHub Actions workflows with top-level `permissions: contents: read`, no `pull_request_target` triggers, and every third-party action pinned to a full commit SHA with a version comment.

## Workflows

### 1. `.github/workflows/ci.yml` (Non-Docker Checks)

Runs on `push` (`main`, `v*`) and `pull_request` (`main`):

- `gofmt -l .` formatting verification
- `node scripts/dashboard.test.cjs` exercises the dashboard refresh, notifications and tab count.
- `go build -trimpath -ldflags "-s -w -X github.com/mackiefamilyco/upyard/internal/version.Version=..." ./cmd/upyard`
- `go vet ./...`
- `go test -race -count=1 ./...`
- `golangci-lint` (pinned `v2.16.0` via `go install`)
- `govulncheck` (pinned `v1.11.0` via `go install`)
- `gitleaks` over full git history (`fetch-depth: 0`, pinned release binary `v8.30.1` verified with `sha256sum`, with `.gitleaks.toml` allowlisting only synthetic redaction unit-test fixtures)
- `./scripts/forbidden-strings.sh` repository hygiene check (on non-PR events loads optional private literals from repository secret `FORBIDDEN_STRINGS` into a `0600` temp file removed on exit, if configured; when the secret is unset — or the event is a pull request, which never receives the secret — the job prints a `::warning::` that the private forbidden-strings list was skipped and still runs the generic checks)

### 2. `.github/workflows/security.yml` (PR/Branch Container Build, Trivy & SBOM)

Always runs on `ubuntu-latest` (GitHub-hosted):

- Builds the multi-stage container image locally (`docker build`, never pushed)
- Builds the same Dockerfile for linux/amd64 and linux/arm64 with Buildx into a multi-platform OCI archive, extracts each platform's `upyard` binary with Skopeo without running it, and fails the job unless each binary matches its labeled architecture (`file` plus `go version -m` module path, GOOS and GOARCH) — the check that catches a cross-compilation regression before it can ship
- Runs amd64 Trivy image vulnerability scan (`HIGH,CRITICAL`, failing the job on findings)
- Generates an SPDX JSON SBOM (`anchore/sbom-action`) and uploads it as a workflow artifact (`upyard-sbom-spdx`)

### 3. `.github/workflows/release.yml` (Tag-Gated Release Container & Cosign Signing)

Triggered exclusively on `push` of `v*` tags and always runs on `ubuntu-latest`:

- Builds Linux amd64 and arm64 binaries and retains the multi-platform OCI archive as the `upyard-oci` artifact. The image includes Upyard’s LICENSE and Go runtime and linked module notices under `/usr/share/doc/upyard/`.
- Buildx builds once. Skopeo selects each Linux platform from that OCI archive into a separate Docker archive. Trivy checks both for HIGH and CRITICAL vulnerabilities. The workflow generates separate SPDX SBOMs from the corresponding platform archives, extracts each binary without running it and hard-fails the job unless every extracted binary matches its labeled architecture (`file` plus `go version -m` module path, GOOS and GOARCH, on both `upyard-linux-amd64` and `upyard-linux-arm64`), then checks that the notices match before computing SHA256SUMS.
- The publish job alone has packages and OIDC write permissions. Before pushing anything it downloads the `upyard-oci` archive and the release assets once, re-verifies SHA256SUMS and re-checks both release binaries' architectures (`file` plus `go version -m` module path, GOOS and GOARCH). It then opens the archived OCI index itself and fails closed unless it lists exactly the linux/amd64 and linux/arm64 platforms (ignoring BuildKit attestation manifests), extracts each platform's binary from that exact archive with Skopeo without running it, and re-checks each binary's architecture the same way — so the image pushed to GHCR is the archive that was verified. It then copies the complete index to GHCR with `--all --preserve-digests`, verifies the published digest against the archived index and checks both Linux platforms, then signs the registry digest and uses keyless Cosign to attach the amd64 and arm64 SPDX JSON SBOMs as separate attestations to that index digest. The release job includes that digest in its notes.

> **GitHub-hosted minutes & manual builds note:** When GitHub-hosted Actions minutes are exhausted (e.g., before monthly quota resets), the `ubuntu-latest` container workflows may queue or fail. That is expected until minutes return. Any image built manually before CI minutes return is a **manual build** (not signed by CI), and release notes and `README.md` must explicitly state that it is a manual build.

## Runner Policy

**Every workflow job in all three workflows hardcodes `runs-on: ubuntu-latest`.** There is no repository variable, no self-hosted runner label, and no conditional runner selector, so branch pushes, tag pushes, and fork pull requests all execute exclusively on GitHub-hosted runners.

## Forbidden-Strings Check

`scripts/forbidden-strings.sh` scans the repository (skipping `.git/`, nested Git checkouts, and `dist/`) for:
- Disallowed product naming containing "Kuma" (descriptive text such as "for Uptime Kuma" and the required non-affiliation notice are allowed)
- Any occurrence of "Kuma" inside logo, brand, icon, favicon, or SVG files
- Any Kuma logo/bear image filenames
- Generic branding rules in `scripts/forbidden-strings.txt` and personal email detection
- An internal sibling-product codename, matched from fragments so the literal never lands in the repository, including hyphen/underscore/dot/whitespace-separated spellings; enforced on the working tree (including the scanner's own files) and on `HEAD`, while older commits keep scanning only the rules above

No private lab hostnames or personal identifiers are committed in `scripts/forbidden-strings.txt`. Instead:

- **Locally**: pass an uncommitted file path via `FORBIDDEN_STRINGS_EXTRA`:
  ```bash
  FORBIDDEN_STRINGS_EXTRA=/path/to/private-forbidden.txt ./scripts/forbidden-strings.sh
  ```
- **In CI**: set the repository secret `FORBIDDEN_STRINGS` (newline-delimited private literals). `.github/workflows/ci.yml` writes it on non-PR events to a temporary `0600` file, passes it via `FORBIDDEN_STRINGS_EXTRA`, and deletes the file on exit.

Matched literals from `FORBIDDEN_STRINGS_EXTRA` are never echoed to stdout or stderr; reports identify the file and, for history, a commit containing the matching version. Sensitive filenames are redacted.

The script requires Python 3. Run `./scripts/forbidden-strings.sh` for the working tree and `./scripts/forbidden-strings.sh --history` for every reachable snapshot across local refs and HEAD. Both public and private lists ignore surrounding whitespace and blank lines. Both scan modes accept the same optional extra list. The history check rejects shallow clones and reports each distinct matching path and blob once. CI checks both modes with full checkout depth. Pull requests run generic checks only. Existing private history can fail this gate even with a clean working tree. Before publication verify the intended clean public history with both checks and the private list. Do not exempt historical matches.

CI uses Go 1.27.5 and disables credential persistence on checkout. Dependabot checks Go modules, Actions and Docker weekly. Only the release job gets contents write access. It verifies the artifact checksums and creates a GitHub release for the existing version tag. Download both binaries, both SPDX SBOMs (`upyard-<version>.spdx.json` for amd64 and `upyard-<version>-arm64.spdx.json` for arm64), `THIRD_PARTY_NOTICES.txt` and `SHA256SUMS` together and run `sha256sum -c SHA256SUMS`.

## Release checklist

- [x] Coordinate the v0.1.1 release (done: tag on 5d967d6, signature, both architectures, attestations and checksums verified) and its signed image (Upyard is already public; v0.1.0 was released earlier). Check the tag build, Trivy results, both SBOMs and their attestations, and notices.
- [ ] Confirm both Linux platforms and verify the index signature and both SPDX attestations below.
- [ ] At publish time pin the new version tag and the index digest’s 64 hex characters (from the release notes) in README, docs and deployment examples. Keep the `sha256:` prefix and test the pinned installation. Done for v0.1.1.
