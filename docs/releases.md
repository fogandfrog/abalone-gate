# Release verification

## Releases after v0.1.0-beta.15

Use Cosign 3 and Bash. Download the assets of one release into an empty directory. Verify the signed checksums before using the manifest to select the image. The issuer and workflow identity below are fixed trust anchors. Keep both checks.

```bash
set -euo pipefail
tag=${ABALONE_TAG:?Set ABALONE_TAG to the reviewed release tag}
gh release download "$tag" --repo fogandfrog/abalone-gate
identity=(
  --certificate-identity https://github.com/fogandfrog/abalone-gate/.github/workflows/release.yml@refs/heads/main
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
)
cosign verify-blob "${identity[@]}" --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c SHA256SUMS
digest=$(jq -er --arg tag "$tag" 'select(.tag == $tag) | .image_digest | select(test("^sha256:[0-9a-f]{64}$"))' release.json)
ref="ghcr.io/fogandfrog/abalone-gate@$digest"
cosign verify "${identity[@]}" "$ref"
cosign verify-attestation "${identity[@]}" --type cyclonedx "$ref"
```

Deploy the verified digest. Sigstore records the signing identity and artifact hashes in a public transparency log. The release job uses ephemeral signing credentials, independent of the keys used to sign application identities.

## Migrated v0.1.0-beta.15 only

The original signed image and binaries retain their original digests. Use an independently trusted copy of [cosign.pub](../cosign.pub) for this version. This historical signing configuration used no transparency log. Never fall back to this policy for a newer release.

```bash
set -e
cosign verify --key cosign.pub --insecure-ignore-tlog ghcr.io/fogandfrog/abalone-gate@sha256:dc953509a4f920b295488b720b1540f53c77d35a85588d8688ebd582b0c08a0b
cosign verify-blob --key cosign.pub --insecure-ignore-tlog --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c SHA256SUMS
```

## Maintainer procedure

Merge the workspace version update and lockfile changes through CI. Sign an annotated version tag matching Cargo.toml on the reviewed main commit, verify the signature locally and push it. Check that GitHub marks it verified. Dispatch **Release** from **main** with that tag. The release environment accepts only main. The package grants the repository Actions write access. Only the signing job needs OIDC.

Two independent builds must agree. The workflow checks the image, binaries and dependency inventory, signs the digest, attestation and checksums, verifies them, then publishes the version and GitHub release. Prereleases leave `latest` unchanged.

For a rehearsal, dispatch **Release** with the default input `rehearsal`. This builds main, pushes a public staging image under `unsigned-rehearsal-<run ID>`, signs and verifies it, and stores the signed assets in Actions. It creates no Git tag, version alias or GitHub release. Do not deploy staging tags.
