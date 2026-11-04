# Node 22.23.4 plain image — 2026-11-04

A single-manifest build of the Node 22.23.4 runtime base, published so that
Quay/Clair scans the tag directly instead of showing "See child manifests
under Security Scan".

This is a convenience variant, not the canonical release. The auditable build
(digest-pinned base, SBOM and provenance attestations) is
[`../base-images/Dockerfile.node`](../base-images/Dockerfile.node); see
[`../docs/base-image-pipeline.md`](../docs/base-image-pipeline.md).

## Published tag

| Image | Tag | Digest | Trivy | Quay |
|---|---|---|---|---|
| node-plain | `quay.io/hellodk/base-image:node-plain-22.23.4-20261104-55403c1838a4` | `sha256:a0c3147f4230aa284723eec35c4414348ad076451943f5741f3822a67086d70e` | **0** | **0** |

- Manifest form: `application/vnd.docker.distribution.manifest.v2+json`
  (8 layers, `is_manifest_list: false`, no attestation manifest)
- Source commit: `55403c1838a48e45b84267445f7a0bd1852e57e2`
- Built: 2026-11-04, `linux/amd64`
- Base: `node:22.23.4-alpine3.24` — **tag only, not digest-pinned**. At build
  time it resolved to `sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914`.

## Contents

| | |
|---|---|
| Node | v22.23.4 |
| Yarn | 1.22.22 (npm / npx / corepack removed) |
| Shell | `bash` 5.3.9 |
| Init | `tini` 0.19.0, `ENTRYPOINT ["/sbin/tini", "--"]` |
| Timezone | `TZ=Asia/Kolkata`, `/etc/localtime` + `/etc/timezone` set |
| User | `hellodk`, UID/GID 65532, `HOME=/home/hellodk` |
| Command | `CMD ["/bin/bash"]` |

## Scans

Trivy 0.70.0, vulnerability DB 2026-11-04 01:28 UTC, against the exact image
that was pushed:

| Target | Packages | CVEs |
|---|---|---|
| alpine 3.24.3 (os-pkgs) | 25 | 0 |
| Node.js (lang-pkgs, `yarn`) | 1 | 0 |
| **Total** | | **0** |

Quay/Clair, manifest `sha256:a0c3147f…6d70e`, status `scanned`: 25 features,
**0** vulnerabilities.

The vulnerability fixes carried by the base are present: `musl 1.2.6-r3`,
`musl-utils 1.2.6-r3`, `zlib 1.3.2-r1` (the older base had 1.2.6-r2 / 1.3.2-r0).

CVE-2026-33672 (`picomatch`) and CVE-2025-64756 (`glob`) are **not applicable**,
not "fixed": the only JS payload is the yarn 1.22.22 bundle, which contains no
`picomatch` and bundles `glob` 7.x, below the affected `>=10.2.0` range.

## Build and publish

```bash
SHA=$(git rev-parse HEAD)
TAG="node-plain-22.23.4-20261104-${SHA:0:12}"

docker buildx build \
  --builder default \
  --platform linux/amd64 \
  --provenance=false --sbom=false \
  --load \
  --build-arg GIT_REVISION="$SHA" \
  -t "quay.io/hellodk/base-image:$TAG" \
  -f 2026-11-04-node-plain/Dockerfile.node \
  2026-11-04-node-plain

docker push "quay.io/hellodk/base-image:$TAG"
```

`--provenance=false --sbom=false` is what keeps the result a single manifest.
Drop those flags and Quay goes back to "See child manifests" because the tag
becomes an index.

## Caveats

- **Unpinned base.** Rebuilding can silently move to a different
  `node:22.23.4-alpine3.24` digest. The pinned build in `base-images/` does not
  have this problem.
- **No SBOM, provenance or signature.** Nothing here is signed with cosign and
  there is no attestation to verify.
- **Not registry-immutable.** Quay does not enforce immutability for this tag
  shape yet, so the tag can be overwritten.
- **Scanner scope.** Trivy and Clair see OS packages and treat `yarn` as one
  opaque language package; the two CVEs above were ruled out by inspecting the
  bundle, not by the scanners.
- An earlier pilot tag, `node-22.23.4-20261104-plain`, has the same contents
  without the OCI labels. The tag in the table above supersedes it.
