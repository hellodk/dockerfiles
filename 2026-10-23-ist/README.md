# IST timezone revision — 2026-10-23

This directory is the timezone revision of the six 2026-10-23 base images.
It carries forward the same CVE fixes and adds an explicit **Asia/Kolkata
(IST)** default to every image.

> **Status: published 2026-10-23.**
> The six `*-2026-10-23-ist` tags are live on Quay. The earlier
> `*-2026-10-23` tags remain the UTC builds and were not overwritten.

## Published tags

Each tag was deleted locally, re-pulled from Quay by tag, and rescanned after
the push. The digest printed after the pull matched the push digest.

| Image | Tag | Manifest digest | Trivy | Quay |
|---|---|---|---|---|
| Temurin 21 | `temurin-4.0.2-java21-2026-10-23-ist` | `sha256:4ca12182db9dd0184e01f1cb8b22cd615f5073029448057eb2d40dba8bdbab54` | **0** | **0** |
| Corretto 21 | `corretto-4.0.2-java21-2026-10-23-ist` | `sha256:e6bf8938001bcb1558d61ad524d3a903d7c3506483ef86eaecb58d8caabcb88c` | **0** | **0** |
| Hummingbird 21 | `hummingbird-4.0.2-java21-2026-10-23-ist` | `sha256:c36586c183faad267ebd8700704fdb514eb222656393e1fd0c8f93fe506764af` | **0** | 9 (no fix) |
| Go 1.26 | `golang-1.26-2026-10-23-ist` | `sha256:b7308794b9922b20784ef4a0fec280f4b8069c4437a815899a421ab3da15bc1a` | **0** | **0** |
| Rust 1.99 | `rust-1.99-2026-10-23-ist` | `sha256:b5eec0f2860809e028bcd4a6db19832c301a3df3e9974f93d2089e74b0cc6a41` | **0** | **0** |
| Python 3.14 | `python-3.14-2026-10-23-ist` | `sha256:8c293224049234485c2e76f12dbbecf90c1b29ba31cebf9a25280898fc9a4edc` | **0** | **0** |

The tags also carry OCI provenance labels: `image.source`, `image.revision`
(`1e9ab61`), `image.version` (`2026-10-23-ist`), `image.created`
(`2026-10-23T02:04:57Z`), `image.title` and `image.description`.

## Timezone contract

Every image now sets all three of the following, so libc, Java and
applications agree:

- `ENV TZ=Asia/Kolkata`
- `/etc/localtime` containing the Kolkata zoneinfo
- `/etc/timezone` containing `Asia/Kolkata`

| Image | How IST is installed |
|---|---|
| Temurin 21 | `apk add tzdata`, copy Kolkata to `/etc/localtime`, write `/etc/timezone` |
| Corretto 21 | same |
| Go 1.26 | same |
| Rust 1.99 | same |
| Python 3.14 | same |
| Hummingbird 21 | **builder stage:** `alpine:3.24` installs tzdata, then the final Hummingbird image receives `/usr/share/zoneinfo`, `/etc/timezone` and `/etc/localtime` via `COPY --from`. The final image still has no shell or package manager. |

Temurin and Python already contained tzdata; the `apk add` is idempotent and
makes the requirement explicit. Corretto, Go and Rust did **not** contain
tzdata and previously reported UTC. Hummingbird contained no zoneinfo at all;
Java's own tzdb made `TZ` work, but native libraries had no system zone data.
Both gaps are now closed.

`TZ` remains an ordinary environment variable: a deployment can override it
with `-e TZ=...`. The image default is IST.

## Verification

Built with `docker build --pull --no-cache` on 2026-10-23 from these
Dockerfiles, pushed to Quay, then re-pulled and rescanned by tag.

| Probe | Result |
|---|---|
| `date` in Temurin, Corretto, Go, Rust, Python | `2026-10-23 07:35:xx IST +0530` |
| `date -u` in the same images | UTC, unchanged |
| `env -u TZ date` (unset `TZ`) | IST via `/etc/localtime` |
| Java `TimeZone.getDefault()` in Temurin, Corretto, Hummingbird | `Asia/Kolkata`, `+05:30` |
| Java with `TZ` explicitly empty | `Asia/Calcutta` (alias), `+05:30`, via `/etc/localtime` |
| Python `datetime.now().astimezone()` | `+05:30 IST` |
| Go `time.Now()` | `+05:30 Asia/Kolkata` |
| Hummingbird filesystem | `/usr/share/zoneinfo/Asia/Kolkata`, `/etc/localtime`, `/etc/timezone` present |
| Runtime user | UID 65532 on all six |
| Temurin `binutils` | absent (CVE-2025-69644 mitigation retained) |
| Python `pip` | absent |

Trivy 0.70.0, vulnerability DB 2026-10-22 13:15 UTC, full
`UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL` scan, plus Quay's own scan of each pushed
manifest:

| Published image | Trivy | Quay |
|---|---|---|
| Temurin 21 | **0** | **0** |
| Corretto 21 | **0** | **0** |
| Hummingbird 21 | **0** | 9 (unfixed) |
| Go 1.26 | **0** | **0** |
| Rust 1.99 | **0** | **0** |
| Python 3.14 | **0** | **0** |

Adding tzdata introduced no new findings. Hummingbird's Quay-only RHEL VEX
rows are unchanged and still have no fixed versions; see the CVE table below.
Quay initially returned `queued` for the new manifests; the final counts above
are after all six reported `scanned`.

## CVE fixes carried forward

This revision does not change the CVE remediation from
`../2026-10-23/README.md`. That document has the full per-CVE tables,
mechanisms, upstream digests and result digests. Summary:

| Image | Trivy before → after | CVEs and fix |
|---|---|---|
| Temurin 21 | 4 → **0** | **CVE-2026-77214** (HIGH), **CVE-2026-102633** (MEDIUM) — libexpat 2.9.0; **CVE-2026-107891** — musl 1.2.6-r3. **CVE-2025-69644** remains mitigated by removing `binutils`. |
| Corretto 21 | 18 → **0** | **CVE-2026-88806**, **CVE-2026-88807**, **CVE-2026-94286** (HIGH); ten MEDIUM X11 CVEs including **CVE-2026-94283/94284/94285** and **CVE-2026-93541–93545**, **CVE-2026-94281/94282**; **CVE-2026-109088/109089/109090**; **CVE-2026-107891** — fixed libx11, libxi, libxrender, libxtst and musl. |
| Hummingbird 21 | 0 → **0** (Trivy) | No Trivy findings. Quay still reports nine **unfixed** RHEL VEX rows: **CVE-2026-103111** (High, pcre2), **CVE-2026-89092** (Medium, glibc), **CVE-2026-102010** (Medium, libgcc), **CVE-2026-97399** (Low, glibc). No fixed version is published. |
| Go 1.26 | 12 → **0** | **CVE-2026-111943** (alias **GO-2026-6809**) — Go 1.26.10; **CVE-2026-107891** — musl 1.2.6-r3. |
| Rust 1.99 | 3 → **0** | **CVE-2026-107891** — musl, musl-dev and musl-utils 1.2.6-r3. |
| Python 3.14 | 2 → **0** | **CVE-2026-107891** — musl and musl-utils 1.2.6-r3. Python also refreshed 3.14.8 → 3.14.9 upstream. |

The ten Go HIGH rows are one advisory counted across ten binaries; the
normalized count is one. The blog in
`~/Documents/blogs/2026-10-23-scanner-disagreement/` explains the Trivy/Quay
disagreement in detail.

## Published builds

These tags are already published; do not rebuild over them. The build used
`docker build --pull --no-cache` from this directory and the OCI labels listed
above. The six pushes succeeded, and each manifest was then re-pulled and
rescanned.

```bash
docker build --pull --no-cache \
  --label org.opencontainers.image.source=https://github.com/hellodk/dockerfiles \
  --label org.opencontainers.image.revision=1e9ab61 \
  --label org.opencontainers.image.version=2026-10-23-ist \
  --label org.opencontainers.image.created=2026-10-23T02:04:57Z \
  --label org.opencontainers.image.title=base-image-temurin \
  --label "org.opencontainers.image.description=hellodk temurin base image, IST timezone, 2026-10-23 CVE fixes" \
  -f 2026-10-23-ist/Dockerfile.temurin \
  -t quay.io/hellodk/base-image:temurin-4.0.2-java21-2026-10-23-ist \
  2026-10-23-ist
```

The other five were built the same way with their own `image.title` and tag.
The original `*-2026-10-23` tags remain the UTC builds. A future change must
use a new date or suffix and must not overwrite either set.
