# IST timezone revision — 2026-10-23

This directory is the timezone revision of the six 2026-10-23 base images.
It carries forward the same CVE fixes and adds an explicit **Asia/Kolkata
(IST)** default to every image.

> **Status: Dockerfiles updated and locally verified, not published.**
> The six tags pushed on 2026-10-23 (`*-2026-10-23`) still default to UTC.
> They must not be overwritten. A future push needs a fresh date tag, or a
> same-day suffix such as `-2026-10-23-ist`.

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

Built locally with `docker build --pull --no-cache` on 2026-10-23 from these
Dockerfiles. Local candidate tags were `tz-test:<component>`; they were not
pushed.

| Probe | Result |
|---|---|
| `date` in Temurin, Corretto, Go, Rust, Python | `2026-10-23 07:28:xx IST +0530` |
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
`UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL` scan:

| Candidate image | Trivy findings |
|---|---|
| Temurin 21 | **0** |
| Corretto 21 | **0** |
| Hummingbird 21 | **0** |
| Go 1.26 | **0** |
| Rust 1.99 | **0** |
| Python 3.14 | **0** |

Adding tzdata introduced no new findings. Hummingbird's Quay-only RHEL VEX
rows are unchanged and still have no fixed versions; see the CVE table below.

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

## Build and publish when ready

Do not overwrite any published tag. Replace `<next-push-date>` with the actual
push date, or use `2026-10-23-ist` if publishing this same-day revision.

```bash
cd /home/dk/Documents/git/dockerfiles

docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.temurin \
  -t quay.io/hellodk/base-image:temurin-4.0.2-java21-<next-push-date> 2026-10-23-ist
docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.corretto \
  -t quay.io/hellodk/base-image:corretto-4.0.2-java21-<next-push-date> 2026-10-23-ist
docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.hummingbird \
  -t quay.io/hellodk/base-image:hummingbird-4.0.2-java21-<next-push-date> 2026-10-23-ist
docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.golang \
  -t quay.io/hellodk/base-image:golang-1.26-<next-push-date> 2026-10-23-ist
docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.rust \
  -t quay.io/hellodk/base-image:rust-1.99-<next-push-date> 2026-10-23-ist
docker build --pull --no-cache -f 2026-10-23-ist/Dockerfile.python \
  -t quay.io/hellodk/base-image:python-3.14-<next-push-date> 2026-10-23-ist
```

Then scan each result before pushing:

```bash
trivy image --skip-version-check --scanners vuln \
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
  quay.io/hellodk/base-image:<tag>
```

Publish the new tag only if that scan is clean and the timezone probes above
still pass. Do not retag the new build as `*-2026-10-23`.
