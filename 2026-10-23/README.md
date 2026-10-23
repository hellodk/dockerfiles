# Base image CVE remediation — 2026-10-23

Six base images rebuilt, published under date-based tags, and re-pulled from
Quay and rescanned. **All six report zero Trivy findings.**

Quay/Clair independently reports zero on five of the six. Hummingbird is the
exception: Trivy reports zero, while Quay reports nine RHEL VEX rows with no
fixed version (see its section). Every "0" below means zero **Trivy** findings
unless a Quay column or sentence says otherwise.

- Scanner: Trivy 0.70.0, vulnerability DB updated 2026-10-22 13:15 UTC
- Build executed: 2026-10-22 23:38–23:39 IST
- Published: 2026-10-23
- Registry: `quay.io/hellodk/base-image`
- Platform scanned: `linux/amd64`

> **Timezone status:** the six `*-2026-10-23` tags above default to UTC.
> The IST revision is published separately as `*-2026-10-23-ist`; see
> [`../2026-10-23-ist/`](../2026-10-23-ist/README.md). Those are new tags and
> do not replace the digests above.

Scope: the Java **base** images (Temurin, Corretto, Hummingbird), plus Go,
Rust and Python. The `ubi9` / `ubi-micro` images are application images (they
carry `/app/app.jar`), not language bases, and are not part of this change.
Node was not in scope.

## Published tags

| Image | Canonical tag | Digest | Trivy before | Trivy after | Quay after |
|---|---|---|---|---|---|
| Temurin 21 | `temurin-4.0.2-java21-2026-10-23` | `sha256:8bb22794e2cb94e9ca6dce77ec06886685f6ed33f6c658e255a7cf761307e396` | 4 | **0** | **0** |
| Corretto 21 | `corretto-4.0.2-java21-2026-10-23` | `sha256:03f906d78f366c54dba724ef05b918ac7a5e290caa6d26170292739615f807ba` | 18 | **0** | **0** |
| Hummingbird 21 | `hummingbird-4.0.2-java21-2026-10-23` | `sha256:3f8c7ce9f1fbd72636b320b9712e6450ab7de3824098995f3ee33f3a72c232e5` | 0 | **0** | 9 (no fix) |
| Go 1.26 | `golang-1.26-2026-10-23` | `sha256:c52cd2f9ba0acd49983a03f13e639711bdd0b651233b43abd51cb71c7ccd89fa` | 12 | **0** | **0** |
| Rust 1.99 | `rust-1.99-2026-10-23` | `sha256:58d327d403e1edac9e51602aea6be1fe9bbe842d6be9c3a2b805629fdeb90a34` | 3 | **0** | **0** |
| Python 3.14 | `python-3.14-2026-10-23` | `sha256:c52429a56116fb55d3a596e27521fe600fd460f16746cb493adce421b92eb4b4` | 2 | **0** | **0** |

"Trivy before" counts are the full `UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL` set from
the previously published tags (`*-base2`, `python-3.14-base3`). "Quay after"
is the registry's own scan of each date-tagged manifest, queried after the
push, and is not inferred from the Trivy result.

Every date tag above was deleted locally, re-pulled from Quay by tag, and
rescanned. The digest printed after the pull matched the push digest.

## CVEs fixed

Severity labels in these tables are **Trivy's**, the scanner used as the
release gate. Quay's API reports `Unknown` for the Temurin, Corretto, Go, Rust
and Python rows because its feed carries no score for them; its Hummingbird
rows carry RHEL VEX severities. The IDs and fixed versions agree.

### Temurin 21.0.12.1 (Alpine 3.24)

Before: 4 findings — 1 HIGH, 1 MEDIUM, 2 UNKNOWN.

| CVE | Severity | Package | Before → after |
|---|---|---|---|
| CVE-2026-77214 | HIGH | `libexpat` | 2.8.5-r0 → 2.9.0-r0 |
| CVE-2026-102633 | MEDIUM | `libexpat` | 2.8.5-r0 → 2.9.0-r0 |
| CVE-2026-107891 | UNKNOWN | `musl`, `musl-utils` | 1.2.6-r2 → 1.2.6-r3 |

The image also keeps the earlier **CVE-2025-69644** fix: `binutils` is removed
because Alpine 3.24 has no build ≥ 2.46. Verified after rebuild:
`apk info -e binutils` is false, while `java` and `javac` both work.

### Corretto 21.0.12.1 (Alpine 3.24)

Before: 18 findings — 3 HIGH, 10 MEDIUM, 5 UNKNOWN.

| CVE | Severity | Package | Before → after |
|---|---|---|---|
| CVE-2026-88806 | HIGH | `libx11` | 1.8.13-r0 → 1.8.14-r0 |
| CVE-2026-88807 | HIGH | `libxrender` | 0.9.12-r0 → 0.9.13-r0 |
| CVE-2026-94286 | HIGH | `libxtst` | 1.2.5-r0 → 1.2.6-r0 |
| CVE-2026-94283, CVE-2026-94284, CVE-2026-94285 | MEDIUM | `libx11` | 1.8.13-r0 → 1.8.14-r0 |
| CVE-2026-93541, CVE-2026-93542, CVE-2026-93543, CVE-2026-93544, CVE-2026-93545 | MEDIUM | `libxi` | 1.8.3-r0 → 1.8.4-r0 |
| CVE-2026-94281, CVE-2026-94282 | MEDIUM | `libxi` | 1.8.3-r0 → 1.8.4-r0 |
| CVE-2026-109088 | UNKNOWN | `libxtst` | 1.2.5-r0 → 1.2.6-r0 |
| CVE-2026-109089, CVE-2026-109090 | UNKNOWN | `libxi` | 1.8.3-r0 → 1.8.4-r0 |
| CVE-2026-107891 | UNKNOWN | `musl`, `musl-utils` | 1.2.6-r2 → 1.2.6-r3 |

### Hummingbird 21.0.12.1 (Red Hat `hi/openjdk:21-runtime`)

Trivy: 0 before, 0 after. Quay: **9 rows before and after**, all with an empty
`FixedBy`, so none is remediable in this image.

The image was rebuilt to the current upstream digest (created 2026-10-22
05:57 UTC), which moved `pcre2` 10.49-0.1.hum1 → 10.49-0.2.hum1 and `libgcc`
16.2.1-3.hum1 → 16.2.1-3.1.hum1. It did not clear the Quay rows:

| CVE | Quay severity | Package(s) | Fixed by |
|---|---|---|---|
| CVE-2026-103111 | High | `pcre2`, `pcre2-syntax` | none |
| CVE-2026-89092 | Medium | `glibc`, `glibc-common`, `glibc-langpack-en` | none |
| CVE-2026-102010 | Medium | `libgcc` | none |
| CVE-2026-97399 | Low | `glibc`, `glibc-common`, `glibc-langpack-en` | none |

Quay names the source `rhel-vex`. There is no shell and no package manager in
the image, so no in-image mutation is possible; a fix has to arrive in a newer
upstream digest. Trivy does not report these rows on this image. It runs as
UID 65532.

This is the same kind of disagreement the companion blog analyses: two
scanners, one image, different visibility. It is not a claim that the image is
clean everywhere.

### Go 1.26

Before: 12 findings — 10 HIGH rows, 2 UNKNOWN. After: 0.

| CVE | Severity | Package | Before → after |
|---|---|---|---|
| CVE-2026-111943 (alias GO-2026-6809) | HIGH | Go `stdlib` | go1.26.9 → go1.26.10 |
| CVE-2026-107891 | UNKNOWN | `musl`, `musl-utils` | 1.2.6-r2 → 1.2.6-r3 |

The 10 HIGH rows are **one** CVE counted once per Go binary that embeds the
standard library: `bin/go`, `bin/gofmt`, and eight `pkg/tool/linux_amd64/*`
executables. This is a counting artefact, not ten separate vulnerabilities.
`apk upgrade` cannot fix it; the toolchain had to move from 1.26.9 to 1.26.10.

### Rust 1.99.1 (Alpine 3.24)

Before: 3 UNKNOWN. After: 0.

| CVE | Severity | Package | Before → after |
|---|---|---|---|
| CVE-2026-107891 | UNKNOWN | `musl`, `musl-dev`, `musl-utils` | 1.2.6-r2 → 1.2.6-r3 |

### Python 3.14.9 (Alpine 3.24)

Before: 2 UNKNOWN. After: 0.

| CVE | Severity | Package | Before → after |
|---|---|---|---|
| CVE-2026-107891 | UNKNOWN | `musl`, `musl-utils` | 1.2.6-r2 → 1.2.6-r3 |

Python also moved 3.14.8 → 3.14.9 from the upstream tag. No CVE was attributed
to the interpreter version in either scan; that change is an upstream refresh.

## Build mechanisms

All builds used the current upstream tag with `--pull --no-cache`, then
`apk upgrade` where a package manager exists. The resolved upstream digests
are listed below so the exact inputs are auditable.

| Image | Resolved upstream digest | Mutation | Runtime identity |
|---|---|---|---|
| Temurin | `eclipse-temurin@sha256:fd52084c35bbac78890d95d57707d31ffc9d7a3324199e89c06be2a9dc71bfa0` | `apk upgrade`; delete `binutils` (CVE-2025-69644); create `app` | `65532:65532` |
| Corretto | `amazoncorretto@sha256:d5a42afb372d2bf5d937d7e6fb65b39c21b62a3f2af3cbcef46848a2f8364c6f` | `apk upgrade`; create `app` | `65532:65532` |
| Hummingbird | `hi/openjdk@sha256:c21f21e782b162f8b6e009c2b162fa5f3eefd6db4d0916f82906b88684e9c211` | none possible (no shell / package manager); upstream refresh only | `65532` |
| Go | `golang@sha256:27f2d3b83cfc5803c8078f8e730af0f7c431bf067afaec8f60a36fb763187cba` | `FROM` bump 1.26.9 → 1.26.10; `apk upgrade`; create `app` | `65532:65532` |
| Rust | `rust@sha256:b1d5dd5a22a09404d3e798c0cf051b689077360374eb505fa5bb93c479693d87` | `apk upgrade`; create `app` | `65532:65532` |
| Python | `python@sha256:601e99e090cb08c2784a42395487709500bc39930307fe72f3f11a8f3c430762` | `apk upgrade`; remove `pip`/`ensurepip`; create `app` | `65532:65532` |

Why each mechanism is the right one:

- **Alpine images (Temurin, Corretto, Go, Rust, Python):** the findings are
  apk packages (`musl`, `libexpat`, `libx11`, `libxi`, `libxrender`,
  `libxtst`). `apk upgrade` against the current v3.24 repository is the
  supported fix. All six fixed package versions were confirmed present in the
  rebuilt images.
- **Go:** CVE-2026-111943 is compiled into the Go standard library. No apk
  package can replace it. The base moved to `golang:1.26.10-alpine3.24`, which
  ships the fixed stdlib, and was rebuilt.
- **Temurin `binutils`:** kept deleted because no fixed Alpine build exists for
  CVE-2025-69644. The JDK does not need it; a compile-and-run probe passed.
- **Hummingbird:** immutable runtime image. The only correct operation is to
  consume a newer upstream digest. There is no `apk`, `dnf` or shell to mutate.
  The refresh did not clear the nine unfixed Quay rows; no in-image action can.

## Exact build and publish commands

```bash
cd /home/dk/Documents/git/dockerfiles

docker build --pull --no-cache -f 2026-10-23/Dockerfile.temurin \
  -t quay.io/hellodk/base-image:temurin-4.0.2-java21-2026-10-23 2026-10-23
docker build --pull --no-cache -f 2026-10-23/Dockerfile.corretto \
  -t quay.io/hellodk/base-image:corretto-4.0.2-java21-2026-10-23 2026-10-23
docker build --pull --no-cache -f 2026-10-23/Dockerfile.hummingbird \
  -t quay.io/hellodk/base-image:hummingbird-4.0.2-java21-2026-10-23 2026-10-23
docker build --pull --no-cache -f 2026-10-23/Dockerfile.golang \
  -t quay.io/hellodk/base-image:golang-1.26-2026-10-23 2026-10-23
docker build --pull --no-cache -f 2026-10-23/Dockerfile.rust \
  -t quay.io/hellodk/base-image:rust-1.99-2026-10-23 2026-10-23
docker build --pull --no-cache -f 2026-10-23/Dockerfile.python \
  -t quay.io/hellodk/base-image:python-3.14-2026-10-23 2026-10-23

docker push quay.io/hellodk/base-image:temurin-4.0.2-java21-2026-10-23
docker push quay.io/hellodk/base-image:corretto-4.0.2-java21-2026-10-23
docker push quay.io/hellodk/base-image:hummingbird-4.0.2-java21-2026-10-23
docker push quay.io/hellodk/base-image:golang-1.26-2026-10-23
docker push quay.io/hellodk/base-image:rust-1.99-2026-10-23
docker push quay.io/hellodk/base-image:python-3.14-2026-10-23
```

Scan command used for every image:

```bash
trivy image --skip-version-check --scanners vuln \
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
  quay.io/hellodk/base-image:<tag>
```

## Functional verification

| Image | Probe | Result |
|---|---|---|
| Temurin | `java -version`, `javac -version`, compile + run `Hello` | OpenJDK 21.0.12.1; `java-ok 21.0.12.1` |
| Corretto | `java -version`, `javac -version`, compile + run `Hello` | OpenJDK 21.0.12.1; `java-ok 21.0.12.1` |
| Hummingbird | `java -version`; run precompiled `Hello.class` | OpenJDK 21.0.12.1; `java-ok 21.0.12.1` |
| Go | `go version`; `go build` + run a module | go1.26.10; `go-ok` |
| Rust | `rustc --version`; compile + run `hello.rs` | rustc 1.99.1; `rust-ok x86_64` |
| Python | `python3 --version`; import `ssl`/`hashlib`; check `pip` | Python 3.14.9; `py-ok`; `pip ABSENT` |

All six ran as UID 65532. Temurin had `binutils ABSENT` after the deletion.

## Notes and limits

- **Tags.** The documented tag format is `<component>-<upstream-version>-<YYYY-MM-DD>`,
  where the date is the push date. The interim `-base3`/`-base4` tags created
  minutes earlier in the same push resolve to the same manifest digests and
  remain as aliases; the date tag is the canonical reference. Deleting the
  aliases requires a Quay API token — the Docker robot credential used for the
  push cannot delete Quay tags through the API.
- **Mutable upstream tags.** `apk upgrade` against a floating base tag is not
  bit-reproducible. The resolved upstream digests and final image digests above
  make this build auditable. For byte-for-byte reproduction, pin the `FROM`
  line to the listed upstream digest.
- **Hummingbird** is Trivy-clean before and after, but Quay reports nine
  unfixed RHEL VEX rows on both manifests. Its rebuild is a digest refresh,
  not a CVE fix. Do not quote it as "0 findings" without naming the scanner.
- **Python** had no interpreter CVE; only the two musl rows. The 3.14.9 bump is
  an upstream refresh.
- **No Prisma Cloud scan was run for this remediation.** The published images
  were judged with Trivy only. For the scanner-disagreement analysis, see the
  companion blog: `~/Documents/blogs/2026-10-23-scanner-disagreement/`.
