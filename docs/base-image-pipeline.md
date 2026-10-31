# Base-image publishing pipeline — decisions and controls

Status: **design resolved, not implemented.**
Scope: the seven base images in `base-images/`, the `cve-agent` policy layer, and the
GitHub Actions workflows that orchestrate them.

This document resolves the four items that were open before implementation:

1. registry immutability and race-condition protection;
2. digest and attestation verification after promotion;
3. the Trivy vulnerability acceptance policy;
4. SBOM generation and signing.

It also records the division of responsibility: **Actions orchestrates, `cve-agent`
enforces.** No gate is re-implemented in YAML.

Facts marked **[verified]** were reproduced locally on 2026-10-31 with the tool
versions listed in §8. Facts marked **[pilot]** depend on credentials or on Quay
behaviour that cannot be checked without a push, and are explicit gates in the
first pilot.

---

## 0. The shape of the pipeline

Two loops, one publication path.

```
loop A — keep inputs current (daily)
  Dependabot/Renovate PR: FROM <tag>@sha256:<new-index-digest>
  PR workflow: build + scan, no push, evidence attached to the PR
  human review + merge

loop B — publish on merge (only when base-images/ changed)
  build once -> OCI layout -> scan the exact layout -> cve-agent gate
  -> push (single registry write) -> sign -> read back and verify
  -> email stakeholders -> GitHub Release with evidence

loop C — verify what is published (every 3 days)
  re-scan the current digests with a fresh Trivy DB
  no rebuild, no tag mutation; regression opens an issue and emails
```

A scheduled job never publishes. Publication is always the consequence of a
reviewed merge. This is the "reviewable publishes" decision, expressed as code.

---

## 1. Registry immutability and race-condition protection

### 1.1 Tag grammar

```
<component>-<upstream-version>-<YYYYMMDD>-<sha12>
```

- `component` — `node | python | golang | rust | temurin | corretto | hummingbird | ninja`
- `upstream-version` — the version in the pinned `FROM` tag, verbatim
  (`22.20.0`, `3.14.0`, `21.0.12.1_1`)
- `YYYYMMDD` — UTC date of the build
- `sha12` — first 12 hex characters of the commit that changed the pin

Examples:

```
node-22.20.0-20261101-a1b2c3d4e5f6
temurin-21.0.12.1_1-20261101-a1b2c3d4e5f6
ninja-3.24.1-20261101-a1b2c3d4e5f6
```

No `latest`. No bare major tag. No moving tag. The tag identifies the source
state; the digest identifies the exact bytes. Both are recorded in the release
evidence.

The tag is deterministic from `(component, upstream version, date, commit)`.
Re-running the same inputs on the same day produces the same tag. That is
deliberate: a retry is either idempotent (same content, same digest) or it fails
the read-back and stops.

### 1.2 Quay-side immutability

Quay exposes tag-immutability policies at organisation and repository level:

```
POST https://quay.io/api/v1/organization/hellodk/immutabilitypolicy/
Authorization: Bearer <org-admin OAuth token>
Content-Type: application/json

{"tagPattern": "^(node|python|golang|rust|temurin|corretto|hummingbird|ninja)-[0-9][0-9A-Za-z._]*-[0-9]{8}-[0-9a-f]{12}$",
 "tagPatternMatches": true}
```

`tagPatternMatches: true` means *matching tags are immutable*. The regex matches
only the new release shape, so legacy tags (`node-22-base`,
`temurin-4.0.2-java21-base2`, …) and cosign storage tags (`sha256-<64hex>`,
`sha256-<64hex>.sig`, `sha256-<64hex>.att`) are outside the policy.

What the policy must be relied on for:

- overwrite of a matching tag is rejected by the registry;
- deletion of a matching tag is rejected;
- auto-prune does not remove it;
- label changes on it are rejected.

**[pilot]** The endpoint exists on `quay.io` (it returns `403` unauthenticated,
not `404`), but the hosted service is not the same as a self-hosted Quay with
`FEATURE_IMMUTABLE_TAGS` enabled. The first pilot must, with an org-admin token:

1. create the policy;
2. read it back;
3. attempt to move a throwaway matching tag and confirm the registry rejects it;
4. delete the throwaway policy and tag.

If the hosted service does not expose the feature, this is a **residual risk**,
not something to paper over. The fallback is §1.4 plus digest-addressed releases.

### 1.3 There is no compare-and-swap

Quay's `PUT /api/v1/repository/{repo}/tag/{tag}` is an upsert. There is no
documented atomic "create only if absent". Therefore no client-side sequence can
make tag creation atomic. The honest statement is:

- **Preventive control:** registry immutability (when available).
- **Detective controls:** deterministic tag, pre-push existence check, post-push
  digest read-back, release recorded only after verification.
- **Residual window:** between the existence check and the push, a second writer
  with valid credentials could create the tag. The design shrinks that window to
  one API call and makes any collision fail closed, but it cannot close it
  without registry support.

### 1.4 Layered controls

| Layer | Control | Prevents | Detects |
|---|---|---|---|
| 1 | Deterministic tag (§1.1) | ambiguity about what a tag means | content drift on retry |
| 2 | `cve-agent` G1 existence check | the common overwrite | tag already published |
| 3 | Quay immutability policy (§1.2) | overwrite/delete at the registry | — |
| 4 | Actions `concurrency: publish-<component>` | two workflow runs for the same component | — |
| 5 | Single writer credential | ad-hoc pushes by automation | — |
| 6 | Post-push digest read-back (§2) | — | any mismatch between built and stored artifact |
| 7 | Evidence written only after verification | a bad publish being announced | — |

Notes:

- The concurrency group is **not** a security boundary. It serialises workflow
  runs; it does not constrain a human with write access.
- The robot account used by the publish job gets **write** on
  `hellodk/base-image` only. It does not get org-admin, so it cannot edit the
  immutability policy or unset immutability on a tag.
- The org-admin token used once to create the policy is not a workflow secret.

### 1.5 Failure semantics

A tag is never moved. If publication fails after the tag exists:

1. the release is **not** recorded and **not** emailed as usable;
2. the tag is marked `failed` in the evidence and in the run summary;
3. the next attempt requires a new commit (the `sha12` changes), which yields a
   new tag;
4. if the failure is a verification failure, stakeholders get an explicit
   "do not use `<tag>`" email, because the bytes are in the registry even though
   the release was not announced.

This is the cost of immutability: a burned tag is cheaper than a moved one.

---

## 2. Digest and attestation verification after promotion

### 2.1 What is signed, and what that covers

BuildKit attaches SBOM and provenance as an **attestation manifest** inside the
image index. The registry tag points at the index. The chain is:

```
cosign signature
  -> index digest
       -> platform manifest digest(es)
       -> attestation manifest digest
            -> SBOM blob (SPDX JSON)
            -> provenance blob (SLSA v1)
            -> subject.digest == platform manifest digest
```

Signing the index digest therefore commits to the SBOM and provenance bytes. No
second signature over the SBOM is needed, and none is created (§4).

**[verified]** A build with `--sbom=true --provenance=mode=max --output
type=oci` produces exactly this structure: a nested index containing the
`linux/amd64` manifest plus a manifest with
`vnd.docker.reference.type=attestation-manifest`, whose layers are the SPDX and
SLSA in-toto statements and whose `subject.digest` is the platform manifest.

### 2.2 Verification sequence (fail closed)

Run after the push, before the release is recorded or emailed.

1. **Digest read-back.** Read the tag from Quay:
   `GET /api/v1/repository/hellodk/base-image/tag/?specificTag=<tag>&onlyActiveTags=true`.
   Assert `manifest_digest` equals the local **image index** digest and
   `is_manifest_list` is `true`. (The image index is the nested index inside the
   OCI layout's `index.json`; that nested digest is what the tag points to, not
   the digest of `index.json` itself.)
2. **Raw manifest equality.** `docker buildx imagetools inspect --raw
   quay.io/hellodk/base-image:<tag> | sha256sum` must equal the same digest.
   This catches a registry that rewrites or normalises the manifest.
3. **Index structure.** Parse the raw index:
   - one manifest per built platform, each with a known `platform`;
   - one attestation manifest per platform manifest;
   - each attestation manifest has `subject.digest` equal to its platform
     manifest digest;
   - each attestation has an SPDX layer
     (`in-toto.io/predicate-type: https://spdx.dev/Document`) and a provenance
     layer (`https://slsa.dev/provenance/v1`).
4. **Signature.** `cosign verify <ref>@<index-digest>` with:
   - `--certificate-identity-regexp '^https://github\.com/hellodk/dockerfiles/\.github/workflows/publish\.yml@refs/heads/main$'`
   - `--certificate-oidc-issuer https://token.actions.githubusercontent.com`

   The signed claim must name the index digest in
   `critical.image.docker-manifest-digest`.
5. **SBOM identity.** Extract the SPDX document from the registry
   (`docker buildx imagetools inspect <ref> --format '{{ json .SBOM.SPDX }}'`)
   and compare its SHA-256 with the predicate hash recorded before the push.
   Also assert the expected base package is present (for example
   `alpine-baselayout`) and that the document is not empty.
6. **Re-pull and re-scan.** `trivy image --image-src remote
   quay.io/hellodk/base-image@<index-digest>` with a fresh DB. The
   CRITICAL/HIGH set must be identical to the pre-push scan. This detects
   registry-side substitution and scan drift.
7. **Functional probe.** Run the image as the non-root user and check:
   `id -u == 65532`, the component's version command works, `TZ` resolves to
   `Asia/Kolkata`, and the expected entrypoint/CMD is empty where it should be.

Any failure stops the release. Step 6 is the reason the design does not need a
staging repository: the scan that gates the push is performed on the exact OCI
layout that is pushed, and the post-push scan proves the registry returned the
same bytes.

### 2.3 Evidence

The `cve-agent` writes `evidence/publish.json` (schema in §5.3) and the workflow
attaches it to a GitHub Release for the tag. The release is created **after**
§2.2 passes. The evidence contains the digests, the gate decisions, the Trivy
DB version and timestamp, the exception IDs used, the signing identity, and the
verification results.

---

## 3. Trivy vulnerability acceptance policy

### 3.1 Scanner authority

- **Trivy is the only gate scanner.** Other scanners (Grype, Docker Scout,
  Snyk) may be run for information, but their results never change the gate.
  This is the operational consequence of the scanner-disagreement write-up:
  one authority, one policy.
- Trivy is pinned by version and installed from the official release with a
  checksum check. The action, if used, is pinned by commit SHA.
- The DB is updated at the start of every gated run. `--skip-db-update` is
  forbidden in the gate. The DB version and `UpdatedAt` are recorded; a DB older
  than 24 hours fails the run.
- The scan target is the extracted OCI layout that will be pushed, not a
  separately built image. **[verified]** `trivy image --input <layout-dir>`
  scans the layout; the OCI tar must be extracted first (Trivy treats the tar as
  a Docker save archive and fails).
- `--ignore-unfixed` is **not** used. Unfixed findings are classified from
  `FixedVersion`, not hidden.

### 3.2 Gate rules

Applied by `cve-agent` (new publish mode), in order:

| Rule | Condition | Result |
|---|---|---|
| P1 | any `CRITICAL` in the new artifact, fixed or unfixed | **block**, unless a CRITICAL exception is approved (§3.3) |
| P2 | any `HIGH` with a non-empty `FixedVersion` | **block** |
| P3 | any `HIGH` without a fix that is **new** versus the baseline | **block**, unless covered by an exception |
| P4 | any new `CRITICAL`/`HIGH` ID versus the baseline (set difference, not count) | **block** |
| P5 | MEDIUM / LOW | report only; never block |
| P6 | scan incomplete (Trivy error, empty result, stale DB) | **block** |

Baseline = the vulnerability set of the digest currently recorded as `current`
for that component in `base-images/current.json`. For a first publish there is
no baseline; P1–P3 apply as written.

Deliberate choices:

- **Counts are not the gate.** The existing G3 rule ("total must decrease") is
  kept for the remediation loop, where it makes sense, but not for fresh
  publishes: a new upstream release can legitimately add an unfixed HIGH. The
  publish gate compares *sets of IDs*, so a regression is visible and a
  like-for-like refresh is not punished.
- **MEDIUM/LOW do not block.** A hard zero-all-severities gate is not achievable
  with Alpine/UBI and would be bypassed within a week. The enforceable target is
  zero CRITICAL and zero fixable HIGH. The "free of any vulnerabilities" goal is
  tracked as a reported metric, not a binary gate.
- **No `--ignore-unfixed`.** An unfixed HIGH is still visible in the report and
  in the email; it simply does not block when it is inherited and unchanged.

### 3.3 Exceptions

`cve-agent/exceptions.yaml`, reviewed like code:

```yaml
version: 1
exceptions:
  - id: CVE-2025-69644
    component: temurin
    package: binutils
    reason: "objdump DoS; binutils is removed from the image, nothing depends on it"
    owner: dk
    approved_by: dk
    created: 2026-10-23
    expires: 2027-01-21
    evidence: "base-images/Dockerfile.temurin#L4-L8"
```

Rules enforced by code:

- exact `id` + `component` + `package`; no wildcards, no severity wildcards;
- `expires - created <= 90` days (30 for CRITICAL);
- expired or malformed exception = gate failure, not a warning;
- an exception that no longer matches any finding is reported as stale and must
  be removed in the next PR;
- removing the package or refreshing the base is preferred over an exception and
  must be stated in the PR when chosen.

### 3.4 Scheduled re-scan

Every 3 days, loop C scans each `current` digest with a fresh DB:

- new fixable HIGH/CRITICAL → open/refresh a GitHub issue, email stakeholders;
- no change → record the scan in the run summary, no email noise;
- never rebuild, never move a tag. The fix is a Dependabot PR plus a new
  publish, which is the normal path.

---

## 4. SBOM generation and signing

### 4.1 One SBOM, one generator

- Generator: BuildKit's built-in Syft scanner, invoked with `--sbom=true`
  (equivalently `--attest type=sbom`).
- Format: **SPDX JSON**, the in-toto SPDX predicate
  (`https://spdx.dev/Document`). This is BuildKit's default and the format
  Docker documents. **[verified]** the attestation layer carries exactly that
  predicate type and a `syft` creator string.
- Location: embedded in the image index as an attestation manifest. It is not
  written to the repo and not re-generated by Trivy.
- Trivy's CycloneDX output is **not** published as an SBOM. It is a scan report.
  Publishing it as a second SBOM would create two sources of truth and two
  things to sign. If a consumer needs CycloneDX, it is derived on demand from
  the SPDX document.

**[verified]** `--sbom=true` requires a driver that supports attestations. The
classic `docker` driver fails with "Attestation is not supported for the docker
driver". CI uses `docker/setup-buildx-action` (docker-container driver).

### 4.2 One signature

- Tool: cosign, keyless, GitHub OIDC (`permissions: id-token: write`).
- Subject: the **index digest**, after the push.
- Storage: cosign's bundle tag (`sha256-<index-digest>`) for cosign v3, or
  `sha256-<index-digest>.sig` for v2. The cosign major version is pinned and
  recorded in the evidence. These tags are excluded from the immutability regex.
- Transparency log: Rekor. The repository is public, so a public log is
  appropriate.
- Identity recorded in evidence:
  `https://github.com/hellodk/dockerfiles/.github/workflows/publish.yml@refs/heads/main`,
  issuer `https://token.actions.githubusercontent.com`.

Why not `cosign attest` by default: it would create a second copy of the same
SBOM as a DSSE envelope. The BuildKit attestation is already bound by the signed
index digest, so the extra copy adds storage and a second thing that can drift,
without adding a security property. If a downstream policy engine requires
`cosign verify-attestation`, an optional compatibility step can be enabled; it
must use the extracted SPDX predicate unchanged and record
`sha256(predicate)` so the two copies are provably identical.

### 4.3 What the signature does and does not prove

It proves that the workflow identity signed *this index digest*. It does not
prove that the image is vulnerability-free; that is the Trivy gate's job. It
does not prove the base image upstream is trustworthy; that is the digest pin's
job. Keep the three claims separate in the email and the evidence.

---

## 5. Orchestration versus policy

### 5.1 Contract

GitHub Actions:

- checks out, sets up buildx, builds the OCI layout;
- calls `cve-agent` and reacts to its exit code;
- sends email and creates the GitHub Release from the agent's evidence;
- never parses Trivy output and never decides pass/fail.

`cve-agent` (new deterministic `publish` mode, no LLM):

```
python3 -m agent.publish \
  --layout out/layout \
  --component node \
  --tag node-22.20.0-20261101-a1b2c3d4e5f6 \
  --baseline base-images/current.json \
  --evidence out/evidence \
  --push-mode dry-run|auto
```

It reuses `guardrails.py` (G1, G3, G4, G5, G7) and adds P1–P6. It performs the
Trivy scan, the gate, the push (`skopeo copy --all`), the cosign signature, and
the §2.2 verification. The LLM is not on this path.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | published and verified |
| 10 | blocked by policy (P1–P6 / G3) |
| 11 | registry conflict (tag exists, or read-back mismatch) |
| 12 | post-push verification failed |
| 20 | tool/transport error |

### 5.2 Why the push is inside the agent

The push, the signature, and the read-back must all use the same digest value.
Splitting them across YAML steps invites the digest to be re-derived in three
places. Keeping them in one deterministic module is the same reasoning that put
G1–G7 in `guardrails.py`.

### 5.3 Evidence schema

```json
{
  "schema": 1,
  "component": "node",
  "tag": "node-22.20.0-20261101-a1b2c3d4e5f6",
  "source": {"repo": "hellodk/dockerfiles", "commit": "…", "workflow": "publish.yml",
             "run_id": "…", "run_attempt": 1},
  "base": {"ref": "node:22.20.0-alpine3.24@sha256:…", "digest": "sha256:…"},
  "artifact": {"index_digest": "sha256:…",
               "platforms": {"linux/amd64": "sha256:…"},
               "attestation_digest": "sha256:…"},
  "sbom": {"format": "spdx-json", "predicate_sha256": "…", "packages": 42},
  "scan": {"trivy_version": "0.70.0", "db_version": "…", "db_updated_at": "…",
           "critical": 0, "high": 0, "high_fixable": 0,
           "medium": 3, "low": 10, "new_vs_baseline": []},
  "gate": {"result": "pass", "rules": ["P1", "P2", "P3", "P4", "P6"],
           "exceptions": []},
  "signature": {"tool": "cosign", "version": "v3.1.4", "mode": "keyless",
                "identity": "…publish.yml@refs/heads/main",
                "issuer": "https://token.actions.githubusercontent.com",
                "rekor": true},
  "verification": {"digest_readback": "pass", "raw_manifest": "pass",
                   "attestation_subject": "pass", "signature": "pass",
                   "sbom_match": "pass", "rescan": "pass", "probe": "pass"},
  "timestamp": "2026-11-01T…Z"
}
```

### 5.4 Workflows

| File | Trigger | Does |
|---|---|---|
| `.github/dependabot.yml` | daily | opens digest-pin PRs for `base-images/` and dev Dockerfiles |
| `.github/workflows/pr-build.yml` | PR touching `base-images/**` | build + scan, no push; posts the summary as a check |
| `.github/workflows/publish.yml` | push to `main` touching `base-images/**`, manual | build, agent gate, push, sign, verify, email, release |
| `.github/workflows/rescan.yml` | schedule every 3 days, manual | re-scan current digests, issue + email on regression |

Common properties: actions pinned by SHA; `permissions: contents: read` plus
`id-token: write` only where signing happens; Quay robot credentials from
secrets; `concurrency` per component with `cancel-in-progress: false`; no
`pull_request_target`.

### 5.5 Email

One email per publish run and per rescan run, sent through the SMTP relay with a
small stdlib `smtplib` script (no unpinned mail action). It contains: component,
tag, digest, base digest, gate result, counts by severity, exceptions used, and
links to the workflow run and the GitHub Release. On failure, the email states
"do not use" and names the tag. If the relay fails, the job retries and then
opens an issue; a publish that is already verified is not invalidated by a mail
outage, but the outage is visible.

---

## 6. Dockerfile policy (unchanged, restated for the record)

- Pin every base as `tag@sha256:<index-digest>`. No `latest`, no bare major tag.
- Remove `apk upgrade --no-cache` from all seven images. The digest refresh is
  the upgrade; a blanket upgrade makes the build non-reproducible and hides
  which package changed.
- Keep explicit, commented package removals where upstream lags
  (`apk del binutils` in `Dockerfile.temurin`) and pair them with an exception.
- `Dockerfile.rust` must move from `rust:1-alpine3.24` to a specific version.
- Package pins (`apk add tzdata=…`) only when a named CVE requires it, with the
  CVE and the reason in a comment. Note that Alpine removes old package builds
  from the CDN, so a pin is a short-lived measure, not a reproducibility
  strategy.
- Dev Dockerfiles reference `quay.io/hellodk/base-image:<tag>@sha256:<digest>`;
  Dependabot updates them. "Current" is the digest recorded in git.

---

## 7. Migration and pilot gates

1. Resolve the current index digest for each of the seven bases; rewrite the
   `FROM` lines with `tag@sha256:…`; remove `apk upgrade`.
2. Add `base-images/current.json` with the current tag/digest per component.
3. Implement `agent/publish.py` and the three workflows; keep `run.py` for the
   remediation loop.
4. Pilot with **node** (simplest, no tzdata), then python/golang/rust, then the
   Java trio, then ninja.
5. Pilot must pass these gates before the schedule is enabled:
   - Quay stores the index and the attestation manifest **[pilot]**;
   - the immutability policy is active and rejects a throwaway overwrite
     **[pilot]**;
   - cosign keyless verification succeeds with the workflow identity;
   - `imagetools inspect --format '{{ json .SBOM.SPDX }}'` returns the same
     predicate hash as the local layout;
   - the SMTP relay delivers to the distribution list;
   - a deliberately broken scan blocks the push (negative test).

---

## 8. Verified locally on 2026-10-31

| Fact | Evidence |
|---|---|
| Classic `docker` driver rejects attestations | `--sbom=true` failed with "Attestation is not supported for the docker driver" |
| `docker-container` driver supports them | build succeeded with `--sbom=true --provenance=mode=max` |
| OCI export embeds attestations | nested index: platform manifest + `attestation-manifest`, SPDX + SLSA layers, `subject.digest` set |
| Trivy scans the layout directory | `trivy image --input <dir>` returned the Alpine artifact; the tar form failed |
| `skopeo copy` without `--all` drops attestations | pushed manifest was the platform manifest only |
| `skopeo copy --all` preserves them byte-for-byte | pushed index SHA-256 equalled the nested index digest from the layout |
| cosign signs and verifies the index digest | signature claim contained `docker-manifest-digest` = index digest |
| SBOM extraction from a registry works | `imagetools inspect --format '{{ json .SBOM.SPDX }}'` returned SPDX with a `syft` creator |

Versions: docker buildx v0.38.1, BuildKit v0.33.1, Trivy 0.70.0, skopeo 1.13.3,
cosign v3.1.4, syft v1.51.0 (BuildKit plugin).

## 9. Open items that need credentials or a pilot push

- Quay hosted immutability policy: enablement and exact rejection behaviour.
- Quay acceptance of attestation manifests (`artifactType`, `subject`).
- Quay OCI 1.1 referrers support (would let cosign avoid the extra tag).
- SMTP relay host, port, TLS mode, sender, distribution list.
- Whether `ninja` should carry the Alpine version or its own release version in
  the tag.
