# Dynatrace OneAgent Deep Monitoring for Go on Alpine Linux (`glibc` + `libc6-compat` vs. Native `musl`)

This directory contains a reproducible Kubernetes + Docker demonstration and deep technical root-cause analysis showing why migrating Go services from a `glibc`-based image (such as RHEL UBI) to `alpine:latest` breaks Dynatrace OneAgent monitoring, and how to fix it **without changing the Alpine base image**.

---

## Root Cause Analysis (RCA)

### Symptom
After migrating a Go HTTP service from a UBI (`glibc`) base image to `alpine:latest`, the container starts and serves requests, but Dynatrace reports the process as `ld-musl-x86_64.so.1` or **Unknown service** with no Go deep monitoring, no PurePaths/spans, and no Go profiling data.

### Root Causes
1. **Dynamic Linker Hijacking + OneAgent Blocklist (`glibc` binary + `libc6-compat`/`gcompat` on Alpine)**
   - The Go binary was compiled against `glibc` (`PT_INTERP: /lib64/ld-linux-x86-64.so.2`) and run on Alpine using `libc6-compat` / `gcompat`.
   - `gcompat` / `libc6-compat` intercepts execution and re-launches the binary via `/lib/ld-musl-x86_64.so.1` with `libgcompat.so.0` preloaded.
   - As a result, the kernel sets `/proc/<pid>/exe` to `/lib/ld-musl-x86_64.so.1`, which is **explicitly blocklisted** in Dynatrace OneAgent's `ruxitagentproc.conf` (`[blocklist] ExecutableFilter ...,"ld-musl-x86_64.so.1"`). Running a `glibc` binary through `gcompat`/`libc6-compat` on Alpine is also officially unsupported by Dynatrace.
2. **Go Internal Linker Suppression on `musl` (`AGENT_INJECTION_SUPPRESSION_REASON_GO_MUSL_LIBC_WITH_INTERNAL_LINKER`)**
   - Recompiling on `golang:1.23-alpine` with `CGO_ENABLED=1` alone (without `-ldflags="-linkmode=external"`) still uses Go's internal linker for standard packages such as `net/http`.
   - OneAgent's Go module (`liboneagentgo.so`) explicitly suppresses injection on `musl` binaries linked with Go's internal linker, loading only `liboneagentproc.so` and producing `0` APM spans.

### Resolution
- Remove `libc6-compat` and `gcompat` from the Alpine runtime image.
- Build the Go binary inside an Alpine builder (`golang:1.23-alpine` + `gcc` + `musl-dev`) using `CGO_ENABLED=1` **and** `-ldflags="-linkmode=external"` so `gcc`/`ld` links `musl` externally.

### Validation
- **`demo-working:v2`**: `/proc/7/exe` $\rightarrow$ `/home/hellodk/service`; `liboneagentgo.so`, `libdwarf.so`, and `libelf.so.1` loaded; Go agent log reported `Injection status: Success`, `cpuSampling = 1`, `allocationSampling = 1`; Dynatrace detected `SERVICE` `demo-working` with `2,588` captured spans.
- **`demo-broken:v2`**: `/proc/7/exe` $\rightarrow$ `/lib/ld-musl-x86_64.so.1`; only `liboneagentproc.so` mapped; `0` APM services and `0` spans captured under identical HTTP load.

---

## Correct `go build` Command for Alpine + Dynatrace OneAgent

Install the C toolchain in your Alpine builder stage and compile with external linking enabled:

```dockerfile
FROM --platform=linux/amd64 golang:1.23-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-linkmode=external" -o /out/service .
```

### Why Each Flag Matters
- **`CGO_ENABLED=1`**: Produces a dynamically linked ELF binary (`PT_INTERP: /lib/ld-musl-x86_64.so.1`) so `LD_PRELOAD` (`liboneagentproc.so`) and `liboneagentgo.so` attach cleanly without needing static Go injection (`oneagentdynamizer`).
- **`-ldflags="-linkmode=external"`**: Forces Go to link via `gcc` (`musl-dev`) instead of Go's internal linker, avoiding `AGENT_INJECTION_SUPPRESSION_REASON_GO_MUSL_LIBC_WITH_INTERNAL_LINKER`.
- **`GOOS=linux GOARCH=amd64`** *(or `arm64` matching your target node architecture)*: Ensures the binary architecture matches the runtime Alpine image and OneAgent code modules.

### Flags & Packages to Avoid
- **Do not add `libc6-compat` or `gcompat`** to the runtime Alpine image.
- **Avoid stripping Go symbols/DWARF with `-ldflags="-s -w"`** unless you have verified `Go stripped binaries` support in your OneAgent version and environment settings.
- **Avoid `CGO_ENABLED=0`** if you rely on standard `LD_PRELOAD` OneAgent injection on Alpine without enabling static Go injection (`Enable Go static application monitoring` + `injectionRules`).

### Pre-Deploy Binary Verification
Confirm inside the built image that the binary points directly to `musl` and not `glibc`:

```bash
readelf -l /out/service | grep interpreter
# Expected: [Requesting program interpreter: /lib/ld-musl-x86_64.so.1]

ldd /out/service
# Expected: libc.musl-x86_64.so.1 => /lib/ld-musl-x86_64.so.1
# (must NOT show /lib64/ld-linux-x86-64.so.2 or libc.so.6)
```

---

## Summary Comparison

| Aspect | Use Case 1: Broken (`glibc` + `libc6-compat`) | Use Case 2: Working (Native `musl` + External Linker) |
|---|---|---|
| **Dockerfile** | [`Dockerfile.broken`](Dockerfile.broken) | [`Dockerfile.working`](Dockerfile.working) |
| **Builder Image** | `golang:1.23-bookworm` (`glibc`) | `golang:1.23-alpine` (`musl` + `gcc` + `musl-dev`) |
| **Build Command** | `CGO_ENABLED=1 go build -ldflags="-linkmode=external"` | `CGO_ENABLED=1 go build -ldflags="-linkmode=external"` |
| **Runtime Base Image** | `alpine:latest` + `tini` + `libc6-compat` | `alpine:latest` + `tini` (no `libc6-compat` / `gcompat`) |
| **ELF `PT_INTERP`** | `/lib64/ld-linux-x86-64.so.2` | `/lib/ld-musl-x86_64.so.1` |
| **`/proc/<pid>/exe`** | `/lib/ld-musl-x86_64.so.1` | `/home/hellodk/service` |
| **`/proc/<pid>/cmdline`** | `ld-linux-x86-64.so.2 --argv0 /home/hellodk/service --preload /lib/libgcompat.so.0 ... -- /home/hellodk/service` | `/home/hellodk/service` |
| **Loaded OneAgent Modules** | `liboneagentproc.so` only | `liboneagentproc.so`, `liboneagentgo.so`, `libdwarf.so`, `libelf.so.1` |
| **Go Agent Log** | None created | `ruxitagent_service_*.log` (`Injection status: Success`, `cpuSampling = 1`, `allocationSampling = 1`) |
| **Dynatrace Process Name** | `ld-musl-x86_64.so.1` (no `GO` technology detected) | `service` (`GO` + `musl` + `CONTAINERD`) |
| **Dynatrace APM Service & Spans** | **None (0 services, 0 spans / Unknown service)** | **`demo-working` (`2,588` spans captured across `/chain`, `/hello`, `/health`, and outbound HTTP)** |

---

## Use Case 1: Why `glibc` + `libc6-compat` / `gcompat` on Alpine Breaks Dynatrace

Many teams migrating from UBI to Alpine keep an existing CI build that compiles a Go binary with `CGO_ENABLED=1` on a `glibc` host/container (`golang:1.23-bookworm`, RHEL/UBI, Ubuntu), then copy the binary into `alpine:latest` and install `libc6-compat` (or `gcompat`) so it can start.

While the container starts and serves HTTP traffic, Dynatrace fails to instrument it for **three compounding reasons**:

### 1. Kernel Executable Hijacking (`/proc/<pid>/exe`)
- The `glibc`-compiled binary sets its ELF `PT_INTERP` header to `/lib64/ld-linux-x86-64.so.2`.
- Alpine does not ship `glibc`. `libc6-compat` / `gcompat` provides a compatibility wrapper at `/lib64/ld-linux-x86-64.so.2` that re-executes the target binary through **`/lib/ld-musl-x86_64.so.1`** with `libgcompat.so.0` preloaded.
- Because `ld-musl-x86_64.so.1` is the executable passed to `execve()`, the Linux kernel records:
  - `/proc/<pid>/exe` $\rightarrow$ `/lib/ld-musl-x86_64.so.1`
  - `/proc/<pid>/cmdline` $\rightarrow$ `ld-linux-x86-64.so.2 --argv0 /home/hellodk/service --preload /lib/libgcompat.so.0 /opt/dynatrace/oneagent-paas/agent/lib64/liboneagentproc.so -- /home/hellodk/service`

### 2. OneAgent Explicitly Blocklists `ld-musl-x86_64.so.1`
Inspecting the runtime OneAgent config delivered to the container (`/var/lib/dynatrace/oneagent/agent/config/ruxitagentproc.conf`) reveals that `ld-musl-x86_64.so.1` is explicitly excluded under `[blocklist]`:

```ini
[blocklist]
ExecutableFilter ...,"ld-musl-x86_64.so.1"
```

Because `/proc/<pid>/exe` resolves to `/lib/ld-musl-x86_64.so.1`, OneAgent's process loader hits the blocklist immediately and never injects `liboneagentgo.so`.

### 3. Unsupported ABI Mixing (`glibc` Binary + `gcompat` + `musl` OneAgent)
Dynatrace OneAgent detects `ID=alpine` and injects the **`linux-musl-x86-64`** agent libraries. Running a `glibc`-linked binary through `gcompat`/`libc6-compat` alongside a `musl`-compiled OneAgent module is an explicitly unsupported configuration—resulting in missing Go code-module injection and **Unknown service** / `ld-musl-x86_64.so.1` in Dynatrace.

---

## Use Case 2: Fixing Deep Monitoring Without Changing the `alpine:latest` Base Image

If the runtime base image must remain `alpine:latest`:

1. **Compile natively against `musl` in an Alpine builder stage** (`golang:1.23-alpine` + `apk add --no-cache gcc musl-dev`).
2. **Remove `libc6-compat` and `gcompat`** from the Alpine runtime image.
3. **Force external linking (`-ldflags="-linkmode=external"`) with `CGO_ENABLED=1`** (and do not strip symbols with `-s -w`).

### Critical Discovery: Why `-ldflags="-linkmode=external"` Is Required on Alpine

Even when compiling on `golang:1.23-alpine` with `CGO_ENABLED=1`, a Go binary using standard packages (such as `net/http`) defaults to Go's **internal linker** unless forced to link externally.

Inspecting `liboneagentgo.so` (`1.351.113`) shows that OneAgent explicitly suppresses Go injection on `musl` when Go's internal linker is used:

```text
AGENT_INJECTION_SUPPRESSION_REASON_GO_MUSL_LIBC_WITH_INTERNAL_LINKER
```

Adding `-ldflags="-linkmode=external"` causes `go build` to link via `gcc` (`musl-dev`), producing a standard dynamically-linked `musl` ELF binary (`PT_INTERP: /lib/ld-musl-x86_64.so.1`) that invokes `musl`'s standard startup path. With that single flag:

- `/proc/<pid>/exe` resolves cleanly to `/home/hellodk/service`.
- `liboneagentproc.so` injects `linux-musl-x86-64/liboneagentgo.so`, `libdwarf.so`, and `libelf.so.1`.
- OneAgent initializes Go instrumentation, HTTP/outbound tracing, and CPU/allocation sampling (`agentCapability.cpuSampling = 1`, `agentCapability.allocationSampling = 1`).

> **Note on static binaries (`CGO_ENABLED=0`)**: Purely static Go binaries have no `PT_INTERP` / dynamic linker, so `LD_PRELOAD` cannot inject `liboneagentproc.so`. Static injection requires `oneagentdynamizer` (`Enable Go static application monitoring` in **Settings $\rightarrow$ Monitored technologies $\rightarrow$ Go**), and still respects `injectionRules` (`EXCLUDE:EQUALS,LINKAGE,static` unless matched by namespace/explicit rules). Using `CGO_ENABLED=1` with `-ldflags="-linkmode=external"` on `musl` avoids static injection complexity altogether.

---

## Repository Contents

- [`main.go`](main.go) / [`go.mod`](go.mod): Standard Go HTTP service exposing `/health`, `/hello`, and `/chain` (makes an outbound HTTP request to `TARGET_URL` to exercise distributed tracing).
- [`Dockerfile.broken`](Dockerfile.broken): Reproduces the broken `glibc` + `libc6-compat` + `tini` pattern on `alpine:latest`.
- [`Dockerfile.working`](Dockerfile.working): Fixed native `musl` + `-ldflags="-linkmode=external"` + `tini` build on `alpine:latest` without `libc6-compat`.
- [`k8s/operator-values.yaml`](k8s/operator-values.yaml): Helm values for `dynatrace-operator` on `k0s` (`csidriver.kubeletPath: "/var/lib/k0s/kubelet"`).
- [`k8s/dynakube.yaml`](k8s/dynakube.yaml): `DynaKube` (`cloudNativeFullStack`) template scoped to the `poc` namespace and `amd64` nodes.
- [`k8s/demo-apps.yaml`](k8s/demo-apps.yaml): Deployments and Services for `demo-broken` and `demo-working` in `poc`.

---

## Reproducing Step by Step

### 1. Install Dynatrace Operator & `DynaKube`

> **Important (`k0s` & Webhook Namespaces):**
> - On `k0s`, kubelet lives at `/var/lib/k0s/kubelet` instead of `/var/lib/kubelet`, so set `csidriver.kubeletPath: "/var/lib/k0s/kubelet"`.
> - `dynatrace-operator` intentionally skips webhook injection in its own `dynatrace` namespace, so deploy application workloads into a separate monitored namespace (e.g., `poc`).

```bash
helm upgrade --install dynatrace-operator oci://public.ecr.aws/dynatrace/dynatrace-operator \
  --namespace dynatrace --create-namespace \
  -f k8s/operator-values.yaml \
  --wait --timeout 180s
```

Create the token secret directly in Kubernetes (never commit tokens to Git):

```bash
kubectl create secret generic dynakube -n dynatrace \
  --from-literal=apiToken='<DYNATRACE_OPERATOR_TOKEN>' \
  --from-literal=dataIngestToken='<DYNATRACE_DATA_INGEST_TOKEN>' \
  --dry-run=client -o yaml | kubectl apply -f -
```

Update `<YOUR_ENVIRONMENT_ID>` in `k8s/dynakube.yaml` and apply:

```bash
kubectl apply -f k8s/dynakube.yaml
```

### 2. Build & Push Both Images

```bash
docker build -f Dockerfile.broken -t <REGISTRY_USER>/demo-go-alpine-broken:v2 .
docker push <REGISTRY_USER>/demo-go-alpine-broken:v2

docker build -f Dockerfile.working -t <REGISTRY_USER>/demo-go-alpine-working:v2 .
docker push <REGISTRY_USER>/demo-go-alpine-working:v2
```

### 3. Deploy & Generate Traffic

```bash
kubectl create namespace poc --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f k8s/demo-apps.yaml
kubectl rollout status deployment/demo-broken deployment/demo-working -n poc

kubectl run load-gen --rm -i --restart=Never --image=curlimages/curl:8.10.1 -n poc -- \
  sh -c 'end=$(($(date +%s)+30)); while [ $(date +%s) -lt $end ]; do curl -s http://demo-broken:8080/chain >/dev/null; curl -s http://demo-working:8080/chain >/dev/null; done'
```

### 4. Verify Inside Both Pods

Check `/proc/<pid>/exe`, `/proc/<pid>/cmdline`, mapped OneAgent shared libraries, and Go agent logs:

```bash
# Broken pod: exe points to /lib/ld-musl-x86_64.so.1; no liboneagentgo.so
kubectl exec -n poc deploy/demo-broken -- sh -c '
  for p in $(ls /proc | grep "^[0-9]*$"); do
    c=$(tr "\0" " " < /proc/$p/cmdline 2>/dev/null)
    if echo "$c" | grep -q "/home/hellodk/service"; then
      echo "PID=$p exe=$(readlink /proc/$p/exe) cmd=$c"
      grep -i oneagent /proc/$p/maps | awk "{print \$6}" | sort -u
    fi
  done
'

# Working pod: exe points to /home/hellodk/service; liboneagentgo.so is loaded
kubectl exec -n poc deploy/demo-working -- sh -c '
  for p in $(ls /proc | grep "^[0-9]*$"); do
    c=$(tr "\0" " " < /proc/$p/cmdline 2>/dev/null)
    if [ "$c" = "/home/hellodk/service " ]; then
      echo "PID=$p exe=$(readlink /proc/$p/exe) cmd=$c"
      grep -i oneagent /proc/$p/maps | awk "{print \$6}" | sort -u
    fi
  done
  ls -la /var/lib/dynatrace/oneagent/log/go/
'
```

---

## What If You Cannot Recompile the Binary?

If you are running a closed-source/third-party `glibc` binary and cannot recompile it against `musl` or switch to a `glibc` runtime base image (such as `ubi-micro` or `gcr.io/distroless/base-debian12`):

1. **Disable OneAgent code-module injection** on that workload so OneAgent does not mix `musl` injection with a `glibc`/`gcompat` binary:
   ```yaml
   metadata:
     annotations:
       oneagent.dynatrace.com/inject: "false"
   ```
2. **Fix Process Naming** (for OS/container metrics) using **Dynatrace Declarative Process Grouping** matched on `cmdline` instead of `/proc/<pid>/exe`.
3. **Use OpenTelemetry (OTLP)** to export traces, metrics, and logs to Dynatrace (`/api/v2/otlp`), which does not rely on `LD_PRELOAD` or `PT_INTERP`.
