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
- **`demo-working` (`v3`)**: `/proc/7/exe` $\rightarrow$ `/home/hellodk/service`; `liboneagentgo.so`, `libdwarf.so`, and `libelf.so.1` loaded; Go agent log reported `Injection status: Success`, `cpuSampling = 1`, `allocationSampling = 1`; Dynatrace detected `SERVICE` `demo-working` with captured server spans (`GET /chain`, `GET /hello`, `GET /health`) and traced client calls to `demo-broken` (tested with default tenant Go settings).
- **`demo-broken` (`v3`)**: `/proc/7/exe` $\rightarrow$ `/lib/ld-musl-x86_64.so.1`; only `liboneagentproc.so` mapped; `0` APM services and `0` server spans captured under identical HTTP load.

---

## Correct `go build` Command for Alpine + Dynatrace OneAgent

Install the C toolchain in your Alpine builder stage and compile with external linking enabled:

```dockerfile
FROM golang:1.23.12-alpine3.22 AS builder
ARG TARGETARCH=amd64
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=1 GOOS=linux GOARCH=${TARGETARCH} \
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
| **Builder Image** | `golang:1.23.12-bookworm` (`glibc`) | `golang:1.23.12-alpine3.22` (`musl` + `gcc` + `musl-dev`) |
| **Build Command** | `CGO_ENABLED=1 go build -ldflags="-linkmode=external"` | `CGO_ENABLED=1 go build -ldflags="-linkmode=external"` |
| **Runtime Base Image** | `alpine:3.22.2` + `tini` + `tzdata` + `libc6-compat` | `alpine:3.22.2` + `tini` + `tzdata` (no `libc6-compat` / `gcompat`) |
| **ELF `PT_INTERP`** | `/lib64/ld-linux-x86-64.so.2` | `/lib/ld-musl-x86_64.so.1` |
| **`/proc/<pid>/exe`** | `/lib/ld-musl-x86_64.so.1` | `/home/hellodk/service` |
| **`/proc/<pid>/cmdline`** | `ld-linux-x86-64.so.2 --argv0 /home/hellodk/service --preload /lib/libgcompat.so.0 ... -- /home/hellodk/service` | `/home/hellodk/service` |
| **Loaded OneAgent Modules** | `liboneagentproc.so` only | `liboneagentproc.so`, `liboneagentgo.so`, `libdwarf.so`, `libelf.so.1` |
| **Go Agent Log** | None created | `ruxitagent_service_*.log` (`Injection status: Success`, `cpuSampling = 1`, `allocationSampling = 1`) |
| **Dynatrace Process Name** | `ld-musl-x86_64.so.1` (no `GO` technology detected) | `service` (`GO` + `musl` + `CONTAINERD`) |
| **Dynatrace APM Service & Spans** | **None (0 services, 0 spans / Unknown service)** | **`demo-working` (`2,588` spans captured across `/chain`, `/hello`, `/health`, and outbound HTTP)** |

---

## Architecture & Execution Flow Diagrams

### 1. Broken (`glibc` + `libc6-compat`) vs. Working (Native `musl` + External Linker)

```mermaid
flowchart LR
    subgraph Broken["Use Case 1: Broken (glibc + libc6-compat on Alpine)"]
        direction TB
        B1["Go Build on Bookworm (CGO_ENABLED=1)"] --> B2["ELF PT_INTERP: /lib64/ld-linux-x86-64.so.2"]
        B2 --> B3["Alpine + libc6-compat Redirects to /lib/ld-musl-x86_64.so.1"]
        B3 --> B4["Kernel sets /proc/pid/exe = /lib/ld-musl-x86_64.so.1"]
        B4 --> B5["OneAgent ruxitagentproc.conf Blocklist Matches ld-musl-x86_64.so.1"]
        B5 --> B6["Result: Only liboneagentproc.so Mapped / 0 Services / 0 Spans"]
    end

    subgraph Working["Use Case 2: Working (Native musl + External Linker on Alpine)"]
        direction TB
        W1["Go Build on Alpine (CGO_ENABLED=1, -linkmode=external)"] --> W2["ELF PT_INTERP: /lib/ld-musl-x86_64.so.1"]
        W2 --> W3["Alpine Runtime (No libc6-compat, Direct Execution)"]
        W3 --> W4["Kernel sets /proc/pid/exe = /home/hellodk/service"]
        W4 --> W5["liboneagentproc.so Loads liboneagentgo.so + libdwarf.so + libelf.so.1"]
        W5 --> W6["Result: Go Service Detected / 2,588 Spans / CPU & Alloc Sampling"]
    end
```

### 2. Go Linker Decision Tree on Alpine (`musl`)

```mermaid
flowchart TD
    Start["Building Go Binary on Alpine (musl)"] --> CGO{"CGO_ENABLED=1?"}
    CGO -- "No (CGO_ENABLED=0)" --> Static["Static ELF (No PT_INTERP)"]
    Static --> StaticRes["LD_PRELOAD Skipped, Requires oneagentdynamizer Static Go Mode"]
    CGO -- "Yes (CGO_ENABLED=1)" --> Linker{"Linker Mode?"}
    Linker -- "Default Internal Linker" --> Internal["Go Internal Linker (.hash, No External libc Startup)"]
    Internal --> InternalRes["Suppressed: AGENT_INJECTION_SUPPRESSION_REASON_GO_MUSL_LIBC_WITH_INTERNAL_LINKER"]
    Linker -- "External Linker (-linkmode=external)" --> External["gcc and musl-dev External Linker"]
    External --> ExternalRes["Dynamic musl ELF loads liboneagentgo.so cleanly"]
```

### 3. Kubernetes (`k0s`) OneAgent Injection & Telemetry Pipeline

```mermaid
sequenceDiagram
    participant DK as DynaKube CR
    participant OP as dynatrace-operator
    participant WH as dynatrace-webhook
    participant CSI as oneagent-csi-driver
    participant POD as demo-working Pod
    participant AG as ActiveGate and Grail

    DK->>OP: Reconcile cloudNativeFullStack for poc namespace
    Note over OP: Skips dynatrace namespace and labels poc for injection
    OP->>WH: Sync ruxitagentproc.json and bootstrapper config
    WH->>POD: Inject initContainer, LD_PRELOAD, and volume mounts
    CSI->>POD: Mount OneAgent binaries from k0s kubeletPath
    POD->>POD: tini spawns service binary
    POD->>POD: liboneagentproc.so loads liboneagentgo.so
    POD->>AG: Send spans and Go CPU or allocation profiling
```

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
> - On `k0s`, kubelet lives at `/var/lib/k0s/kubelet` instead of `/var/lib/kubelet`, so set `csidriver.kubeletPath: "/var/lib/k0s/kubelet"` (for standard kubeadm/EKS/GKE/kind clusters, change it back to `/var/lib/kubelet`).
> - On `k0s`, containerd's socket is `/run/k0s/containerd.sock` rather than `/run/containerd/containerd.sock`, so the Dynatrace **Kubernetes $\rightarrow$ Pod $\rightarrow$ Processes** tab may display `No processes found` even when instrumentation is active; inspect **Services** and **Infrastructure & Operations $\rightarrow$ Hosts $\rightarrow$ Processes** instead.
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
docker build --platform linux/amd64 -f Dockerfile.broken -t <REGISTRY_USER>/demo-go-alpine-broken:v3 .
docker push <REGISTRY_USER>/demo-go-alpine-broken:v3

docker build --platform linux/amd64 -f Dockerfile.working -t <REGISTRY_USER>/demo-go-alpine-working:v3 .
docker push <REGISTRY_USER>/demo-go-alpine-working:v3
```

Update the `image:` fields in `k8s/demo-apps.yaml` to match `<REGISTRY_USER>/demo-go-alpine-broken:v3` and `<REGISTRY_USER>/demo-go-alpine-working:v3` before deploying (`demo-working`'s `/chain` calls `demo-broken`'s `/hello` and vice versa so cross-service unknown/uninstrumented downstream behavior is also visible in distributed traces).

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

---

## Glossary of Terms

### Linux, C Libraries, and Binary Execution

- **ABI (Application Binary Interface)**: The low-level binary contract between compiled code and libraries/kernel (calling conventions, struct layouts, symbol versions, thread-local storage). `glibc` and `musl` have incompatible ABIs.
- **Alpine Linux (`alpine:latest`)**: A minimal Linux distribution built around `musl libc` and BusyBox rather than `glibc`.
- **Dynamic Linker / Program Interpreter**: The OS component loaded by the kernel at `execve()` to map shared libraries (`.so` files) and resolve symbols before `main()` runs (for example, `/lib64/ld-linux-x86-64.so.2` on `glibc` systems and `/lib/ld-musl-x86_64.so.1` on Alpine).
- **ELF (Executable and Linkable Format)**: The standard binary file format for Linux executables and shared libraries.
- **`execve()`**: The Linux system call that replaces the current process image with a new executable. Whatever binary path is passed to `execve()` becomes `/proc/<pid>/exe`.
- **`gcompat` (`libgcompat.so.0`)**: An Alpine compatibility layer providing a glibc loader stub and wrapper functions for common `glibc` symbols not present in `musl`.
- **`glibc` (GNU C Library)**: The standard C library used by RHEL/UBI, Debian, and Ubuntu.
- **`ldd`**: A command-line utility that prints the shared libraries and dynamic linker required by an executable.
- **`ld-linux-x86-64.so.2`**: The `glibc` x86_64 dynamic linker (`/lib64/ld-linux-x86-64.so.2`).
- **`ld-musl-x86_64.so.1`**: The `musl` x86_64 dynamic linker and C runtime (`/lib/ld-musl-x86_64.so.1`).
- **`LD_PRELOAD` and `/etc/ld.so.preload`**: Mechanisms that tell the dynamic linker to load specified shared libraries (such as `liboneagentproc.so`) into a dynamically linked process before all other libraries.
- **`libc6-compat`**: An Alpine package that creates symlinks from `glibc` library names (`libc.so.6`, `ld-linux-x86-64.so.2`) to Alpine's `musl` runtime. It does not install real `glibc`.
- **`musl` (`musl libc`)**: The lightweight C standard library used by Alpine Linux.
- **`/proc/<pid>/cmdline`**: Linux procfs file exposing the null-separated command-line arguments passed to process `<pid>`.
- **`/proc/<pid>/exe`**: Linux procfs symlink pointing to the actual ELF binary executed by the kernel for process `<pid>`.
- **`/proc/<pid>/maps`**: Linux procfs file listing every memory-mapped binary and shared library (`.so`) currently loaded in process `<pid>`.
- **`PT_INTERP`**: The ELF program header specifying the exact path of the dynamic linker/program interpreter for a dynamically linked binary.
- **`readelf`**: A binary inspection tool (`binutils`) used to inspect ELF headers, program headers (`PT_INTERP`), sections, and symbols.
- **`tini`**: A lightweight PID 1 container init process that forwards signals and reaps zombie child processes before launching the main application (`/home/hellodk/service`).
- **UBI (Red Hat Universal Base Image)**: Red Hat's `glibc`-based enterprise container base image family (`ubi8`, `ubi9`, `ubi-micro`).

### Go Compiler & Linker Terms

- **CGO (`CGO_ENABLED=1` vs. `CGO_ENABLED=0`)**: Controls whether Go can invoke C code and link against system `libc`. `CGO_ENABLED=1` produces a dynamically linked binary with `PT_INTERP`; `CGO_ENABLED=0` produces a purely static binary with no dynamic linker.
- **DWARF**: Debugging information format embedded in ELF binaries that maps machine addresses to source files, functions, and types (used by `libdwarf.so` for stack traces and Go profiling).
- **External Linker (`-ldflags="-linkmode=external"`)**: Instructs `go build` to invoke the system C linker (`gcc`/`ld`) instead of Go's internal linker, producing a standard `musl` dynamically linked ELF binary compatible with `liboneagentgo.so`.
- **`gcc` and `musl-dev`**: The GNU C compiler and `musl` development headers/libraries needed inside `golang:alpine` when compiling with `CGO_ENABLED=1` and external linking.
- **Go Internal Linker**: Go's built-in linker (`cmd/link`), which is used by default for pure-Go/standard-library packages unless `-linkmode=external` (or direct C code) forces external linking.
- **`GOOS` and `GOARCH`**: Go environment variables specifying the target operating system (`linux`) and CPU architecture (`amd64` or `arm64`).
- **`net/http`**: Go's standard HTTP client/server package used in `main.go` to expose `/health`, `/hello`, and `/chain`.
- **Symbol Stripping (`-ldflags="-s -w"`)**: Linker flags that strip symbol tables and DWARF debug info; avoided here because OneAgent uses symbol/DWARF metadata for Go instrumentation and call-stack resolution.

### Dynatrace & OneAgent Components

- **ActiveGate**: Dynatrace's cluster routing and telemetry gateway (`dynakube-activegate`) that forwards OneAgent traffic, Kubernetes API monitoring, and metrics to the Dynatrace environment.
- **`AGENT_INJECTION_SUPPRESSION_REASON_GO_MUSL_LIBC_WITH_INTERNAL_LINKER`**: Internal status flag in `liboneagentgo.so` indicating that Go instrumentation was intentionally skipped because a `musl` Go binary was linked with Go's internal linker rather than `-linkmode=external`.
- **`cloudNativeFullStack`**: A `DynaKube` deployment mode combining host-level OneAgent DaemonSet monitoring with automatic webhook/CSI pod code-module injection.
- **CPU & Allocation Sampling (`cpuSampling`, `allocationSampling`)**: OneAgent Go capabilities (`agentCapability.*`) that sample CPU execution and heap allocations for continuous code-level profiling.
- **CSI Driver (`dynatrace-oneagent-csi-driver`)**: Kubernetes Container Storage Interface DaemonSet that downloads and mounts OneAgent code modules into application pods.
- **Declarative Process Grouping**: Dynatrace settings rules that group and name detected processes using explicit properties (such as `cmdline`) instead of the default executable path.
- **`DynaKube`**: The Kubernetes Custom Resource (`dynakubes.dynatrace.com`) defining how `dynatrace-operator` deploys OneAgent, ActiveGate, and webhook injection.
- **Dynatrace Operator (`dynatrace-operator`)**: The Kubernetes operator managing the lifecycle of OneAgent, ActiveGate, CSI driver, and webhook configuration.
- **Dynatrace Webhook (`dynatrace-webhook`)**: Mutating admission webhook that injects OneAgent `initContainer` setup, environment variables (`LD_PRELOAD`, `DT_STORAGE`), and volume mounts into pods in monitored namespaces.
- **Grail & DQL (Dynatrace Query Language)**: Dynatrace's lakehouse analytics backend and query language used to inspect `spans`, `smartscapeNodes`, and `timeseries`.
- **`injectionRules`**: Rules inside `ruxitagentproc.conf` controlling which processes or container attributes (`LINKAGE`, `KUBERNETES_NAMESPACE`, `EXE_NAME`) are included or excluded from instrumentation.
- **`libdwarf.so` and `libelf.so.1`**: Supporting DWARF and ELF parsing shared libraries loaded by `liboneagentgo.so` to inspect Go binary symbols and call stacks.
- **`liboneagentgo.so`**: The Dynatrace Go code module (`linux-musl-x86-64/liboneagentgo.so` on Alpine) that instruments Go HTTP servers, clients, runtime metrics, and profiling.
- **`liboneagentproc.so`**: The primary OneAgent preloaded bootstrap library (`/opt/dynatrace/oneagent-paas/agent/lib64/liboneagentproc.so`) that detects the process technology and loads language-specific modules such as `liboneagentgo.so`.
- **OneAgent**: Dynatrace's host and in-process monitoring agent that collects OS, container, process, trace, and profiling telemetry.
- **`oneagentdynamizer`**: Helper binary used by OneAgent to instrument statically linked Go executables when static Go monitoring is enabled.
- **OpenTelemetry (OTLP)**: Vendor-neutral observability SDK/protocol used to export traces, metrics, and logs to Dynatrace (`/api/v2/otlp`) without `LD_PRELOAD` injection.
- **PurePath / Spans**: End-to-end distributed trace records captured by OneAgent for each request (such as `GET /chain`, `GET /hello`, `GET /health`, and outbound HTTP calls).
- **`ruxitagentproc.conf` (`[blocklist]` / `ExecutableFilter`)**: Runtime configuration file read by `liboneagentproc.so`; its `[blocklist]` explicitly excludes `ld-musl-x86_64.so.1` from instrumentation.
- **Unknown service**: Placeholder service classification shown in Dynatrace when network/request traffic is observed for a process whose code-module instrumentation failed or was skipped.

### Kubernetes (`k0s`) Terms

- **`k0s` & `kubeletPath`**: Lightweight Kubernetes distribution (`k0s`) that places kubelet state at `/var/lib/k0s/kubelet` instead of `/var/lib/kubelet`, requiring `csidriver.kubeletPath` in Helm values.
- **Namespace (`dynatrace` vs. `poc`)**: Logical Kubernetes isolation boundary; `dynatrace-operator` excludes its own `dynatrace` namespace from webhook injection, so demo workloads run in `poc`.
- **`nodeSelector`**: Kubernetes pod scheduling constraint used in `demo-apps.yaml` (`kubernetes.io/arch: amd64`) so `x86_64` demo pods schedule on `amd64` nodes rather than `arm64`.
