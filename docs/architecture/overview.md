# Kavach Architecture (v3.x — Cyrius port)

> Sandbox execution framework with quantitative strength scoring, a three-scanner
> externalization gate, credential proxy, runtime guards, threat classification,
> and an HMAC-SHA256 audit chain.
>
> **Name**: Kavach (कवच, Sanskrit) — armor, shield.
> Protects both what's inside the sandbox and what flows out of it.

---

## Design principles

1. **Backend-agnostic** — the dispatch table means callers write against `sandbox_exec()`, not a per-backend API.
2. **Quantitative security** — every sandbox gets a `StrengthScore` (0–100), not a vague "secure/insecure".
3. **Nothing leaves without scanning** — the externalization gate runs secrets + code + data scanners on every exec result.
4. **Audit by default** — every exec is HMAC-SHA256 signed and chained to the previous entry. Tampering breaks the chain.
5. **Credentials never land on disk** — the proxy holds secrets in memory and injects via env/file/stdin; the sandbox process never sees the registry.
6. **Fail closed** — unknown backends, missing dispatch slots, state-machine violations, and any scanner error path default to blocking.

---

## System architecture

```
Consumers (SY, stiva, kiran, AgnosAI, hoosh, bote, aethersafta)
         │
         ▼
┌────────────────────────────────────────────────────────────────┐
│ sandbox_exec(sandbox, command)         [sandbox_exec.cyr]      │
│                                                                │
│  1. State guard     (sandbox must be RUNNING)                  │
│  2. Backend dispatch  ──►  fnptr table keyed by Backend enum   │
│  3. Externalization gate                                       │
│       ├─ secrets scanner     (7 pattern families)              │
│       ├─ code scanner        (26 pattern groups)               │
│       └─ data scanner        (PII + 4 compliance frameworks)   │
│  4. Threat classification  (intent 0..1000, 7 kill-chain stages)│
│  5. Audit record (HMAC-SHA256 chain, JSONL on disk)            │
│  6. Verdict routing:                                           │
│     PASS / WARN     ─► release                                 │
│     QUARANTINE       ─► hold, require approval                 │
│     BLOCK            ─► reject                                 │
└────────────────────────────────────────────────────────────────┘
```

---

## Module map (Cyrius)

```
src/
├── main.cyr               Entry point, orchestration, include manifest
├── util.cyr               Shared string helpers (strieq, ch_ascii_lower)
├── error.cyr              KavachError enum + kavach_err_print
├── backend.cyr            Backend enum, name/parse, availability probes
├── policy.cyr             SandboxPolicy struct + minimal/basic/strict presets
├── scoring.cyr            base_score, score_backend, resolve_best_backend
├── lifecycle.cyr          SandboxState FSM, SandboxConfig, Sandbox, SandboxPool
│
├── scanning_types.cyr     Severity, ScanVerdict, ScanFinding, ScanResult,
│                          ExternalizationPolicy
├── aho_corasick.cyr       Multi-pattern matcher (trie + failure/dict links,
│                          single O(n) pass → per-pattern hit table)
├── scanning_secrets.cyr   Secret-pattern matchers (AWS/GitHub/GCP/JWT/priv-key/
│                          conn-string/SSN)
├── scanning_code.cyr      26 code-violation pattern groups (one AC pass)
├── scanning_data.cyr      Credit-card/phone/IPv4/IBAN + HIPAA/GDPR/PCI/SOC2
├── scanning_gate.cyr      3-scanner orchestration → verdict
├── scanning_runtime.cyr   Fork-bomb, sensitive-path, command blocklist, shell
│                          metacharacter, time anomaly guards
├── scanning_threat.cyr    Intent scoring, kill-chain stages, escalation tiers
│
├── audit.cyr              HMAC-SHA256 append-only chain (JSONL on disk)
├── credential.cyr         SecretRef + CredentialProxy (env/file/stdin inject)
├── credential_http.cyr    Loopback HTTP credential proxy (GET /v1/secret/<name>)
├── quarantine.cyr         File-based artifact quarantine + status lifecycle
├── cgroup.cyr             cgroups v2 (memory.max / cpu.max / pids.max +
│                          shell-prepend placement)
│
├── oci_spec.cyr           Shared OCI runtime spec v1.0.2 generator +
│                          bundle mkdir/cleanup (used by gVisor + OCI)
├── backend_dispatch.cyr   Function-pointer table keyed by Backend enum
├── backend_noop.cyr       Noop backend registration
├── backend_process.cyr    Process backend (fork+exec+capture + guard precheck)
├── backend_gvisor.cyr     gVisor backend (shared oci_spec + `runsc --log … run`;
│                          a non-empty log is runsc's own failure, v3.14.2)
├── backend_oci.cyr        OCI backend (shared oci_spec + `runc`/`crun`)
├── backend_wasm.cyr       WASM backend (`wasmtime` CLI shell-out); the wasmtime a program
│                          names (`wasm_binary_set`, v3.14.11)
├── win_capture.cyr        A program run on Windows, its streams caught (v3.14.11);
│                          in `[lib.wasm]` alone
├── backend_sy_agnos.cyr   Hardened AGNOS image + Phylax scanner; docker/podman
│                          create → start -a -i → inspect .State.Error (v3.14.2)
├── backend_sgx.cyr        Intel SGX via `gramine-sgx` + generated manifest
├── backend_sev.cyr        AMD SEV-SNP via QEMU with confidential-guest
├── backend_tdx.cyr        Intel TDX via QEMU with tdx-guest object
├── backend_firecracker.cyr Firecracker microVM with config.json + `--no-api`
├── composite.cyr          Defense-in-depth policy merging + composite score
├── observability.cyr      HealthStatus, SandboxMetrics, SpawnedProcess types
├── attest_collateral.cyr  Intel DCAP collateral: TCB info v3, QE identity v2,
│                          PCK + root CRLs, PCK cert SGX extension (v3.14.2)
├── attestation.cyr        AttestationResult + AttestationTrust; SGX/TDX quote verification (v3.13.0);
│                          collateral, TDX RTMRs (v3.14.2); quote v5, both TCBs of a TD 1.5 (v3.14.10)
└── sandbox_exec.cyr       End-to-end: dispatch → attestation → gate → threat → audit
```

---

## Data flow

### Policy construction

```
policy_strict() ─► SandboxPolicy{ seccomp_enabled=1, seccomp_profile="strict",
                                  read_only_rootfs=1, memory_limit_mb=512,
                                  cpu_limit_tenths=10 (1.0 cores),
                                  max_pids=64,
                                  landlock_abstract_unix=1, landlock_signal=1 }
```

The `memory_limit_mb` / `cpu_limit_tenths` / `max_pids` fields are honored by `src/cgroup.cyr` (v3.2.0+). `seccomp_enabled` and the Landlock filesystem rules are applied in the exec child on the process backend and `sandbox_spawn` (by `confine_child`) and for persistent guests (by their own sequence in `persistent.cyr`): seccomp since v3.9.0 (on the process backend without a rootfs, since v3.11.3), with the architecture check since v3.12.8 ([ADR-007](../adr/007-syscall-numbers-across-architectures.md)), and the full Landlock right set since v3.11.1. A rule names a directory, allowing everything beneath it, or a file, allowing that file alone with the rights a file can hold (v3.13.1; through v3.13.0 a rule naming a file failed every exec, exit 124). On the WASM backend the Landlock filesystem rules are the guest's preopens: each rule's directory at its own path, nothing for a deny-all policy, and not the workdir. wasmtime's `--dir` is read-write, so landlock on the wasmtime process, which holds the rules and the paths wasmtime needs to run, keeps a read-only rule read-only (v3.13.1; through v3.13.0 that backend preopened the workdir, read-write, whatever the rules said). Since v3.13.2 read-write rules alone grant `IOCTL_DEV` (landlock ABI v5), so a device opened under a read-only rule takes no `ioctl`; before, no ruleset restricted device ioctls. The landlock scopes, `landlock_abstract_unix` and `landlock_signal`, go into the same ruleset on every one of those paths where the kernel has ABI v6 (v3.13.2; through v3.13.1 they were scored and applied nowhere), and a policy with scopes alone takes the confined path. The WASM backend confines the wasmtime process for any policy asking for confinement: landlock, the scopes, and kavach's exec seccomp filter (v3.13.2; through v3.13.1 landlock rules only). The OCI-family backends leave syscall filtering to their runtime. Since v3.14.8 every confined process-path payload has a landlock domain of its own, whatever the policy names: it refuses ptrace access, and with it `/proc/<pid>/root`, outside the domain, and from ABI v6 scopes the payload's signals; below ABI v6, with nothing else to handle, the domain is a ruleset allowing every path. A confined payload denied network (`network_enabled = 0`) with no network namespace of its own has it denied on landlock ABI v4: landlock refuses every TCP bind and connect but to the ports `policy_network_allow_tcp` names, and a network filter of its own (`security_net_seccomp_filter`) refuses every other socket family and type, and `io_uring_setup`, since landlock's TCP rights let MPTCP and SCTP through (measured). A policy naming ports gets no network namespace. Through v3.14.7 the port fields were counts with no list, and a policy denying network was held by a namespace alone.

A rootfs on the process path, for `sandbox_exec` and `sandbox_spawn` alike, is entered with `pivot_root`, and the payload holds the OCI default set of twelve capabilities, or the config's list (v3.14.6, [ADR-009](../adr/009-rootfs-on-the-process-path.md)). kavach mounts no `/proc` or `/sys` there. Where a caller has, they are made what runc makes them, from the same `runc spec` lists the OCI spec writes (`security_masked_path`, `security_readonly_path`), with a sysfs made read-only, and a list naming CAP_SYS_ADMIN, which would lift them, is refused with no filter (v3.14.7, [ADR-010](../adr/010-proc-and-sys-in-a-process-path-rootfs.md)). Since v3.14.8 a rootfs's `dev` is kavach's own: a tmpfs of runc's default devices bound from the host's, a devpts, a `/dev/shm` and runc's links, so a caller's `/dev` is not seen; a `dev` that is a symlink is refused (113). A confined payload with no rootfs holds the same set (v3.14.8; through v3.14.7 it held what kavach held), and `sandbox_spawn` on an OCI sandbox runs `runc run`, so that payload has runc's PID namespace and `/proc` ([ADR-011](../adr/011-dev-pids-and-network-on-the-process-path.md)).

A config may name the allocator that its sandboxes and their runs take memory from (`config_allocator`, `config_new_a`, v3.14.11, [ADR-013](../adr/013-an-allocator-in-the-config.md)): a caller who resets it after each run has nothing left on the heap. The functions of the WASM and process path, the gate, the threat assessment and the audit chain have a form for it, ending in `_a`. The forked child never uses it.

The attestation fields (v3.13.0) are set with `policy_attest_allow` (a measurement: MRENCLAVE for SGX, MRTD for TDX), `policy_attest_root` (the root CA, DER) and `policy_attest_allow_debug`. One allowed measurement makes the policy require attestation: `sandbox_exec` then runs only on the SGX or TDX backend and verifies the guest's quote before releasing output, and `sandbox_spawn`, persistent guests and `composite_exec` refuse the policy. `merge_policies` keeps the requirement, intersecting two allowlists.

### Backend selection

```
resolve_best_backend(policy) walks Backend enum by index,
  filters by backend_is_available(),
  scores each via score_backend(backend, policy),
  returns the highest (default: KavachBackend.NOOP if nothing else registers).
```

### Exec pipeline

```
sandbox_exec(sb, "echo hi")
  ├─ attestation required? (the policy allows a measurement)
  │     refuse a backend that cannot attest; draw a 32-byte nonce
  ├─ backend_dispatch_exec(sb, "echo hi")
  │     looks up fnptr at _backend_table + backend_id * 32
  │     fncall2(fp, sandbox, command)  →  ExecResult*
  │     (an attesting backend binds the nonce into its guest's quote
  │      and hands it back with backend_attach_quote)
  ├─ kavach_attest_quote(backend, quote, policy, nonce, now)
  │     sigil verify to the policy's root, debug bit, nonce, allowlist;
  │     anything but AFFIRMING (or an allowed debug WARNING) returns 0
  ├─ gate_apply(result, policy)
  │     concatenates stdout + "\n" + stderr
  │     runs secrets_scan, code_scan, data_scan
  │     determines verdict from worst severity vs thresholds
  │     returns ScanResult{ verdict, findings, worst_severity }
  ├─ classify_threat(findings)
  │     fixed-point (×1000) intent score
  │     co-occurrence amplifier on multi-stage findings
  │     ThreatAssessment{ intent, classification, escalation, stages }
  └─ audit_chain_record(chain, "exec_complete", verdict_name)
        HMAC-SHA256 signs: serial:event_type:payload:ts:prev_hmac
        appends the JSONL line whole or not at all (_audit_append)
```

`sandbox_exec` and `sandbox_spawn` take a command line, split on spaces and tabs with no quote
handling. A caller that holds real argv uses `sandbox_exec_argv` or `sandbox_spawn_argv` (v3.14.3):
each element of the vec reaches the payload as one argument on the process, OCI and gVisor backends
and on spawn, and any other backend refuses an element it cannot carry. The runtime guard and the audit
chain read the elements joined with spaces in both forms, so `argv[0]` must hold no space or tab.

---

## Strength scoring

| Backend | Base | Tier |
|---------|-----:|------|
| Noop | 0 | minimal |
| Process | 50 | standard |
| OCI | 55 | standard |
| WASM | 65 | standard |
| gVisor | 70 | hardened |
| SGX | 80 | hardened |
| SEV | 82 | hardened |
| TDX | 85 | fortress |
| SyAgnos | 80 | hardened |
| Firecracker | 90 | fortress |

Policy modifiers (additive, clamped to [0, 100]). The score reflects what the
sandbox *claims* to enforce; runtime enforcement is per-feature: cgroups v2
since v3.2.0, and seccomp (v3.9.0) and Landlock filesystem rules (v3.11.1) in
the exec child on the process backend, `sandbox_spawn` and persistent guests.
The WASM backend enforces the filesystem rules too (v3.13.1), and seccomp and
the scopes on the wasmtime process (v3.13.2).
Rechecked against the source at v3.14.8. The score counts what the policy asks
for, where the backend applies it. Through v3.13.1 three rows added points for
controls nothing applied; the scopes are applied now, and the port counts were
no longer scored until 3.14.8 gave them a list. Through v3.14.6 three more did:
gVisor's seccomp, and the process backend's network and read-only root, which
that path applied only with a rootfs or `config_require_namespaces`.
`score_backend` has no config to say which, so since v3.14.7 it gives the
process backend neither, `score_config(cfg)` adds them back where the config
makes the path apply them (since v3.14.8 the network with no namespace too,
where the kernel has landlock ABI v4, and a port list), and `score_spawn(cfg)`
scores `sandbox_spawn`: as OCI on an OCI sandbox since v3.14.8, which runs
`runc run`, and as the process path on every other backend.
Where a row still depends on the backend or the config, it says so:

| Modifier | +Score | Enforced at runtime today? |
|----------|-------:|----------------------------|
| seccomp enabled | +5 | **Yes** on the process backend, `sandbox_spawn` and persistent guests (v3.9.0; the rootfs-less process path since v3.11.3; architecture-checked since v3.12.8), on the wasmtime process (v3.13.2), and on the OCI backend, where the spec's `linux.seccomp` hands the runtime the same deny table (v3.14.4; a name the runtime's libseccomp does not know is skipped, measured on `open_tree_attr` under libseccomp 2.6.0, so a filtered spec also drops CAP_SYS_ADMIN, which that call needs). **No** on gVisor: runsc needs `--oci-seccomp`, which kavach does not pass, so since v3.14.7 the 5 is not scored there; through v3.14.6 it was, with nothing applied ([issue](../development/issues/archived/2026-11-06-gvisor-policy-seccomp-is-not-applied.md)) |
| landlock rules present | +3 | **Yes** on the same paths (v3.11.1). On the WASM backend too (v3.13.1): the rules are the guest's preopens, and landlock on the wasmtime process keeps a read-only rule read-only. Through v3.13.0 WASM ignored them, preopening the workdir read-write, and still scored them |
| network disabled | +5 | microVM / OCI: yes. Process: yes with a rootfs, or with `config_require_namespaces(cfg, 1)` (v3.11.5; with any policy since v3.14.7, where through v3.14.6 a policy asking for no seccomp and no landlock skipped it), as a network namespace that is refused, not skipped, where the host denies one (on aarch64 too since v3.14.2, ADR-007), and always on `sandbox_spawn`. Since v3.14.8 also with no namespace, on any confined payload where the kernel has landlock ABI v4: landlock's TCP rights and the network filter. Not for a policy naming TCP ports, which has a network. Scored for the process backend by `score_config` and `score_spawn` only, since v3.14.7 |
| read-only rootfs | +3 | OCI/gVisor/microVM yes. Process: yes with a rootfs, a read-only remount of the pivoted root (v3.14.7; through v3.14.6 scored and applied nowhere on that path). Scored for the process backend by `score_config` and `score_spawn` only, with a rootfs |
| memory OR cpu limit set | +2 | **Yes** (v3.2.0 via cgroups v2 on process backend) |
| TCP bind/connect port allowlist | +3 | **Yes** on the process path since v3.14.8 (`policy_network_allow_tcp`), as landlock NET_PORT rules where the kernel has ABI v4; scored by `score_config` and `score_spawn` there. The OCI-family backends give a policy denying network an empty namespace, where no port is reachable, and score no list. Through v3.14.7 the fields were counts with no list; through v3.13.1 they added 3 |
| landlock scope: abstract unix socket | +2 | **Yes** (v3.13.2) where the kernel has landlock ABI v6: on the process backend, `sandbox_spawn`, persistent guests and the wasmtime process. Through v3.13.1 claim only |
| landlock scope: signal | +2 | **Yes** on the same paths (v3.13.2). Through v3.13.1 claim only: a `policy_strict()` payload could signal kavach |

---

## Trust boundary

**HMAC-SHA256 audit chain** (`src/audit.cyr`)
- Every exec records `exec_begin` + `exec_complete` entries.
- Each entry: `HMAC(key, "serial:event_type:payload:timestamp:prev_hmac")`.
- File format: JSONL, one record per line, appended by `_audit_append` rather than the stdlib's `file_append_locked`. The `open(2)` creates the log at 0600. Under `LOCK_EX` it records the pre-append length, makes one `write`, and on a short write `ftruncate`s back to that length before unlocking. A refused record therefore leaves the log byte-for-byte as it was and never advances the chain head. Where the cut-back cannot run (a kill mid-`write`, agnos, `chattr +a`), the fragment stays, but the next record still starts on a line of its own: under the lock the append reads the log's last byte and puts a `\n` in front of the record when it is missing.
- Tamper detection: `audit_entry_verify(entry, key, key_len)` recomputes HMAC; chain verification walks serials + `prev_hmac` linkage.
- Crypto via [sigil](https://github.com/MacCracken/sigil) 3.12.18 (the toolchain snapshot's; see External dependencies). Constant-time compare is now the stdlib `ct` module (`ct_eq_bytes_lens`) — sigil retired its own `ct_eq` in the 3.x line.

**Credential proxy** (`src/credential.cyr` + `src/credential_http.cyr`)
- `CredentialProxy` keeps a `map_new()` of `name → value`.
- `SecretRef{ name, inject_via: KAVACH_INJECT_ENV_VAR | KAVACH_INJECT_FILE | KAVACH_INJECT_STDIN, param1, param2 }`. The members were bare `ENV_VAR` / `FILE` / `STDIN` until v3.12.9, and a consumer's stdlib `var STDIN = 0` could replace kavach's `STDIN = 2`, routing a stdin secret as an env var.
- Resolution returns raw cstr (in-memory); the sandbox process sees only the destination form (env var, mounted file, stdin byte stream, or HTTP fetch).
- **HTTP variant (v3.2.0+):** `CredentialHttpProxy` exposes `GET /v1/secret/<name>` on a 127.0.0.1 listener; per-instance allowlist gates which names this proxy serves; every fetch + every 403/404 hits the audit chain when wired. Secrets never land on disk in this path — the "no on-disk artifact" alternative to file injection.

**cgroups v2 resource limits** (v3.2.0+, `src/cgroup.cyr`)
- Honors `SandboxPolicy.{memory_limit_mb, cpu_limit_tenths, max_pids}` via per-sandbox cgroup at `/sys/fs/cgroup/kavach-<rand_u64>/`.
- Placement: shell-prepend pattern. `backend_process.cyr::process_exec` wraps the user argv as `["sh", "-c", "echo $$ > <path>/cgroup.procs; exec \"$@\"", "--", <argv>...]`. `"$@"` passthrough avoids re-interpreting user metachars (variables, glob, quotes pass through positionally).
- Graceful no-op when `/sys/fs/cgroup` is read-only / absent / unprivileged. v3.3.0 will add a no-shell-dependency path via `sandbox_fork_exec` for sandboxes that need exact accounting from the first instruction.

---

## Extension pattern: adding a backend

Each backend is a plug into the dispatch table. To add `<name>`:

1. Create `src/backend_<name>.cyr`:
   ```
   fn <name>_exec(sandbox, command)     { ... return ExecResult*; }
   fn <name>_health(sandbox)            { return 1; }
   fn <name>_destroy(sandbox)           { return 0; }

   fn backend_<name>_register() {
       backend_register_exec(Backend.<NAME>, &<name>_exec);
       backend_register_health(Backend.<NAME>, &<name>_health);
       backend_register_destroy(Backend.<NAME>, &<name>_destroy);
       return 0;
   }
   ```
2. Include it in `src/main.cyr` and add the `backend_<name>_register()` call inside `kavach_init()` (`src/sandbox_exec.cyr`).
3. Update `backend_is_available(Backend.<NAME>)` in `src/backend.cyr` if availability requires a probe.
4. Add tests to `tests/kavach.tcyr`.

`Backend` dispatch slot layout (per backend, 32 bytes):

| Offset | Field | Signature |
|-------:|-------|-----------|
| 0 | exec_fn | `(sandbox, command) → ExecResult*` |
| 8 | health_fn | `(sandbox) → 1\|0` |
| 16 | destroy_fn | `(sandbox) → 0 on success` |
| 24 | `spawn_fn(sandbox, command, log_path) -> SpawnedProcess*` | v3.14.8, optional: a backend's own detached spawn; the OCI backend's runs `runc run`. With none, `sandbox_spawn` detaches on the process path |

---

## Platforms

| Platform | State | Evidence |
|---|---|---|
| Linux x86-64 | Supported | The full suite in CI, with seccomp loaded. |
| Linux aarch64 | Supported (v3.13.0); namespaces and rootfs entry since v3.14.2, through the stdlib's `sys_unshare` and `sys_pivot_root` (`sys_chroot` through v3.14.5) ([ADR-007](../adr/007-syscall-numbers-across-architectures.md)) | The `aarch64 (native)` CI job, blocking since v3.12.9, on GitHub's arm64 runner: 1186 of 1186 with seccomp loaded on the 3.14.0 run. Also cross-built and run under qemu, which refuses user namespaces in its multi-threaded process, so the namespace and rootfs tests run fully only on the native job. |
| Windows x86-64 | `[lib.wasm]` alone (v3.14.11): `wasm_exec`, with wasmtime as the whole boundary ([ADR-015](../adr/015-the-wasm-profile-and-windows.md)) | `tests/wasm_profile.tcyr` under wine 11.23, with a stand-in for wasmtime, and a blocking CI job on `windows-2025`. wasmtime 52.0.1's own `wasmtime.exe` was tried by hand (2026-12-31). |
| agnos | Builds (`cyrius build --agnos`); the Linux confinement primitives return not-supported | Confinement there is the capability layer's (v3.5.1). |

## External dependencies

| Dep | Version | Purpose |
|-----|---------|---------|
| Cyrius toolchain | 6.7.24 (pinned in `cyrius.cyml`) | `cyrius` runs the pinned toolchain whatever cycc is installed. The 6.6 line returns `Result` / `Option` as a `(tag, payload)` register pair (value form, since 6.6.0). |
| Cyrius stdlib | resolved by `cyrius deps` into `lib/` (gitignored) | `alloc, args, assert, async, atomic, bayan, bench, chrono, ct, dynlib, fdlopen, fmt, fnptr, freelist, fs, hashmap, hashmap_fast, io, keccak, math, mmap, net, process, random, result, sakshi, sandhi, slice, str, string, syscalls, tagged, thread, thread_local, tls, vec`. `ct` / `keccak` / `thread` / `thread_local` are opt-in modules sigil needs: a missing one builds clean and SIGILLs at the first crypto call. `sys` arrives through sigil's `.deps` sidecar. `chrono` is also hand-included in `src/util.cyr`, `tests/kavach.fcyr` and `tests/samay_integration.tcyr`, a guard from the cc 6.5.26–6.5.27 resolver bug (v3.11.14) that is redundant since 6.5.28. |
| [sigil](https://github.com/MacCracken/sigil) | 3.14.10 declared; the build uses the toolchain snapshot's 3.14.9 | SHA-256, HMAC-SHA256 for the audit chain; constant-time compare is the stdlib `ct` module's `ct_eq_bytes_lens`. ⚠ `tls` → `tls_native` includes `lib/sigil.cyr`, so the build takes sigil from the pinned toolchain's stdlib snapshot, and `cyrius deps` (6.5.39+) will not let the `[deps.sigil]` artifact replace it. A newer sigil arrives with a newer cyrius pin (v3.12.6). The declared tag may be ahead of the snapshot only where the two are the same code on kavach's targets: 3.14.10 changes Windows builds alone. |
| [samay](https://github.com/MacCracken/samay) | 1.5.2 (optional) | Scheduler bridge, `src/samay_bridge.cyr`, which is **not** in `[lib]`. Active through the default-on `scheduler` feature, so kavach's own build and `tests/samay_integration.tcyr` get it, while consumers do not: transitive `[features]` are not parsed, so an optional dep stays inactive downstream (v3.8.3). |
| [ai-hwaccel](https://github.com/MacCracken/ai-hwaccel) | 2.6.0 (optional) | samay's accelerator dependency, behind the same `scheduler` feature. Its `backend_name` collided with kavach's, hence `os_backend_name` (v3.8.2). |
| agnosys | dropped at v3.5.0 | **No longer a dependency.** kavach internalized the Linux security backends it used (Landlock/seccomp = `security.cyr`, SELinux/AppArmor = `mac.cyr`, Linux audit = `kernel_audit.cyr`) as `src/` modules — the `agnosys → agnodrm` decomposition (agnosys narrowed to the device model; its security subsystems became agnodrm). See v3.5.0 in the [CHANGELOG](../../CHANGELOG.md). |

---

## Consumers

| Project | Usage |
|---------|-------|
| **SY** | Agent sandboxing (279 MCP tools) |
| **stiva** | Container runtime isolation |
| **kiran** | WASM scripting sandbox |
| **AgnosAI** | Sandboxed crew execution |
| **hoosh** | LLM tool sandboxing |
| **bote** | MCP tool handler isolation |
| **aethersafta** | Plugin isolation |

---

## Related docs

- [Getting started](../guides/getting-started.md)
- [Composite backends](../guides/composite-backends.md) — defense-in-depth patterns
- [Threat tracking](../guides/threat-tracking.md) — intent scoring and OffenderTracker
- [Worked examples](../examples/) — 4 progressive walkthroughs
- [Rust v2.0 vs Cyrius v3.0 benchmarks](../../benchmarks-rust-v-cyrius.md) (frozen historical snapshot)
- [Doc Health ledger](../doc-health.md) — currency tracking for the prose docs
- [ADR-001 port architecture](../adr/001-cyrius-port-architecture.md)
- [ADR-002 dispatch table](../adr/002-backend-dispatch-fnptr-table.md)
- [ADR-003 fixed-point scoring](../adr/003-fixed-point-threat-scoring.md)
- [ADR-005 hardening pass](../adr/005-v2-hardening-pass.md)

## Deferred surface (intentional)

See [ADR-004](../adr/004-deferred-features.md) for rationale; [`development/roadmap.md`](../development/roadmap.md) pins each open item to a release.

What's still deferred at v3.14.11 (each row checked against the source; see the roadmap for the release each is pinned to):

| Feature | Blocking dep | Trigger condition |
|---------|--------------|-------------------|
| **SGX / TDX quote fetch** | SGX or TDX hardware to verify on | Verification, the allowlist and the gate shipped in v3.13.0; Intel's collateral, the RTMRs and the real TDX layout in v3.14.2. kavach's launchers cannot produce a quote (the SGX manifest is never rendered or signed; the TDX launch passes no TDVF firmware), so they refuse a policy that requires attestation |
| **SEV-SNP verification, SGX sealing** | None upstream: sigil ships the `snp_report_*` family | kavach-side work, roadmap 3.14.x |
| **Firecracker jailer / vsock / snapshot** | None upstream: the stdlib has `sys_setresuid` / `sys_setresgid` | kavach-side work; lower priority, since the microVM boundary already isolates |
| **Stiva OCI backend** | stiva's runc-compatible OCI-runtime CLI | Single-line addition to `_oci_runtime_path()` once stiva ships it |
| **async exec** | None in the language: cyrius has `async fn` / `await`. sigil and sakshi are synchronous | Synchronous fork+wait remains correct for sandbox-runtime semantics |
| **Full regex in pattern matchers** | None in the stdlib: `lib/regex.cyr` is a linear-time engine without lookaround | A decision on the five Rust patterns not ported, since each would withhold output the gate releases today (roadmap). Hand-rolled literal-prefix + char-class matchers cover the v3.x surface |

Shipped since the v3.4.0 version of this table: OCI spec resource limits (3.3.1), seccomp (3.9.0) and Landlock (3.11.1) in the exec child, exec by pinned fd for the H4 TOCTOU (3.12.7), SGX / TDX quote verification (3.13.0), Intel's collateral, the TDX RTMRs and aarch64 namespaces and rootfs entry (3.14.2), and TDX quote v5 (3.14.10).

What was deferred in v3.0 but has since shipped: UUID v4 IDs, WARN-verdict secret redaction, OffenderTracker, sandbox integrity monitoring (all v3.0 closeout); `FileInjection.mode` honoring (v3.1.1); cgroups v2 + HTTP credential proxy (v3.2.0).

Hook points stay pluggable: each remaining row has a clear landing site and doesn't disturb the dispatch / scanner / audit-chain spine.
