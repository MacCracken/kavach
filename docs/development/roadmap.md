# Kavach Roadmap

> **Principle**: Security correctness first, then backend breadth, then performance. Every sandbox gets a number.

This roadmap is **future-facing only** — shipped work lives in [CHANGELOG.md](../../CHANGELOG.md). Current release: **v3.14.11**. Toolchain pin: cc `6.7.24`; sigil `3.14.9` (the snapshot's; the manifest names `3.14.10`, see CLAUDE.md hazard 4), samay `1.5.2`, ai-hwaccel `2.6.0` (agnosys dropped at v3.5.0 — its security backends are internalized). 3.14.0 to 3.14.2 went to the uutils exec fix, the `basic` filter's socket writes, the cyrius 6.7.9 and 6.7.18 moves, and the open fixes: Intel's attestation collateral, the TDX RTMRs, the runtimes' own diagnostics and aarch64 namespaces. 3.14.3 and 3.14.4 followed with what stiva and agnosai filed: real argv, seccomp and `no_new_privs` on the OCI backend, and the WASM capture. 3.14.5 to 3.14.7 bounded what a payload holds: the capability set and `/proc` masks on the OCI spec, `pivot_root` and the same set on the process path, and runc's `/proc` and `/sys` lists there too, with the capture buffer agnosai filed and the scoring of what each path applies. 3.14.8 closed the process-backend issue and agnosai's two: a landlock domain on every confined payload, kavach's own `/dev` in a rootfs, the capability bound with no rootfs, `sandbox_spawn` on an OCI sandbox through `runc run`, the network denied without a namespace with a TCP port list, and a run's result its own on any thread. 3.14.9 made a capture store its length, so the gate reads a real payload's stdout past a NUL. 3.14.10 moved to cyrius 6.7.24, whose sigil reads Intel's TDX layout and quote v5, kept kavach's fixed tables out of a caller's allocation scope, and made its fork safe beside a thread that allocates. They came ahead of the SEV-SNP arc pinned as 3.14.x below; the arcs keep their numbers until they are re-pinned.

**Every release below is pinned.** Each names what ships in it, in the order the principle sets. To
move an item, edit this file; do not let it drift. **An arc also takes the open fixes in the code it
reworks**: a backend's fixes ship in the release that rebuilds that backend, so no fix waits longer
than its arc. Every release runs the CLAUDE.md development loop: tests and benchmarks for new code,
a `bench-history.csv` row labeled with the version, a CHANGELOG entry with measured numbers, and a
`doc-health.md` refresh for every doc touched. Items with no dependency (for example the scanner
work in 3.20) can be pulled forward; items with one say what it is.

---

## 3.14.x — TEE attestation II: SEV-SNP, and SGX sealing

- [ ] SEV-SNP report verification with the `snp_report_*` family (AMD ARK → ASK → VCEK).
- [ ] SGX sealing against MRSIGNER + ISVSVN.
- [ ] **Takes along** the SEV launcher's capture, as in 3.13.2, with the payload's exit status
  brought out of the guest; QEMU's own status is not it.

## 3.15.x — Firecracker jailer

**Unblocked:** the stdlib has `sys_setresuid` / `sys_setresgid`. Today `backend_firecracker.cyr`
writes `config.json` and runs `firecracker --no-api --config-file`, with no per-VM UID/GID drop,
chroot, or proc/sys mounts.

- [ ] Per-VM UID/GID drop, chroot into the VM root, and the proc/sys mounts.
- [ ] vsock control-socket robustness: reconnect on `EAGAIN`, partial-frame retries.
- [ ] Snapshot / restore over the API socket.
- [ ] **Takes along** Firecracker's capture, as in 3.13.2, with the payload's exit status brought
  out of the guest over the serial console or vsock; firecracker's own status is not it.

## Unslotted — the identity surface (user ids and agent ids)

Design: [ADR-012](../adr/012-user-and-agent-ids.md), **Proposed**. It comes from the operator's 2026-12-10 ruling that
users and agents have separate ids, held in userland and enforced by kavach. Its open questions need the operator before
code. **It needs a release ahead of 3.16**, whose gate has no id to name without it, and shakti's agnos backend
([its ADR-012](https://github.com/MacCracken/shakti/blob/main/docs/adr/012-agnos-backend.md)) waits on it.

- [ ] **Ids and signed records.** The kind and 16 bytes, the text form, the record, its sigil signature and revision, the
  store. Two ids that differ only in kind never compare equal.
- [ ] **Grants.** The capability table with its floors, `held` and `ask`, scopes, and an agent's mode as the stricter of
  its own and its owner's. The table's agent floors are 3.16's `irreversible` default set: one table, not two.
- [ ] **The channel protocol.** The request and reply records, the client (`[lib.identity]`) and the authority's handler,
  with the Linux socketpair arm first so the suite runs on a host, then the agnos channel arm.
- [ ] **Vouching.** A voucher may name only an id it created.
- [ ] **The console confirmation.** The prompt, the code, the timeout, one at a time, and the refusal after three. This
  is 3.17's token.
- [ ] **Audit before answer.** The host's audit function, `fsync`ed first, and a denial when it fails.
- [ ] **The stand-in host on agnos.** The authority and one shell in the `/bin/agnsh` slot, tested on the real kernel in
  QEMU: an id survives no process, an inherited channel is refused, a dead authority refuses everything.
- [ ] **Elevation**, `kavach_elevate_begin` and `_end`, for shakti.

In other repos, once the surface exists:

- daimon: durable agent ids in place of its counter, registration, and naming an agent in a check (its 2.6.x).
- kybernet: an agnos build that hosts the authority.
- t-ron: the id's text form as `agent_id`.
- ark and agnova: call the check.
- aethersafha: present the prompt on the desktop.
- agnos: place two channel endowments in one child, so that a shell in a terminal window can have an id. To be filed when
  the operator agrees.

## 3.16.x — Agent Injection Defense L4, phase 1: schema and shadow mode

Design reference: [Agent Injection Defense](#agent-injection-defense--irreversible-action-gating-post-closed-beta)
below. **Depends on** t-ron (L3) supplying the external-input-origin tag, and on the identity surface above for the id a
decision names.

- [ ] The `irreversible` capability flag, with its default set.
- [ ] The external-input-origin tag from t-ron as the gate input.
- [ ] Shadow mode: log what would be blocked, enforce nothing.
- [ ] **Decision:** the confirmation primitive (terminal-typed phrase, hardware key, or
  out-of-band). 3.17 needs it. ADR-012 § 6 recommends a code typed at a prompt the requester cannot reach.

## 3.17.x — L4 phase 2: confirmation tokens and audit-only mode

- [ ] Token scope: single use, bound to the action signature, time-limited (default ≤ 30 s).
- [ ] A token the LLM cannot synthesize, per the 3.16 decision, with the agnoshi terminal flow.
- [ ] Audit-only mode: annotate decisions, allow.

## 3.18.x — L4 phase 3: enforce

- [ ] Enforce mode, with per-deployment mode selection.
- [ ] Hardware-key backend, optional, for higher-assurance deployments.

## 3.19.x — VM backend foundation (QEMU/KVM)

The first step of [Foreign Platform Containers](#foreign-platform-containers): a VM backend behind
the dispatch table, a Linux guest first, and an explicit filesystem-sharing policy (read-only by
default, writes only with kavach approval). It is built on 3.13.2's capture from its first
release, with the payload's exit status brought out of the guest as 3.14 and 3.15 do.

## 3.20.x — Scanner performance

- [ ] **Data + phylax scanners → single Aho-Corasick pass.** `src/aho_corasick.cyr` is
  scanner-agnostic, but only the code scanner uses it. `_data_scan_*` (`scanning_data.cyr`, 30
  `cstr_contains` calls) and the phylax checks in `backend_sy_agnos.cyr` (14) still scan once per
  pattern. Apply the code scanner's integration: a cached automaton over each scanner's literal set,
  one pass over the lowered text into a hit table, and group checks through a `_hit()` lookup with a
  `cstr_contains` fallback, so a drifted pattern list can only cost speed, never correctness. The
  existing scanner tests are the regression guard. Benchmark a large artifact before and after.
- [ ] Re-measure the `secrets_*` rows, which lost 8–12% to the cyrius 6.6.5 / 6.6.6 codegen
  (3.12.6), with the Aho-Corasick pass in, and profile the hot loops. (3.13.1's A/B against
  3.13.0 had them 4–5% faster on unchanged code, so settle it with an interleaved run.)

## 4.0.0 — breaking: generic public names

- [ ] **A prefix for the public names other first-party bundles also define.** Found by 3.12.9's
  `scripts/check-symbols.py --tree ..`: `policy_new` (shakti); `finding_new`, `scan_result_new`
  and `severity_name` (phylax); `which_exists` (nous); `audit_chain_len` (t-ron). Several enum
  members are generic too (`KavachBackend`'s `PROCESS`, `WASM`, `OCI`, `NOOP`, …; `SandboxState`'s).
  None of those repos is compiled next to kavach by any consumer today, and cyrius warns on a
  duplicate `fn`, but a shared enum member would be silent (the 3.12.9 `STDIN` bug). A prefix
  sweep breaks every consumer's call sites, hence a major version. **Decision first:** which names,
  which prefix, and whether it moves ahead of 3.16 so the L4 surface is born prefixed.

---

## Beyond 3.x — unpinned

- Modules that stay compiled: a decision for the maintainer, with the measurements, the design that needs no trust in a file and a
  recommendation in the [open issue](issues/2026-12-30-modules-that-stay-compiled.md).
- wasmtime's own module cache, which a policy with no landlock rule leaves on (`~/.cache/wasmtime`): it runs native code out of a
  folder kavach does not vouch for (measured in 3.14.11, SECURITY.md). Turning it off costs a compilation for each run, and the
  issue above would take its place. Decide the two together.
- `[lib.wasm]` with a real `wasmtime.exe` on a real Windows. If it passes there, make the `windows-native` CI job blocking. Something
  around wasmtime there, an AppContainer or a restricted token, is what landlock is on Linux (ADR-015).
- `docker rm --force` and `podman rm` after a SY-agnos run have no deadline (`_sy_agnos_remove`): a daemon that does not answer holds the
  caller past `timeout_ms`. Met on 2026-12-31 on a machine whose docker took minutes to remove one, the suite's own
  `sy_agnos_real_docker` waiting with it for 191 s and more. `_sy_agnos_tool` has the deadline it needs.
- The other backends' "not found in PATH" for a search in fixed folders (ADR-014 corrected the WASM one).
- `seccomp_enabled` on gVisor: pass `--oci-seccomp` with a filter runsc accepts, or stop scoring it
  ([issue](issues/archived/2026-11-06-gvisor-policy-seccomp-is-not-applied.md)). Needs a machine
  with runsc to run it on.
- gVisor's `sandbox_spawn` through `runsc run`, as 3.14.8 gave OCI's through `runc run`. It detaches on the process path
  and `score_spawn` scores it as that. Needs a machine with runsc, as gVisor's filter does.
- The landlock domain's allow-all fallback, for a kernel below ABI v6 with a confined payload allowed network and
  naming no rule: 3.14.8's test asserts the domain from inside the payload, and on this machine's ABI 10 the signal
  scope makes it, so only a runner on a kernel from 5.13 to 6.11 reaches the fallback. Run it on one.
- A uid 0 payload with no rootfs is on the host's files whatever it holds. A preset or a config flag naming a landlock
  rule for its working directory would bound it, as `policy_landlock_add` can today by hand.
- A confined payload holding CAP_SYS_ADMIN or CAP_PERFMON opens kavach's `/proc/<pid>/environ` through its landlock domain
  (measured in 3.14.8; `root` and signals stay refused). Trace it in the kernel's code, then refuse those two in a list with
  no rootfs, or say so where the list is read.
- `concurrent_runs_keep_their_own_results` can hang on aarch64 under qemu, inside qemu: run alone on a busy machine, 7 of 40
  runs on 3.14.10 and 2 of 40 on 3.14.9 (qemu 11.1.4). In a backtrace of a hung run, qemu's fork holds its mmap lock and waits
  for its RCU lock, whose holder waits for a guest thread that waits for the mmap lock. The cross job can meet it with
  nothing wrong in the change under test, so it stops a try after ten minutes and starts the suite again, twice at most. Worth
  filing with qemu.
- A binary path through the gate. Since 3.14.9 it reads all of a payload's stdout, and the code scanner's `command_injection`
  quarantines binary output it matches by chance (measured: random bytes and an XRGB gradient). mehman's stdout framebuffer
  is the first consumer to meet it. Needs a decision: a content type on the artifact, or a policy that takes binary past the
  text scanners and keeps the secret scan.
- The five secret patterns the Rust version had and this one does not: AWS secret key, generic `api_key`, bearer token,
  password assignment and e-mail (`src/scanning_secrets.cyr`'s header; ADR-004 § 9). They waited for a regex engine, and
  the stdlib has one: `lib/regex.cyr`, linear time, over text already lowered; it has no lookaround, which the AWS pattern
  used. Needs a decision first: each category withholds output the gate releases today, and an e-mail address or `password=`
  in ordinary output is common.
- MPTCP and SCTP connects get past landlock's TCP rights (measured on 7.2.14, ABI 10), which 3.14.8's network filter
  covers where it loads. Worth filing upstream, so landlock alone can hold a payload with no filter.
- The rest of [Foreign Platform Containers](#foreign-platform-containers): Windows and macOS
  guests, display through aethersafta, audio through dhvani, clipboard, USB and GPU passthrough,
  phylax boundary scanning, libro audit, templates.
- [Advanced Isolation](#advanced-isolation), [Cross-Platform Backend Porting](#cross-platform-backend-porting),
  [Polymorphic Defense Integration](#polymorphic-defense-integration) (waits on Cyrius Phase 13).

### Blocked — awaiting upstream or hardware

Each entry carries **what it means**, **who owns the upstream work**, and **trigger condition**.

### SGX and TDX quote fetch — awaiting hardware

- **What it means.** kavach verifies a quote fully since 3.14.2: the signatures to Intel's root,
  Intel's collateral, the nonce, the measurement and, for TDX, the RTMRs. Its own launchers cannot
  get one out of a running guest, so they refuse a policy that requires attestation, and a
  launcher that can must hand its quote over with `backend_attach_quote`. What each launcher lacks:
  - **SGX**: `backend_sgx.cyr` writes a manifest template and never renders it
    (`gramine-manifest`) or signs it (`gramine-sgx-sign`), so `gramine-sgx` has nothing to run.
    Then `sgx.remote_attestation = "dcap"`, and inside the enclave: write the nonce to
    `/dev/attestation/user_report_data`, read `/dev/attestation/quote`. The command is in the
    manifest, so MRENCLAVE differs per command, and the nonce must come in through a file that is
    not measured.
  - **TDX**: `backend_tdx.cyr` passes QEMU no TDVF firmware (`-bios`), and it (and
    `backend_is_available`) decides TDX is present from `/dev/tdx_guest`, the device inside a TD.
    On the host, KVM's TDX support shows in `kvm_intel`'s `tdx` parameter. QEMU's `tdx-guest`
    object takes `quote-generation-socket` for the host's QGS (QEMU 11.1 here parses it). The guest
    gets its quote through configfs-tsm and has to hand it out, over the serial console or vsock;
    a nonce on the kernel command line would change RTMR2 every exec, so it must come in another
    way (fw_cfg, vsock).
  - **Takes along** the two launchers' capture, as in 3.13.2: stderr, the config's deadline and
    stdin. The exit status to report is the payload's; for a TD it has to come out of the guest
    with the quote, since QEMU's own status is not it.
- **Who owns it.** kavach. Nothing upstream blocks it; what blocks it is verification. The
  development machine is AMD without SEV-SNP, and qemu emulates neither SGX nor TDX. At 3.14.2,
  downloading Gramine or runsc to run here was refused as external code, which is right: a
  launcher built against tools never run would be a claim, not a fix.
- **Trigger condition.** Access to an SGX (DCAP) or TDX host, or a CI runner with one. Then render
  and sign the manifest (SGX), boot a TD with TDVF and a QGS socket (TDX), and test both against
  the attestation gate, collateral included.

### gVisor's seccomp filter — awaiting runsc

- **What it means.** runsc applies a spec's `linux.seccomp` only under `--oci-seccomp`, and its `convertAction` has no
  `SCMP_ACT_KILL_PROCESS`, the action the OCI backend's filter uses (read in runsc's source). So a gVisor spec carries no
  filter, and since 3.14.7 `score_backend` scores none
  ([issue](issues/archived/2026-11-06-gvisor-policy-seccomp-is-not-applied.md)). The sentry stands between the payload
  and the host either way.
- **Who owns it.** kavach. What blocks it is verification: a wrong flag fails every gVisor sandbox on the default policy,
  and at 3.14.2 downloading runsc to run here was refused as external code.
- **Trigger condition.** A machine with runsc. Then emit the filter with `SCMP_ACT_KILL` for gVisor, pass `--oci-seccomp`
  when the spec carries one, run a payload under it, and give the 5 back.

### Stiva OCI backend

- **What it means.** Today `backend_oci.cyr::_oci_runtime_path()` returns the first of `runc` / `crun` found in PATH. `src/backend_oci.cyr`'s header plans to prepend stiva when available, so the kavach OCI backend transparently uses stiva's hardened OCI runtime instead of upstream runc.
- **Who owns it.** Upstream — the **stiva Cyrius port**, at **v3.2.0** (2026-11-06): a synchronous single-node OCI runtime whose CLI has 36 verbs (`run`, `run -d`, `ps`, `stop`, `rm`, `inspect`, `images`, …). What kavach's OCI backend needs is stiva as a **runc-compatible OCI runtime**: the `stiva create/start/state/kill/delete` CLI over a bundle. Of those five, 3.2.0 has only `kill`, and its roadmap does not plan the rest. The OCI state and bundle primitives (`parse_bundle` / `build_state` / `to_oci_status`) are in its `container` module.
- **Trigger condition.** stiva ships a stable OCI-runtime CLI (`stiva create/start/state/kill/delete` over a bundle — the runc drop-in). Single-line addition to `_oci_runtime_path()` once it does. No upstream filing needed — stiva is a sibling repo, tracked in its own roadmap.

### Recorded negatives (don't chase these)

- **No stdlib SHA-256** — kavach correctly stays on sigil for HMAC-SHA256.
- **`overflow.cyr` operators panic** rather than returning the `-1` sentinel `alloc_checked` relies on — don't swap the existing size guards for them.
- **Typed-`slice` sweep** — kavach's loops are already correctly bounded, so a blanket rewrite buys checks it has; adopt `slice` opportunistically on untrusted-input paths, as `is_safe_text` / `is_safe_argument` do. A subscript store through a slice compiles and is bounds-checked since cyrius 6.7.8, so the language no longer stands in the way.

---

# Design reference

The sections below are the long-horizon design the pinned releases draw from.

## Agent Injection Defense — Irreversible-Action Gating (post-closed-beta)

> **Spec**: [`agnosticos/docs/development/planning/agent-injection-defense.md`](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/agent-injection-defense.md) — six-layer cross-cutting design. **kavach owns L4 (sandbox capability gating + confirmation tokens).** Triggered by 2026-05 incident (third-party AI agent drained $200K via Morse code in tweet). **Phasing**: post-public-beta — this is the structural-immunity layer that pairs with agnostik's `UntrustedInput<T>` (L6).

L4's job: even when an agent is "authorized" to call a capability, **irreversible actions get a runtime confirmation step that the LLM cannot synthesize.** This is the layer that gives AGNOS structural immunity — same absence-by-design pattern as the kernel being immune to CVE-2026-31431, applied at the agent-capability boundary. Even if every detection layer (L1–L3) misses an injection encoding, the wallet drain doesn't happen because the gate doesn't exist for unconfirmed external-input-origin calls.

### Schema additions

- [ ] **`irreversible` capability flag** — declarative per-capability in agent profile. Defaults set on:
  - Wallet / crypto / financial operations
  - File deletion outside agent's working directory
  - Network operations to external endpoints (per-deployment allowlist)
  - System operations (reboot, shutdown, package install)
  - Outbound communication (email, SMS, post-to-feed, Slack)
- [ ] **Confirmation-token requirement** for irreversible actions — token must be one the LLM cannot generate (terminal-typed phrase, hardware-key press, or out-of-band confirmation)
- [ ] **Token-scope schema** — single-use, scoped to specific action signature, time-limited (default ≤30s)
- [ ] **External-input-origin tag** — kavach receives provenance from t-ron (L3) and uses it as the gate input

### Confirmation mechanism

The token mechanism is an **open design question** (see spec § Open design questions #1):

- **Terminal-typed phrase** — agnoshi prompt for explicit confirmation
- **Hardware key (YubiKey, etc.)** — physical presence requirement
- **Out-of-band (Signal, Matrix)** — separate channel confirmation
- **Per-deployment configurable, with a default** — TBD

- [ ] **Decision: confirmation primitive** — pick default before implementation
- [ ] **agnoshi integration** — terminal-typed confirmation flow
- [ ] **Hardware-key backend** — optional, for higher-assurance deployments

### Migration path

- [ ] **Shadow mode** — log what would have been blocked, no enforcement
- [ ] **Audit-only mode** — annotate decisions but allow
- [ ] **Enforce mode** — block irreversible actions without confirmation token
- [ ] **Per-deployment configurability** — each AGNOS deployment picks its mode

### Companion repos

- L1 (input scanning): `phylax`
- L2 (gateway pre-flight): `hoosh`
- L3 (MCP boundary capability-source policy): `t-ron`
- L5 (audit chain): `libro` (already shipped)
- L6 (`UntrustedInput<T>` shared type): `agnostik`

This work pairs tightly with **shakti** for the privilege-escalation boundary: `shakti` is the inter-process equivalent of what kavach's L4 gating does at the intra-agent level.

---

## Foreign Platform Containers

**Goal**: Run Windows, macOS, and Linux applications inside AGNOS without surrendering sovereignty. The foreign OS runs as a fully sandboxed guest — kavach controls every boundary.

### Architecture

```
AGNOS (sovereign host — 184KB foundation)
  └── kavach (sandbox boundary — nothing escapes)
       └── stiva (container/VM runtime)
            ├── Windows guest (their apps, their rules, your sandbox)
            ├── macOS guest (their apps, their rules, your sandbox)
            └── Linux guest (Debian, Ubuntu, etc. — contained)
```

### Sandbox Tiers

| Tier | Isolation | Use Case |
|------|-----------|----------|
| **basic** | seccomp + Landlock | Native AGNOS apps (trusted) |
| **standard** | + network isolation + credential proxy | Marketplace apps |
| **strict** | + Firecracker microVM | Untrusted code, agent sandboxes |
| **foreign** | + full VM (guest OS) | Windows/macOS/Linux applications |

### Foreign Container Capabilities

| Capability | Implementation | Notes |
|------------|---------------|-------|
| **Network** | nein firewall rules per container | Guest gets explicit allowlist, not blanket access |
| **Filesystem** | kavach mount policy | Guest sees only what you share — explicit directory passthrough |
| **Clipboard** | Explicit copy bridge | Data transfer audited by libro, opt-in per session |
| **USB/devices** | Selective passthrough | Per-device, per-session, revocable |
| **Display** | Wayland passthrough via aethersafta | Guest windows appear as native AGNOS windows |
| **Audio** | PipeWire passthrough via dhvani | Guest audio routed through AGNOS audio stack |
| **GPU** | GPU passthrough or virtio-gpu | For graphics-heavy apps (Photoshop, games) |
| **Scanning** | phylax on all boundary crossings | Files entering/leaving the container are scanned |
| **Audit** | libro logs all container events | Every file transfer, network request, device access logged |
| **Identity** | sigil — guest never sees host keys | Container has its own identity scope |
| **Economy** | vinimaya — container can transact if permitted | Licensed apps can phone home, metered |

### What the Guest CANNOT Access

- AGNOS host filesystem (only explicit mounts)
- sigil keys or trust chain
- mudra tokens or vinimaya accounts
- Other containers (isolation between guests)
- Host process list or system state
- Hardware directly (unless explicitly passed through)
- Any information about the host beyond what is shared

### Use Cases

| Scenario | Container Type | Why |
|----------|---------------|-----|
| Need Photoshop | macOS foreign container | Run it without macOS owning your machine |
| Need Visual Studio | Windows foreign container | Development tools without Windows |
| Need a specific Linux tool | Linux foreign container | Use Debian/Ubuntu packages without switching distros |
| Gaming (Windows-only) | Windows foreign + GPU passthrough | Play without dual-booting |
| Legacy enterprise app | Windows foreign | Corporate software doesn't dictate your OS |
| Testing | Any foreign | Test AGNOS apps against other platforms |

### Roadmap

| # | Item | Priority | Notes |
|---|------|----------|-------|
| 1 | VM backend in kavach (QEMU/KVM) | High | SandboxBackend trait implementation for full VM isolation |
| 2 | Windows guest support | High | QEMU + virtio drivers, SPICE/RDP display |
| 3 | macOS guest support | Medium | Requires Apple hardware for legal compliance, or Hackintosh-style (grey area) |
| 4 | Linux guest support | High | Simplest — same kernel family, virtio native |
| 5 | Display integration (aethersafta) | High | Guest windows composited as native AGNOS surfaces |
| 6 | Audio integration (dhvani/PipeWire) | Medium | Guest audio routed through host audio stack |
| 7 | Filesystem sharing policy | High | Explicit mount points, read-only default, write requires kavach approval |
| 8 | Clipboard bridge | Medium | Opt-in, audited, directional (guest→host requires confirmation) |
| 9 | USB passthrough | Medium | Per-device, per-session, revocable via kavach policy |
| 10 | GPU passthrough | Medium | VFIO for dedicated GPU, virtio-gpu for shared |
| 11 | phylax boundary scanning | High | All files crossing container boundary scanned for threats |
| 12 | libro container audit | High | Complete audit trail of all container activity |
| 13 | agnoshi intents | Low | "open photoshop" → launches macOS container + app |
| 14 | Container snapshots | Medium | Save/restore container state (kavach checkpoint) |
| 15 | Container templates | Low | Pre-configured Windows/macOS/Linux templates in mela |

### The Embassy Model

Foreign containers are digital embassies. The guest OS operates under its own rules inside its allocated space. But the space is on AGNOS sovereign land, surrounded by AGNOS walls (kavach), monitored by AGNOS guards (phylax), logged by AGNOS records (libro), and subject to AGNOS law (nein firewall policy).

The guest has autonomy within its borders. It has no authority beyond them.

---

## Advanced Isolation

- [ ] Nested sandboxes (sandbox within sandbox)
- [ ] Sandbox migration (checkpoint on node A, restore on node B)
- [ ] Live sandbox inspection (debug attach without breaking isolation)
- [ ] Deterministic execution (same input → same output, bit-for-bit)

## Cross-Platform Backend Porting

- [ ] macOS: App Sandbox / sandbox-exec (for AGNOS apps on macOS — reverse direction)
- [ ] Windows: AppContainer + Hyper-V (for AGNOS apps on Windows — reverse direction)
- [ ] FreeBSD jails
- [ ] Cross-platform: platform-specific policy enforcement behind SandboxBackend trait

## Polymorphic Defense Integration

- [ ] kavach sandbox policy includes deployment seed (from Cyrius `--poly-seed`)
- [ ] Each sandboxed deployment runs a structurally unique binary
- [ ] Sandbox attestation includes (binary hash + poly-seed) signed by sigil
- [ ] See Cyrius roadmap Phase 13 for full polymorphic codegen plan

---

## Non-Goals

- **Container orchestration** — kavach is a sandbox primitive, not Kubernetes. Use daimon for orchestration
- **Image registry** — kavach doesn't store or distribute images. Use mela/ark
- **Network proxy** — kavach sets network policy, doesn't route traffic. Use nein
- **Secret storage** — kavach injects secrets, doesn't store them. Use sigil
- **Replacing the guest OS** — the foreign container runs their OS unmodified. kavach controls the boundary, not the interior
