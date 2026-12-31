# kavach

**Sandbox execution framework — Cyrius edition.**

10-backend dispatch, strength scoring, 3-scanner externalization pipeline, threat
classification, credential proxy, HMAC-SHA256 audit chain — all in pure Cyrius.

> **Name**: Kavach (कवच, Sanskrit) — armor, shield. Protects both what's inside
> the sandbox and what flows out of it.

---

## Status

**v3.14.11 — a wasmtime of the program's own, runs that leave no memory behind, and modules on Windows.** `wasm_binary_set`
names the one `wasmtime` a program's modules run on, checked once and held open, so that is what runs. An allocator in the config
(`config_allocator`) is where a run takes its memory from: after 1,000 runs nothing stays on the heap, where each left 1.4 kB
through `wasm_exec` and 2.7 kB through `sandbox_exec`. And `dist/kavach-wasm.cyr`, from the new `[lib.wasm]` profile, holds what
running a module needs and compiles for Windows too. There wasmtime is the whole boundary, a policy asking for more is refused, and
wasmtime 52's own `wasmtime.exe` held every limit it was tried on ([ADR-015](docs/adr/015-the-wasm-profile-and-windows.md),
[guide](docs/guides/wasm-modules.md)). **2491** assertions green on x86-64, **1982** on
aarch64 under qemu, and **139** of the profile's own under wine.

**v3.14.10 — cyrius 6.7.24, TDX quote v5, tables that outlive an allocation scope, and a fork beside other threads.** The new
toolchain's sigil reads Intel's TDX layout, so kavach's workaround for it is gone, and quote v5: a TD 1.5's quote has to clear
Intel's collateral with both TCBs it names, the one at launch and the one the platform runs now. The tables kavach builds once
(the seccomp lists, the syscall names, the code scanner's automaton) moved from the heap to static storage. A program that first
used kavach inside a cyrius allocation scope and then reset it crashed on the next use, or waited on a lock for ever. And a
confined payload with a cgroup limit, started while another thread was allocating, could hang before it ran; it no longer does.
**2445** assertions green on x86-64, **1941** on aarch64 under qemu.

**v3.14.9 — a capture stores its length.** The gate has read an artifact's true length since 3.11.7, but no capture set one,
so a real payload's credential behind a NUL was released as PASS. It now blocks. Binary stdout, which the gate used to see
only up to its first NUL, can now read QUARANTINE (CHANGELOG 3.14.9). **2241** assertions green on x86-64, **1737** on
aarch64 under qemu.

**v3.14.8 — every confined payload in a landlock domain of its own, a `/dev` of kavach's, the network denied with no
namespace, and a run's result its own on any thread.** With a caller's `/proc`, a root payload read a sibling sandbox's files
through `/proc/<pid>/root`, and with a caller's `/dev`, the host's disk; a root payload with no rootfs held every capability;
and an OCI sandbox's `sandbox_spawn` had no PID namespace. Each is closed as the maintainer decided
([ADR-011](docs/adr/011-dev-pids-and-network-on-the-process-path.md)), and the spawn runs `runc run`. A policy denying network
is now held by landlock's TCP rights and a network filter where Ubuntu refuses the namespace, with a TCP port list
(`policy_network_allow_tcp`). Two runs on two threads read each other's stderr in 64 to 80 of 120 runs, and now in none.
postgres and nginx run as before, and nginx with only port 80 to bind.

**v3.14.7 — a caller's `/proc` and `/sys` in a process-path rootfs are what runc makes them, and an exec costs what it
printed.** Where a caller mounts a `/proc` in a rootfs, as the postgres entry point needs, uid 0 opened `core_pattern`,
`sysrq-trigger` and an IRQ affinity to write, and through an rbind of `/proc` binfmt_misc's `register`. They now read
EROFS, from the same `runc spec` lists the OCI backend writes, and CAP_SYS_ADMIN, which would lift them, is refused with
no filter ([ADR-010](docs/adr/010-proc-and-sys-in-a-process-path-rootfs.md)). A `/bin/true` exec cost 1,051,156 B of
heap for good and now costs 2,588 B. `read_only_rootfs` and `config_require_namespaces` are applied where they were scored
or promised, and `score_backend` stops scoring what the process and gVisor backends do not apply. A caller's `/dev` and
`/proc/<pid>/root` were measured on the way and are
[open](docs/development/issues/archived/2026-11-06-process-backend-keeps-every-capability.md). **2003** assertions green on x86-64,
**1649** on aarch64 under qemu.

**v3.14.6 — a rootfs on the process path holds.** A payload there is now entered with `pivot_root` and holds the same
twelve capabilities as an OCI container, on `sandbox_exec` and `sandbox_spawn`, whatever backend the sandbox names.
Through 3.14.5 it held every capability and left its rootfs in three calls, as root and rootless, under
`policy_basic()`. nginx and the postgres entry point behave as they did. A payload with no rootfs is unchanged, and
[what is still open](docs/development/issues/archived/2026-11-06-process-backend-keeps-every-capability.md) is filed.
**1900** assertions green on x86-64, **1611** on aarch64 under qemu.

**v3.14.5 — a bounded capability set and a masked `/proc` on every OCI container.** Under any policy a container
now holds twelve capabilities, Docker's default set less CAP_NET_RAW and CAP_MKNOD, and `/proc/sys` is read-only.
Through 3.14.4 a payload running as root could open `/proc/sys/kernel/core_pattern` to write. `config_capabilities`
is how a payload asks for more. **1803** assertions green on x86-64, **1594** on aarch64 under qemu.

**v3.14.4 — seccomp and `no_new_privs` on the OCI backend, and a capture that cannot be held.** An OCI
container now runs under the policy's filter, with `noNewPrivileges` set, where it had neither; measured from
inside runc, `mount` and `unshare` now die by SIGSYS, and a filtered container has no CAP_SYS_ADMIN. `config_stdin` goes out while the payload's output drains,
so a guest echoing a large input no longer hangs the caller past its deadline, and a payload exiting with its
input unread no longer kills the host with SIGPIPE. The WASM backend gains store limits and traps on a failed
grow by default. **1596** assertions green on x86-64, **1453** on aarch64 under qemu.

**v3.14.3 — real argv for a caller that holds it.** `sandbox_exec_argv` and `sandbox_spawn_argv` take
a vec, so an argument can hold a space or a tab, or be empty. The runtime guard and the audit chain
read the same text as before, and a backend that takes a command line refuses an argument it cannot
carry rather than flatten it. **1448** assertions green on x86-64, **1357** on aarch64 under qemu.

**v3.14.2 — Intel's collateral, the TDX RTMRs, and runtime errors kept from the gate.** A TDX or
SGX quote now has to clear Intel's collateral: the platform's TCB level, the Quoting Enclave's
identity and the PCK and root CRLs (`policy_attest_collateral`). A TD also has to clear its RTMRs,
so its kernel and command line are checked as well as its firmware (`policy_attest_rtmr`). Intel's
sample from a real TDX platform is affirmed as UpToDate, and refused as OutOfDate against Intel's
collateral sixteen months later. Through 3.14.1 kavach did not parse a real TDX quote at all:
sigil 3.13.15 missed the type-6 certification data
([issue](docs/development/issues/archived/2026-11-02-sigil-tdx-quote-type6-wrapper.md)), so kavach
unwrapped it itself until 3.14.10. ⚠ **Breaking:** a policy that requires attestation needs the collateral, and for TDX
RTMR0 to RTMR2 pinned. runsc's and docker's own failures are diagnostics now rather than the
payload's stderr. aarch64 gets namespaces and rootfs entry. **1415** assertions green on x86-64
and **1324** on aarch64 under qemu; in an Ubuntu 26.04 rootfs, **1356** and **1270**.

**v3.14.1 — the `basic` seccomp filter admits a socket write; cyrius 6.7.18 and the latest deps.**
Since cyrius 6.6.16 every stdlib socket write is a `sendto`, and a process that loaded the `basic`
filter on itself died of SIGSYS on its first one. The filter now admits `sendto` with no
destination (on a connected socket, exactly `write(2)`), `fcntl` `F_GETFL`/`F_SETFL` and
`poll`/`ppoll`, each pinned on its arguments, and still kills everything else. A native TLS 1.3
client runs under it. The toolchain moves to cyrius 6.7.18 with sigil 3.13.15, ai-hwaccel 2.5.6
and samay 1.5.1, the newest of each; its DCE now removes dead code on x86-64, so `src/main.cyr`
is 36% smaller there. **1284** assertions green on x86-64 and **1195** on aarch64 under qemu; in an
Ubuntu 26.04 rootfs, **1239** and **1155**.

**v3.14.0 — uutils coreutils run, CI on Ubuntu 26.04, cyrius 6.7.9.** A pinned exec now goes
through `/proc/self/fd/N`, the same file under a name uutils accepts. Since 3.12.7 every uutils
payload (`/bin/echo`, `/bin/cat`, … on Ubuntu 25.10 and later) exited 1 under kavach. CI runs every
job on `ubuntu-26.04` / `ubuntu-26.04-arm` again, after 3.13.3's move back to 24.04, and its lock
check now compares the committed lock (`cyrius deps --locked`). The toolchain moves to cyrius 6.7.9
(sigil 3.13.11, samay 1.2.0). **1242** assertions green on x86-64 and **1170** on aarch64 under
qemu; in an Ubuntu 26.04 rootfs with uutils, **1197** and **1130**, where 3.13.3 failed 44 and 35.
⚠ Known issue, unchanged: a process that loads the `basic` seccomp filter on itself is killed on
its first socket write
([issue](docs/development/issues/archived/2026-10-02-basic-seccomp-kills-native-tls-writes.md),
fixed in 3.14.1).

**v3.13.3 — cyrius 6.6.20.** A toolchain release: cyrius 6.6.14 → 6.6.20 with sigil 3.13.10,
ai-hwaccel 2.4.2 and samay 1.1.7, the releases pinned to it. kavach's behaviour does not change,
and the suite's output is byte-identical to 3.13.2's: **1230** assertions green on x86-64,
**1158** on aarch64 under qemu. cyrius 6.6.18's distlib had left four stdlib leaves out of the
confine bundle's sidecar, so `src/util.cyr` now includes them. ⚠ Known issue: from cyrius 6.6.16
the stdlib writes sockets with `sendto`, so a process that loads the `basic` seccomp filter on itself
is killed on its first socket write. No spawn path loads that filter
([issue](docs/development/issues/archived/2026-10-02-basic-seccomp-kills-native-tls-writes.md), fixed in 3.14.1).
⚠ CI is pinned to Ubuntu 24.04. From Ubuntu 25.10 the coreutils are uutils, which refuse kavach's
pinned exec, so a uutils payload such as `/bin/echo` exits 1 there
([issue](docs/development/issues/archived/2026-10-03-pinned-exec-breaks-uutils-coreutils.md), fixed in 3.14.0).

**v3.13.2 — score honesty and exec parity, on cyrius 6.6.14.** What kavach accepted, scored or
documented and did not apply now applies. The gVisor, OCI and SY-agnos backends report their
runtime's exit status and stderr, honour the config's deadline and pass the config's stdin. An
unset `config_stdin` is an empty stdin. Landlock scopes and `IOCTL_DEV` are enforced. The WASM
backend runs wasmtime under the policy's seccomp and scopes. TCP port counts no longer add to
the score. Four capture defects are fixed with them: a full buffer hung the capture, a result's
stderr changed on the next exec, a payload outlived a killed kavach, and a payload inherited
kavach's SIGPIPE ignore. The toolchain moves to cyrius 6.6.14 (sigil 3.13.7, ai-hwaccel 2.4.1,
samay 1.1.6), which removes the 130 `duplicate fn` warnings every build printed. **1230**
assertions green on x86-64, **1158** on aarch64 under qemu.

**v3.13.1 — landlock rules enforced as documented, and a payload's own stdin.**
Four landlock fixes. `merge_policies` carries the union of both policies' rules;
it summed the counts and carried no list, so any merge with a rule denied every
path. `policy_landlock_deny_all` denies every path in either call order, where a
policy that already named paths kept them (and a deny-all payload cannot exec at
all, which its doc now says). A rule naming a file allows that file; it failed
every exec with 124. The WASM backend preopens exactly the policy's
directories, none for deny-all, and confines wasmtime with landlock so a
read-only rule holds; it preopened the workdir, read-write, whatever the policy
said. And the process backend hands its payload `config_stdin`, where the
payload read kavach's own stdin, and its unconfined capture now honours
`config_env` and `config_workdir`. **1104** assertions green on x86-64,
**1046** on aarch64 under qemu.

**v3.13.0 — SGX and TDX quote verification.** A `SandboxPolicy` can now
require attestation: `policy_attest_allow` names the measurements it accepts
(MRENCLAVE for SGX, MRTD for TDX) and `policy_attest_root` the root CA. Under
such a policy `sandbox_exec` runs only on the SGX or TDX backend, binds a
fresh nonce into the guest's quote, verifies it with sigil against the root,
and withholds the output unless it passes (`kavach_attest_quote`). A debug
guest is refused unless the policy allows one. Not evaluated: Intel's TCB,
QE identity and revocation collateral, and TDX's RTMRs (all evaluated since
v3.14.2, which also found that a real TDX quote did not parse). ⚠ kavach's own SGX and
TDX launchers cannot fetch a quote yet, so they refuse a policy that requires
attestation; a launcher that can hands its quote over with
`backend_attach_quote` ([example 5](docs/examples/05-tee-attestation.md)).
Also: a heap overflow in `kavach_attestation_result_new`, and aarch64 is now
recorded as supported, apart from namespaces and rootfs entry (both since
v3.14.2). **971**
assertions green on x86-64, **942** on aarch64 under qemu.

**v3.12.9 — P(-1) closeout.** A credential-routing fix: `InjectionMethod`'s
`STDIN` could resolve to the stdlib's `var STDIN = 0` in a consumer, so a stdin
secret was returned as an env var. Its members are now `KAVACH_INJECT_*`, and a
new CI gate (`scripts/check-symbols.py`) fails on any kavach name that another
module in the build can take over. The seccomp deny list closes two ways around
it: the new mount API is denied, and `clone`/`clone3` can no longer create
namespaces. A rootfs is always entered inside a mount namespace of its own, and
seven `mkdir`s that meant something else on agnos go through a shim. A security
review of twelve modules fixed six more: a heap overflow in OCI spec
generation, host fds (the credential proxy's listener among them) leaking into
persistent guests, netlink audit controls reported as applied when the kernel
refused them, two symlink-following quarantine writes, and a stale flag that
skipped the externalization gate. The native aarch64 CI job is blocking.
**879** assertions green on x86-64, **850** on aarch64 under qemu.

**v3.12.8 — ABI repairs.** The seccomp filter now checks the architecture.
Through 3.12.7 an x86-64 payload could make a denied call through the i386 gate
(`int 0x80`) or as an x32 call, and on aarch64 the filter compared x86-64
numbers. Filters now admit only the build's own ABI, with a table per
architecture ([ADR-007](docs/adr/007-syscall-numbers-across-architectures.md)).
⚠ So a 32-bit payload is killed under a kavach filter. On aarch64, `unshare`
and `chroot`, which the stdlib does not name and kavach's x86 numbers ran as
`kcmp` and `sethostname`, are refused until cyrius names them. The OCI state
root reads `struct stat` at the right offsets. CI now cross-builds aarch64 and
runs the suite under qemu: **812** assertions green on x86-64, **791** on
aarch64.

**v3.12.7 — exec by pinned fd (H4) and a torn-record-safe audit log.** Every
child now execs the binary kavach pinned before fork (`O_PATH` fd +
`execveat`), not whatever sits at the path by exec time. That closes ADR-005
§H4, the last open residual, across kavach's own exec sites and the runtime
launches the stdlib used to run. An audit record that follows a torn fragment
now starts on a line of its own. Verified on x86-64, and on aarch64 under qemu.
**753** assertions green; the pinned roadmap in
[docs/development/roadmap.md](docs/development/roadmap.md) set out 3.12.8 to
3.20.

**v3.12.6 — toolchain + dependency refresh.** Cyrius pin `6.6.2` → `6.6.6`.
The HMAC audit chain's append is now all or nothing: a short write is refused
and rolled back, so a torn record can no longer be logged as written or corrupt
the next one. Deps: sigil `3.12.18` (what the 6.6.6 snapshot delivers),
ai-hwaccel `2.4.0`, samay `1.1.5`. On aarch64, credential files now get their
requested mode and `O_NOFOLLOW` is really set. Before, a raw x86 fchmod ran as
`capset` and the x86 flag value read as `O_LARGEFILE`; this was verified under
`qemu-aarch64 -strace`. On agnos, file opens now use its own argument order.
Also fixes a `dist/kavach-confine.cyr` that had not compiled since 3.12.4.
**730** assertions green; see the [CHANGELOG](CHANGELOG.md) for the benchmark
deltas.

**v3.11.14 — a declared stdlib module that arrives transitively is never
included.** Cyrius pin `6.5.21` → `6.5.27`; sigil `3.12.9`, samay `1.0.1` and
ai-hwaccel `2.3.16` re-verified as already latest, so no dep moved. ⛔ **The pin
move stopped the whole tree building**, and the manifest was not at fault: since
cc `6.5.26` a `[deps].stdlib` entry that the resolver first reaches
*transitively* is marked seen before its top-level `include` is pushed, so
`chrono` was copied into `lib/`, recorded in the lockfile — and never included.
Every `clock_epoch_secs` / `clock_now_ns` / `sleep_ms` call became an undefined
function, with no diagnostic naming `chrono`. Bisected to `6.5.26` (the release
that added `lib/async_macos.cyr`, which includes chrono, under `lib/async.cyr`)
and [filed upstream](CHANGELOG.md) with a self-verifying repro. Fixed with an
explicit `include "lib/chrono.cyr"` rather than by reordering `[deps].stdlib` —
order-independence is the point. ⭐ The same line protects **consumers**: it
moves `chrono` to the top of `dist/kavach.deps`, ahead of `async`, so the
identical bug cannot fire downstream. Also: the demo banner had printed
`kavach v3.2.0` for nine releases and now tracks `VERSION`. Build + the
**684-assertion** suite green under cc `6.5.27`, lint 0, fmt 0 drift; 25 benches
recorded — CPU-bound set **−4 % to −10 %**, two fork/exec benches up (see
[CHANGELOG](CHANGELOG.md) for why one of those is tail-driven noise).

**v3.11.13 — error-constructor namespacing + toolchain/dependency refresh.**
Cyrius pin `6.5.20` → `6.5.21` and sigil `3.12.7` → `3.12.9`, both to the
latest ecosystem. ⚠ **One breaking rename**: the 14 bare `err_*` error
constructors are now `kavach_err_*`. kavach and sigil both inherit
`sys_error.cyr` from agnosys and had been minting the same fourteen names into
one auto-prepended namespace, resolved silently by source order; sigil
namespaced its own to `sigil_err_*` at 3.12.8. Behaviour is unchanged — the two
copies were byte-identical — but nothing kept them that way. Migration is a
mechanical prefix; see [CHANGELOG](CHANGELOG.md) for the table. `duplicate fn`
warnings on a fresh checkout: **34 → 20**. Build + the **684-assertion** suite
green under cc `6.5.21`; 25 benches recorded, all within variance of v3.11.12.

**v3.7.1 — toolchain + dependency refresh.** Cyrius pin `6.3.40` → `6.4.62`
and sigil `3.9.8` → `3.11.1`, both to the latest ecosystem. No source or API
change; the `dist/kavach.cyr` consumable surface is byte-identical apart from
the version-header restamp. Build + the **422-assertion** suite green under cc
`6.4.62`; 22 benches recorded.

**v3.5.2 — cyrius toolchain pin `6.2.11` → `6.2.36`.** Aligns with the latest
cyrius. Host + `--agnos` builds re-verified clean (the 3.5.1 Linux-MAC agnos
gating holds at 6.2.36).

**v3.5.1 — AGNOS build support.** The Linux MAC stack (Landlock / seccomp-BPF /
namespaces) in `src/security.cyr` is now `#ifdef CYRIUS_TARGET_AGNOS`-gated to
return a structured `err_not_supported` — AGNOS has none of these mechanisms, so
the unconditional `SYS_LANDLOCK_*` / `SYS_PRCTL` / `SYS_UNSHARE` references made
an agnos build fail to even link. On AGNOS, sandbox confinement is the
**capability layer's** responsibility; this is transitional until AGNOS ships
native confinement primitives. Linux behaviour is byte-unchanged. kavach now
builds clean for both host and `--agnos`.

**v3.5.0 — internalizes the Linux security backends; drops the agnosys
dependency.** Part of the `agnosys → agnodrm` ecosystem decomposition. kavach was
the heavy consumer of agnosys's Landlock/seccomp, MAC, and Linux-audit code and
now owns those backends directly: `security.cyr` (Landlock/seccomp/namespaces),
`mac.cyr` (SELinux/AppArmor), `kernel_audit.cyr` (Linux audit) + their
`sys_error`/`sys_util` support and `sys_security_syscalls.cyr`. `[deps.agnosys]`
dropped; `[deps.sigil]` `3.7.14` → `3.8.1` (picks up sigil's own agnosys drop).

**v3.4.0 — Aho-Corasick scanner.** New `src/aho_corasick.cyr` (trie + failure
+ dict links, single O(n) pass). The code scanner's ~109 per-pattern
`cstr_contains` re-scans (O(patterns × n × m)) collapse into one pass +
per-pattern hit-table lookups — behavior-preserving (full scanner suite green),
with a `cstr_contains` fallback so the pattern list can only cost speed, never
correctness. Benchmarked **~12×** faster on a 16 KB artifact (6.60 ms → 0.54
ms), scaling with size. 413 tests.

**v3.3.4 — bounds-checked input validation (closes the v3.3.x arc).** The
untrusted-command-string screens (`is_safe_text`/`is_safe_argument`) now read
through a bounds-checked `[u8]` slice — an OOB read traps instead of touching
attacker-influenced memory. This is the last cc 6.0 modernization-arc item;
broader slice adoption was evaluated and deliberately bounded (subscripting is
read-only in 6.0.43; hot scanner paths excluded). 406 tests. The remaining
audit-flagged perf item — a kavach-side Aho-Corasick to replace the scanners'
per-pattern re-scan — is tracked as the next substantive investment.

**v3.3.3 — toolchain refresh + Result `_r`.** Cyrius pin `6.0.40` → `6.0.43`
(patch refresh, re-validated; drift warning cleared). Added a Result-returning
hardened secure write (`file_write_secure_r`) that preserves `O_EXCL|O_NOFOLLOW`
while surfacing a distinguishable `IoError` instead of `-1`; `quarantine_store`
now logs *why* a write failed. 402 tests.

**v3.3.2 — cc 6.0 stdlib adoption.** Container-ID entropy moved from
hand-rolled `/dev/urandom` open/read/close to the kernel CSPRNG via
`getrandom(2)` (stdlib `random.cyr`) — no fd lifecycle, one syscall, works
without `/dev` mounted (chroot/landlocked/minimal mount ns), strengthening the
unpredictable-id property. Cyrius pin stays `6.0.40`. 397 tests.

**v3.3.1 — memory-safety + hardening patch.** Post-3.3.0 source audit: fixed a
heap overflow in all nine exec-capture backends (NUL written one byte past the
capture buffer on full output) and the same off-by-one in the `/proc` integrity
readers; hardened the SGX/Firecracker `/tmp` workdir against symlink TOCTOU
(random name + `O_EXCL|O_NOFOLLOW`); bounds-checked backend dispatch; whole-token
cgroup controller match; corrected data-scanner evidence. Consolidated the
duplicated exec-backend epilogue into `backend.cyr` (so the overflow fix lands
once), and adopted the first cc 6.0 stdlib APIs (`getenv` for the wasm
`$HOME/.cargo/bin` probe, `chrono.clock_now_ns`). 394 tests; benchmarks flat vs
3.3.0. See CHANGELOG.

**v3.3.0 — Cyrius 6.0 toolchain + dependency jump.** Cyrius pin `5.10.44`
→ `6.0.40` and sigil `2.9.0` → `3.5.9` (latest), moving the repo onto the
cc 6.0 line and off the retired 5.10.x sigil-NI asm-offset bisect. Includes
the cc 6.0 symbol migration (sigil's `ct_eq` → stdlib `ct_eq_bytes_lens`;
renamed kavach helpers that collided with new stdlib/sigil symbols), an
agnosys `1.3.0` transitive override for cc 6.0.40 compatibility, and the
release-benchmark discipline (a `benches/bench-history.csv` row per
release). 384 tests, 20 benches. (The Landlock + `sandbox_fork_exec` + OCI
cgroup feature cut deferred from here is tracked in the
[roadmap](docs/development/roadmap.md) as v3.5.0.)

**v3.2 — cgroups v2 + HTTP credential proxy.** Two new feature modules:
[`src/cgroup.cyr`](src/cgroup.cyr) wires `SandboxPolicy.{memory_limit_mb,
cpu_limit_tenths, max_pids}` into per-sandbox cgroups via a race-tolerant
shell-prepend placement; [`src/credential_http.cyr`](src/credential_http.cyr)
exposes `GET /v1/secret/<name>` on a loopback HTTP listener with per-instance
allowlist + audit-chain integration (closes ADR-004 §4).

**v3.1 — modernization arc + closeout.** v3.1.0 brought the repo onto the
first-party-tree baseline (Cyrius pin 5.10.34, `cyrius.cyml` manifest,
`lib/` via `cyrius deps`, CI/release rewritten). v3.1.1 added the
`FileInjection.mode` honoring helper (ADR-005 §M2), cleared 37 lint
warnings, and removed the `rust-old/` archive (1.4 MB / 26K lines).
v3.1.2 filed coordinated P1 upstream issues for the remaining sandbox
blockers ([cyrius syscall wrappers](https://github.com/MacCracken/cyrius/blob/main/docs/development/issues/2026-05-10-kavach-sandbox-syscall-wrappers.md),
[sigil TEE attestation modules](https://github.com/MacCracken/sigil/blob/main/docs/development/issues/2026-05-10-kavach-sgx-sev-tdx-attestation-modules.md)).

**v3.0 — Cyrius port.** Full Rust → Cyrius migration: 10 backends, 3
scanners, audit chain, credential proxy, threat classifier — plus the
P(-1) security hardening pass ([ADR-005](docs/adr/005-v2-hardening-pass.md))
that closed 9 CWE-class findings (constant-time HMAC verify, full RFC 8259
JSON escape, symlink TOCTOU on /tmp, sensitive-artifact mode 0600, secret
evidence redaction, argument-smuggling guards, HMAC-key zeroization,
integer overflow guards). See [ADR-001](docs/adr/001-cyrius-port-architecture.md)
for the port philosophy and [ADR-004](docs/adr/004-deferred-features.md)
for what's intentionally deferred.

| | v1.x (Rust) | v3.x (Cyrius) |
|--|--|--|
| Lines | ~26K | ~6.5K |
| Backends registered | 10 | 10 — full set with real dispatch contracts |
| Scanner pipeline | 3 scanners | 3 scanners |
| Audit chain | HMAC-SHA256 via hmac/sha2 crates | HMAC-SHA256 via [sigil](https://github.com/MacCracken/sigil) |
| Tests | 872 | 422 |
| Async | tokio | synchronous (ADR-004 §1) |

---

## What it does

| Capability | Details |
|------------|---------|
| **Dispatch table** | `backend_X_register()` plugs in; dispatch is O(1) via `fncall2` |
| **Strength scoring** | Quantitative 0-100 score per sandbox, policy modifiers applied |
| **3-scanner pipeline** | Secrets (7 families) + code (26 pattern groups) + data (PII + HIPAA/GDPR/PCI/SOC2) |
| **Runtime guards** | Fork bomb, sensitive path, command blocklist, shell metacharacters, time anomaly |
| **Threat classification** | Intent 0..1000 (fixed-point), 7 kill-chain stages, 4 tiers, escalation |
| **Credential proxy** | In-memory `CredentialProxy` + env/file/stdin injection — plus loopback HTTP via `CredentialHttpProxy` (v3.2+, allowlist-gated, audit-logged) |
| **cgroups v2 limits** | `memory.max` / `cpu.max` (quota+period) / `pids.max` from `SandboxPolicy` (v3.2+, race-tolerant shell-prepend placement) |
| **Audit chain** | HMAC-SHA256 signed, prev-linked, JSONL on disk, tamper-detectable |
| **Quarantine** | File-based storage with status lifecycle (quarantined/approved/released/rejected) |
| **Lifecycle FSM** | Created → Running → Paused → Stopped → Destroyed |
| **Sandbox pool** | Pre-warmed `SandboxPool` with `claim()`/`replenish()` |

---

## Build

```sh
# Requires Cyrius 6.7.24 (pinned in cyrius.cyml). `cyrius` runs the
# pinned toolchain (`cyrius --version` prints the manifest pin), even
# when the installed cycc is newer.

# 1. Resolve deps — populates lib/ (gitignored) with the cc 6.7.24
#    stdlib snapshot, which is also where sigil 3.14.9 comes from.
#    `cyrius deps --locked` first checks the committed lock (CI does).
cyrius deps

# 2. Build the binary.
cyrius build src/main.cyr build/kavach
./build/kavach

# Run the test suite (2491 assertions; run from the repository root,
# since the real-Intel attestation vectors are read from tests/data/).
cyrius test tests/kavach.tcyr

# And the wasm profile's own, for Linux and, with wine, for Windows.
cyrius test tests/wasm_profile.tcyr
cyrius test --win tests/wasm_profile.tcyr

# Run the bench harness (33 benches).
cyrius bench tests/kavach.bcyr

# Cleanliness gates. Run these individually — `cyrius audit` is the
# TOOLCHAIN's own self-host audit, not a project gate.
cyrius fmt <file> --check  # exit 1 on drift; without --check it rewrites in place
cyrius lint src/main.cyr
cyrius vet src/main.cyr

# Regenerate the library bundles (dist/kavach.cyr + every [lib.X] profile),
# then check that each compiles with only its sidecar's stdlib.
cyrius distlib --all
python3 scripts/check-bundles.py
```

Dependencies (declared in [`cyrius.cyml`](cyrius.cyml)):
- **Cyrius stdlib** — `alloc, args, assert, async, atomic, bayan, bench, chrono, ct, dynlib, fdlopen, fmt, fnptr, freelist, fs, hashmap, hashmap_fast, io, keccak, math, mmap, net, process, random, result, sakshi, sandhi, slice, str, string, syscalls, tagged, thread, thread_local, tls, vec` (resolved by `cyrius deps` into `lib/`, which is gitignored). `ct` / `keccak` / `thread` / `thread_local` are opt-in modules sigil needs; a missing one builds clean and SIGILLs at the first crypto call. `chrono` is also hand-included at the top of `src/util.cyr` (and in `tests/kavach.fcyr` + `tests/samay_integration.tcyr`), a guard from a cc 6.5.26–6.5.27 resolver bug that upstream fixed in 6.5.28 — see v3.11.14 and v3.12.6 in the [CHANGELOG](CHANGELOG.md).
- **[sigil](https://github.com/MacCracken/sigil) 3.14.10** — SHA-256, HMAC-SHA256 (constant-time compare via the stdlib `ct` module). sigil comes from the pinned toolchain's stdlib snapshot (`tls` pulls it in), and `cyrius deps` will not let the `[deps.sigil]` artifact replace a stdlib leaf, so the build uses the snapshot's 3.14.9, which is the same code on every target kavach has (3.14.10 changes Windows builds); a newer sigil arrives with a newer cyrius pin (v3.12.6). sigil 3.12.8 namespaced its error constructors `err_*` → `sigil_err_*`; kavach's own moved to `kavach_err_*` at v3.11.13. The agnosys dependency was dropped at 3.5.0 — kavach internalized the Linux security backends it used (Landlock/seccomp, MAC, Linux-audit) as `src/` modules; see v3.5.0 in the [CHANGELOG](CHANGELOG.md).
- **[samay](https://github.com/MacCracken/samay) 1.5.2** + **[ai-hwaccel](https://github.com/MacCracken/ai-hwaccel) 2.6.0** — optional, behind the default-on `scheduler` feature, for the test-only scheduler bridge (`src/samay_bridge.cyr`, not in `[lib]`). Consumers of kavach do not inherit them.

## Consume kavach as a library (v3.6.0+)

kavach ships a committed single-file source bundle, `dist/kavach.cyr`, so
downstream Cyrius projects can embed the sandbox surface at the source
level (the same shape the tree uses for sigil/patra/bhumi). In the
consumer's `cyrius.cyml`:

```toml
[deps.kavach]
git     = "https://github.com/MacCracken/kavach.git"
path    = "../kavach"          # local sibling checkout (optional)
tag     = "3.14.11"
modules = ["dist/kavach.cyr"]

# OPTIONAL since 3.13.3 (cyrius 6.6.20): dist/kavach.deps is now the
# compile-verified stdlib set, and `cyrius deps` vendors it and what it
# includes, so a project that declares only [deps.kavach] builds and runs
# the example below (checked at 3.13.3, at 3.14.0 on 6.7.9, at 3.14.1 and
# 3.14.2 on 6.7.18, also in an Ubuntu 26.04 rootfs, and at 3.14.10 on
# 6.7.24). Earlier releases needed kavach's
# transitive stdlib declared by hand, or cyrius refused to emit a binary
# over undefined sakshi_span_* / thread_local_* / sandhi_server_* / async_*
# / fdlopen_*. That list (kavach's [deps].stdlib minus the test-only
# args/assert/bench) still builds on 6.7.24:
[deps]
stdlib = [
    "alloc", "async", "atomic", "bayan", "chrono", "ct", "dynlib", "fdlopen",
    "fmt", "fnptr", "freelist", "fs", "hashmap", "hashmap_fast", "io",
    "keccak", "math", "mmap", "net", "process", "random", "result", "sakshi",
    "sandhi", "slice", "str", "string", "syscalls", "tagged", "thread",
    "thread_local", "tls", "vec",
]
```

Then `cyrius deps` materializes the bundle as the consumer's
`lib/kavach.cyr` and vendors the 20 leaves `dist/kavach.deps` lists, with
the modules they include (`sys` among them), plus any stdlib above.
**sigil** comes from the consumer's own toolchain snapshot: `tls` pulls
`tls_native`, which includes `lib/sigil.cyr`, and `cyrius deps` keeps that
copy over kavach's `[deps.sigil]` artifact.
Source-include it and call the surface:

```cyrius
include "lib/kavach.cyr"

fn app() {
    kavach_init();
    var cfg = config_new();
    config_backend(cfg, KavachBackend.PROCESS);
    var sb = sandbox_create(cfg);
    sandbox_transition(sb, SandboxState.RUNNING);
    var r = sandbox_exec(sb, "/bin/echo hello");   # an absolute path: it is pinned before exec
    sandbox_destroy(sb);
    return 0;
}
```

A program that only runs WASM modules takes `modules = ["dist/kavach-wasm.cyr"]` instead
(v3.14.11): the policy, the config and `wasm_exec`, less than half the source, with no
sigil and no TLS, for Linux and Windows. See [Running WASM modules](docs/guides/wasm-modules.md).

The bundle excludes the program surface (`main()`, the demo, the top-level
`syscall(SYS_EXIT)`) that lives in `src/main.cyr`. Maintainers regenerate
the bundles after any `[lib]`, `[lib.confine]` or `[lib.wasm]` module change with
**`cyrius distlib --all`** (the standard first-party dist flow, same as
sigil/patra/bhumi); CI gates their freshness. See
[ADR-006](docs/adr/006-library-surface-and-bundle-generation.md).

**Known integration caveats** (kavach is a heavy security engine — see
ADR-006 §Consequences):

- **No symbol overlaps with kavach's dependencies (v3.12.9).** cyrius has one
  flat namespace with last-definition-wins, and it warns only on a duplicate
  `fn`; a shared `var` or enum member resolves silently by source order. kavach
  and sigil each internalized an `sys_error`/`sys_util` (the agnosys→agnodrm
  split), and until 3.12.9 seventeen of those functions still shared names with
  sigil's. They are now `kavach_`-prefixed or gone (unused), and the enum
  members that could be taken over are prefixed too: `KAVACH_INJECT_*` (a
  consumer's stdlib `var STDIN = 0` had made a stdin secret route as an env var)
  and `KAVACH_TRUST_*`. `scripts/check-symbols.py`, run in CI, fails on any name
  kavach defines twice, any `fn` it shares with `lib/`, and any constant it
  shares at a different value; the 29 errno constants it shares with sigil and
  the stdlib at equal values are reported, not failed. `--tree ..` also lists
  names shared with sibling first-party bundles a consumer may compile next to
  kavach (`policy_new` with shakti, `finding_new` with phylax, …); those are
  tracked on the roadmap.
- **Namespaced error kinds (no `ERR_UNKNOWN` collision).** kavach's
  `SysErrorKind` members are prefixed `KAVACH_ERR_*` — e.g.
  `KAVACH_ERR_UNKNOWN = 7`, `KAVACH_ERR_SYSCALL_FAILED = 1` — precisely so
  they cannot collide with the generic `ERR_*` constants other deps mint,
  notably sakshi (sigil's tracing dep), whose `ERR_UNKNOWN = 1` would
  otherwise clash under last-def-wins. A consumer can distinguish every
  kavach error kind, and the generic `ERR_*` names stay free for sakshi and
  friends. **As of v3.11.13 the error *constructors* carry the same prefix** —
  `kavach_err_unknown()`, `kavach_err_invalid_argument()`,
  `kavach_err_not_supported()`, … — because sigil 3.12.8 namespaced its own
  identically-named copies to `sigil_err_*` (both trees descend from the same
  agnosys `sys_error.cyr`). Consumers on ≤3.11.12 that called a bare `err_*`
  must add the prefix; see the CHANGELOG 3.11.13 migration table. **As of
  v3.12.9 the accessors are prefixed too**: `kavach_syserr_kind()`,
  `kavach_syserr_errno()`, `kavach_syserr_message()` (and
  `kavach_result_print_err()`), since sigil and agnodrm define the bare names.
- **~13 MB static scan tables** ride along; build with `CYRIUS_DCE=1` to
  drop the unreachable surface.

---

## Quick start

```cyrius
include "src/main.cyr"    # brings in the full include manifest

fn app() {
    kavach_init();

    # 1. Configure
    var cfg = config_new();
    config_backend(cfg, KavachBackend.PROCESS);
    config_policy_seccomp(cfg, "strict");
    config_network(cfg, 0);

    # 2. Wire the trust layer
    var chain = audit_chain_open("/var/log/kavach.audit",
                                 "my-hmac-key", 11);
    sandbox_exec_set_audit_chain(chain);

    # 3. Create and run
    var sb = sandbox_create(cfg);
    sandbox_transition(sb, SandboxState.RUNNING);

    var result = sandbox_exec(sb, "/bin/echo hello");
    if (result == 0) {
        # BLOCK or QUARANTINE verdict — details on last_scan_result
        var sr = sandbox_exec_last_scan_result();
        # ... inspect findings
    }

    sandbox_destroy(sb);
    return 0;
}
```

---

## Backend scoreboard

| Backend | Base score | Tier | v3.x status |
|---------|-----------:|------|-------------|
| Noop | 0 | minimal | **registered** (testing only) |
| Process | 50 | standard | **registered** (fork+exec+capture + guard precheck) |
| OCI | 55 | standard | **registered** (`runc`/`crun` shell-out via shared OCI spec) |
| WASM | 65 | standard | **registered** (`wasmtime` CLI with fuel + memory + preopens; on Windows too since v3.14.11, from `dist/kavach-wasm.cyr`) |
| gVisor | 70 | hardened | **registered** (OCI bundle + `runsc --log … run` + auto-cleanup; runsc's own failure is a diagnostic since v3.14.2) |
| SGX | 80 | hardened | **registered** (`gramine-sgx` + a manifest template it never renders or signs, so no enclave starts yet; quotes are verified since v3.13.0, against Intel's collateral since v3.14.2) |
| SEV | 82 | hardened | **registered** (`qemu-system-x86_64` with SEV-SNP object) |
| SyAgnos | 80 | hardened | **registered** (docker/podman `create` + `start` + `inspect`, so the runtime's own failure is a diagnostic (v3.14.2); hardened AGNOS image + Phylax) |
| TDX | 85 | fortress | **registered** (`qemu-system-x86_64` with TDX object; no TDVF firmware, and availability looks for the guest's `/dev/tdx_guest`; quotes are verified since v3.13.0, Intel's real layout, collateral and RTMRs since v3.14.2) |
| Firecracker | 90 | fortress | **registered** (microVM config.json + `firecracker --no-api`) |

Adding a backend is a single-file extension: see
[docs/architecture/overview.md § Extension pattern](docs/architecture/overview.md#extension-pattern-adding-a-backend)
and [ADR-002](docs/adr/002-backend-dispatch-fnptr-table.md).

---

## Scanner pipeline

```
exec() → ExecResult ↓
                     gate_apply(result, policy)
                        ├── secrets scanner
                        ├── code scanner
                        ├── data scanner
                        └── verdict = PASS / WARN / QUARANTINE / BLOCK

Separate paths:
  check_command(cmd, guard_cfg)  → runtime guard violations
  check_fork_bomb(pid_count, cfg)
  check_time_anomaly(ms, expected_ms, cfg)
  classify_threat(findings)       → ThreatAssessment{ intent_score_x1000,
                                                      classification,
                                                      kill_chain_stages,
                                                      escalation }
```

### Strength scoring scale

| Score | Label |
|-------|-------|
| 0-29 | minimal |
| 30-49 | basic |
| 50-69 | standard |
| 70-84 | hardened |
| 85-100 | fortress |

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

## Docs

- [Architecture overview](docs/architecture/overview.md) — module map, data flow, extension pattern
- [Guides](docs/guides/) — getting started, composite backends, threat tracking, WASM modules
- [Worked examples](docs/examples/) — four progressive walkthroughs
- [Benchmarks — Rust v2.0 vs Cyrius v3.0](benchmarks-rust-v-cyrius.md) — honest per-op comparison (frozen at the v3.0 cutover)
- [Doc Health](docs/doc-health.md) — currency ledger for the prose docs
- [ADR-001](docs/adr/001-cyrius-port-architecture.md) — port architecture
- [ADR-002](docs/adr/002-backend-dispatch-fnptr-table.md) — dispatch table
- [ADR-003](docs/adr/003-fixed-point-threat-scoring.md) — fixed-point threat scoring
- [ADR-004](docs/adr/004-deferred-features.md) — deferred features + unblocking
- [ADR-005](docs/adr/005-v2-hardening-pass.md) — P(-1) security hardening pass

---

## License

GPL-3.0-only. See [LICENSE](LICENSE).
