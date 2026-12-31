# Architecture Decision Records

Ordered log of design decisions for kavach. Each ADR is immutable once
accepted — supersession is recorded via status updates, not rewrites.

| # | Title | Status | Version |
|--:|-------|--------|---------|
| [001](001-cyrius-port-architecture.md) | Cyrius port architecture | Accepted | v3.0.0 |
| [002](002-backend-dispatch-fnptr-table.md) | Backend dispatch via function-pointer table | Accepted | v3.0.0 |
| [003](003-fixed-point-threat-scoring.md) | Fixed-point (×1000) arithmetic for threat scoring | Accepted | v3.0.0 |
| [004](004-deferred-features.md) | Deferred features and their unblocking conditions | Accepted | v3.0.0 |
| [005](005-v2-hardening-pass.md) | v3.0 P(-1) hardening pass | Accepted | v3.0.0 |
| [006](006-library-surface-and-bundle-generation.md) | Library surface (`[lib]` + `dist/kavach.cyr`) and bundle generation | Accepted | v3.6.0 |
| [007](007-syscall-numbers-across-architectures.md) | Syscall numbers across architectures: native-ABI seccomp, and refusal over native numbers | Accepted | v3.12.8 |
| [008](008-oci-capability-default.md) | The OCI capability default, and how a payload asks for more | Accepted | v3.14.5 |
| [009](009-rootfs-on-the-process-path.md) | A rootfs on the process path: pivot_root and the default set | Accepted | v3.14.6 |
| [010](010-proc-and-sys-in-a-process-path-rootfs.md) | A caller's `/proc` and `/sys` in a process-path rootfs: runc's lists | Accepted | v3.14.7 |
| [011](011-dev-pids-and-network-on-the-process-path.md) | `/dev`, other processes, capabilities and the network on the process path, and an OCI spawn through runc | Accepted | v3.14.8 |
| [012](012-user-and-agent-ids.md) | User ids and agent ids: a userland identity surface, and how a capability check names the caller | Proposed | unassigned |
| [013](013-an-allocator-in-the-config.md) | An allocator in the config, so that a run leaves nothing on the heap | Accepted | v3.14.11 |
| [014](014-the-wasmtime-a-program-names.md) | The wasmtime a program names, and why kavach does not look in PATH | Accepted | v3.14.11 |
| [015](015-the-wasm-profile-and-windows.md) | The `[lib.wasm]` profile, and what holds a module on Windows | Accepted | v3.14.11 |
