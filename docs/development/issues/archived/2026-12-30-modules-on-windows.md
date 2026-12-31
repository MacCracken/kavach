# Modules on Windows — RESOLVED (3.14.11)

**Status:** ✅ **RESOLVED in kavach 3.14.11**, 2026-12-31. A real `wasmtime.exe` has not been tried: see the resolution at the end.
**Placement:** unpinned. A new target, so it is a decision.
**Discovered:** 2026-12-30, writing scripts for kiran (its phase 9.2).
**Severity:** Medium for games: on Windows their scripts don't run.
**Affects:** kavach 3.14.10 (tag `3.14.10`, also `main`), built with `--win`.
**Needed by:** the first game with scripts for Windows. kiran 2.0.0 lives without: there its scripts keep the state that they have, and `kiran_wasm_available` is 0.

## Summary

`dist/kavach.cyr` doesn't compile with `--win`, as most of it is about namespaces, seccomp and landlock. The backend for modules needs none of these: `wasmtime` is the boundary itself, and there is one for Windows. What is missing is a bundle with the policy, the config, `backend_wasm.cyr`, and a way to start a process with its input and two outputs caught, a limit for the time, and nothing inherited.

## What would do

A profile of its own, `[lib.wasm]`, that compiles for Linux and Windows. It would be good for Linux as well: a program that only runs modules takes in 716 kB of source and, by `sandhi`, all of TLS.

## Resolution (3.14.11)

A profile of its own, as asked: `[lib.wasm]`, `dist/kavach-wasm.cyr`, for Linux and Windows, without sigil, `sandhi` or TLS
([ADR-015](../../../adr/015-the-wasm-profile-and-windows.md), [guide](../../../guides/wasm-modules.md)).

- On Linux it is the code of `dist/kavach.cyr`, with all it guarantees.
- On Windows `src/win_capture.cyr` starts the program: its input and both outputs caught, a deadline that ends it with all it
  started, three handles and `SystemRoot` as all it inherits, and the file that was named held against any change.
- **There wasmtime is the whole boundary**, and a policy that asks for seccomp or landlock is refused. That includes the default of
  `config_new()`: name `policy_minimal()`.
- Nothing is looked for on Windows: `wasm_binary_set` names the program.

⚠ **Not tried: a real `wasmtime.exe`, and a real Windows.** `tests/wasm_profile.tcyr` runs under wine 11.23 with the test program
standing in for wasmtime: it echoes, waits too long, says too much, fails, and looks for what it may have inherited. What that
leaves open is whether wasmtime starts with `SystemRoot` as its whole environment, and whether `-W`, `-C cache=n` and `--dir` are read
there as on Linux. CI runs the same suite on `windows-2025`, not blocking until it has been seen to pass.
