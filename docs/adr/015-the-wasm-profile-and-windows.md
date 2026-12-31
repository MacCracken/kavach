# ADR-015 — The `[lib.wasm]` profile, and what holds a module on Windows

**Status**: Accepted
**Date**: 2026-12-31
**Version**: v3.14.11

## Context

kavach was for Linux, with an agnos build that refuses. kiran runs a game's scripts as WASM modules through it, and on Windows had
none ([issue](../development/issues/archived/2026-12-30-modules-on-windows.md)). Most of kavach is Linux by nature: namespaces,
seccomp, landlock, `pivot_root`. The WASM backend is not: wasmtime is itself the boundary for the guest, and exists for Windows.
What was missing is a way to start it there, and a bundle that compiles. The same bundle is of use on Linux, where a program that
only runs modules took in all of `dist/kavach.cyr`, 740 kB of source, and, through `sandhi`, TLS.

## Decision

**A profile of its own, `[lib.wasm]`, generated as `dist/kavach-wasm.cyr`** for Linux (x86-64, aarch64) and Windows (x86-64). It has
the policy, the config, the sandbox, the runtime guard, `wasm_exec`, and what those stand on: 13 modules, 344 kB, no sigil and no
TLS. It has no other backend, no `sandbox_exec`, and so no gate, no audit and no attestation.

**On Linux it is the same code** as in `dist/kavach.cyr`: the pinned exec, landlock on wasmtime, the exec filter, the capability
bound, the landlock domain. Source that is Linux's alone is under `#ifdef CYRIUS_TARGET_LINUX` now, where it was "not agnos".
The three programs built before and after that change alone were byte for byte the same.

**On Windows wasmtime is the whole boundary, and kavach says so.** A fault in wasmtime is a way out of the sandbox there, onto the
user's files and network, with the user's rights. On Linux the same fault is met by whatever the policy put around it.

| | Linux | Windows |
|---|---|---|
| the guest's files, memory, fuel, tables | wasmtime | wasmtime |
| wasmtime's own files | landlock, when the policy names rules | nothing |
| wasmtime's own system calls | the exec filter, under seccomp | nothing |
| capabilities, NO_NEW_PRIVS, a domain of its own | under any policy asking for confinement | nothing |
| what it inherits | its stdio, no environment | its stdio, `SystemRoot` |
| the program that runs | the pinned file | the pinned file |
| it outlives a deadline, or kavach | no | no, nor does anything it started |

**A policy that asks for more is refused there**, not run with less: seccomp, a landlock rule, a scope, a TCP port. That is the
rule `sandbox_spawn` has kept since 3.9.0. `config_new()`'s default policy asks for seccomp, so on Windows a program names one
that does not, `policy_minimal()`, and that line in its source is where it accepts the difference.

**How a program is started** (`src/win_capture.cyr`):

- It inherits by an explicit list (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). Windows otherwise hands a child every handle that happens
  to be inheritable at that moment, another thread's pipes among them.
- Its environment is `SystemRoot` alone, asked of the system. Windows needs it to load a program; nothing of kavach's is passed.
- It is in a job object before its first instruction, and is not run when it cannot be. The job ends it with all it started, at
  the deadline, at the end of the run, and when kavach's own process ends.
- `CREATE_NO_WINDOW`, since a game has no console and Windows would open one for each script.
- The program is held open with sharing for reading only, which is Windows' way of pinning: while it is held, nobody can write to
  it, delete it, rename it, or rename a folder it is in. The path is taken from the handle, with every link followed, so no link
  in it can be turned. There is no exec by handle to use instead.
- `-C cache=n`: wasmtime would otherwise keep compiled modules in the user's profile.
- Three threads that block on the pipes, the stdlib's own (`exec_feed`), rather than a loop: Windows has no non-blocking pipe
  to poll, and its shortest sleep is by default some 15 ms, longer than a small module takes in all.

Considered and left out: an AppContainer or a restricted token for wasmtime, which is what would put something around it as
landlock does. That is a layer of its own, with its own failure modes, and could only have been written blind here. And a limit
of one process for the job, since whether the console host Windows starts beside a console program counts was not known.

## What was tried, and what was not

Under wine 11.23, with a stand-in for wasmtime: the test program itself, started as wasmtime is, which echoes, waits, floods,
fails, tells its arguments or tries what it might have inherited (`tests/wasm_profile.tcyr`). ⚠ **No real `wasmtime.exe` was run,
and not on a real Windows.** What that leaves open: whether wasmtime starts with `SystemRoot` as its whole environment, and whether
its options are spelled there as on Linux. CI has a job on `windows-latest` that runs the same stand-in on real Windows; it does
not block until it has been seen to pass, as the native aarch64 job did not at 3.12.8.

**Later that day** (2026-12-31, after 3.14.11 was tagged) the released bundle ran wasmtime 52.0.1's own `wasmtime.exe`, under wine and
on a real Windows. It starts with that environment and takes the options as on Linux. A module got its input and was heard; an
endless one was stopped by its fuel, one that wanted 64 MB of memory with 16 allowed was refused, one that opened a file found
none, one that waited was ended at its deadline with what it had said until then, and one's own exit code came back. A run takes 75 to
130 ms there, the first one 1.8 s, against some 8 ms on Linux. One thing differs: where the fuel is used up, wasmtime ends with 3 on
Windows and with 134 on Linux. With that the CI job blocks.

## Consequences

- kiran, or any program for Windows, consumes `dist/kavach-wasm.cyr`, ships a wasmtime, names it with `wasm_binary_set`, and gives
  a policy that asks for no confinement.
- Code in the profile's modules that is Linux's alone goes under `#ifdef CYRIUS_TARGET_LINUX`, with a refusal under `#ifndef`.
  `#ifndef CYRIUS_TARGET_AGNOS` reads as anywhere but agnos, and hands Windows the Linux body.
- `scripts/check-bundles.py` builds this bundle for Windows as well, and `scripts/check-symbols.py` reads its names a second time
  as Windows sees them.
- The exit code is Windows' own, all 32 bits, and 137 at the deadline as on Linux.
- Needs Windows 8 or later: before that a process in a job could not be put in another.
