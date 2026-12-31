# A program can't say where its `wasmtime` is — RESOLVED (3.14.11)

**Status:** ✅ **RESOLVED in kavach 3.14.11**, 2026-12-31. See the resolution at the end.
**Placement:** unpinned. A new function, so it is a decision.
**Discovered:** 2026-12-30, writing scripts for kiran (its phase 9.2).
**Severity:** Medium for programs that are given to others, such as games.
**Affects:** kavach 3.14.10 (tag `3.14.10`, also `main`).
**Needed by:** the first game with scripts that is given to players.

## Summary

`_wasm_binary_path` in `src/backend.cyr` looks in `/usr/local/bin`, `/usr/bin` and `$HOME/.cargo/bin`, and nowhere else: not in `PATH`, although the comment and the error say so, and not beside the program. Whoever plays a game would have to install `wasmtime` first. And with whatever version is there, scripts behave as that one does.

## What would do

- `wasm_binary_set(path)`: this program and no other, checked once. A game brings its own `wasmtime` in its folder.
- `PATH`, or a comment and an error that don't name it.

## Resolution (3.14.11)

Confirmed as filed. Both asks are met, the second by the words ([ADR-014](../../../adr/014-the-wasmtime-a-program-names.md)).

- **`wasm_binary_set(path)`** names the one wasmtime that modules run on. The path is absolute; the file is opened and checked once
  (a regular file with an execute bit, or on Windows one that begins as a program does) and stays open, and each run execs that
  file. A name that is refused returns -1 and leaves none, not the system's. 0 takes it back.
- **PATH is not looked at**, and the comment and the error no longer say so. Whoever starts a program sets its PATH, and on this
  backend the file that is found is the boundary itself. A program that wants what PATH names can look there and say so.
- `$HOME/.cargo/bin` is still looked in, where HOME is absolute.

Tests: `test_a_wasmtime_is_named` and `test_what_was_checked_is_what_runs` (tests/wasm_profile.tcyr), among them a swap of the file, a
deleted one and a descriptor that has become another file; `test_a_program_names_its_wasmtime` (tests/kavach.tcyr), with the real one.

A game calls it once with the whole path of the wasmtime in its folder, before its first script. The version is not checked.
