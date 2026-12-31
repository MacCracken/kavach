# ADR-013 — An allocator in the config, so that a run leaves nothing on the heap

**Status**: Accepted
**Date**: 2026-12-31
**Version**: v3.14.11

## Context

What a run needs came from `alloc`, cyrius's bump heap, which gives no single block back. kiran measured it
([issue](../development/issues/archived/2026-12-30-memory-that-stays-for-each-call.md)): a module that does nothing left
1,424 bytes for each `wasm_exec` and 2,672 for each `sandbox_exec`, so a game whose scripts are called ten times a second loses
50 MB in an hour. 3.14.7 had taken the 1 MiB capture buffer out of it, and the policy, the config, the sandbox, the argv, what
the guard and the gate find, the capture and the result stayed.

cyrius has an answer for a program with one thread, `alloc_push`, which sends every `alloc` to an arena for a while. Once a
thread has been started it refuses, because the scope is one word for the whole process. kiran runs its scripts on threads.

The issue named two ways: an allocator in the config, or `sandbox_destroy` giving back what the sandbox took, with an
`exec_result_free` beside it.

## Decision

**An allocator in the config** (`config_allocator`, `config_new_a`), one of cyrius's own Allocators, from which a sandbox of that
config and its runs take what they need. The caller resets it. The functions a run goes through carry it as their first
argument and end in `_a`, as the stdlib's own do (`policy_new_a`, `check_command_a`, `gate_apply_a`, …); each function without
the `_a` keeps its signature and passes 0, the heap.

- **Not a `free`, because of who reads a destroyed sandbox.** `sandbox_destroy` is a change of state today, and code written
  against it reads the sandbox, its last scan and the result afterwards, kavach's own suite included. Giving the memory back
  there turns each of those reads into a use after free that nothing announces. An allocator is only ever the caller's own
  choice, and its reset is a line in the caller's code.
- **Not a free for each block either.** A result with findings is many blocks, made in six modules. One arena is one
  reset, and there is no list of owners to get wrong.
- **Not a current allocator held for each thread**, which would have needed no new functions. It would be state that a reader
  of the code does not see, kavach would have to switch it off between `fork` and `execve`, and a thread some other runtime
  made has no such storage in cyrius.
- **A refused block comes from the heap** (`kv_alloc_a`). An arena of a fixed size answers 0 once it is full. An argv element
  that was dropped for it could be the guest's memory limit. So an allocator that is too small costs memory and never a limit.
- **The parent alone uses it.** A child after `fork` has a copy of the allocator and of its lock, which a thread the child does not
  have may hold. What runs there stays with `alloc`, whose lock `kv_fork` holds across the fork.
- **Nothing process-wide points into it.** `sandbox_exec_last_scan_result` and `_last_assessment` read 0 after such a run. The
  sandbox's own (`sandbox_last_scan_result`) are there until the reset.

It covers the WASM, process and noop backends, the gate, the threat assessment, the attestation nonce and an audit record's
strings. The others still build their argv, spec and bundle on the heap, and only their captures and results come from the
allocator: they start a container, an enclave or a VM for each run, and none of their consumers has asked.

## Consequences

- A caller who resets an arena after each run has nothing left on the heap: 0 bytes after 1,000 runs, for `wasm_exec` and for
  `sandbox_exec`, with a filter, a landlock ruleset, findings and an audit chain as well (`test_execs_give_back_their_memory`,
  `test_a_run_gives_back_its_memory`).
- A caller who names none is where it was, but for the fields that carry the allocator: 1,464 and 2,720 bytes, from 1,424 and
  2,672.
- What a run takes in the parent has to come through `kv_alloc_a` or a function's `_a` form from now on; an `alloc` there is a leak for a
  caller who named an allocator. `test_execs_give_back_their_memory` counts it.
- `arena_free` leaves an arena's 56-byte header and the 40-byte Allocator on the heap (cyrius, by design). So one arena for each
  thread, reset for each run, and not one made for each run.
- An Allocator that has to be given each block, as `fl_allocator()`, never gets one back.
- `SANDBOX_CONFIG_SIZE` 184, `SANDBOX_POLICY_SIZE` 184, `SCAN_RESULT_SIZE` 32 and `CONFINE_CAPTURE_SIZE` 176, each appended, so no
  field moves.
