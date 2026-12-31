# Each call of a module keeps 1.4 kB of the heap — RESOLVED (3.14.11)

**Status:** ✅ **RESOLVED in kavach 3.14.11**, 2026-12-31. See the resolution at the end.
**Placement:** unpinned.
**Discovered:** 2026-12-30, writing scripts for kiran (its phase 9.2).
**Severity:** Low. A game whose scripts are called ten times a second loses 50 MB in an hour.
**Affects:** kavach 3.14.10 (tag `3.14.10`, also `main`), on x86_64 and aarch64.
**Needed by:** nobody in particular. kiran 2.0.0 lives with it (`UPSTREAM(L60)` in `src/script_run.cyr`).

## Summary

What a call needs is taken with `alloc()`, which nobody can give back: the policy, the config, the sandbox, the arguments, what the guard finds, the capture and the result. `alloc_used()` before and after 1,000 calls of the same module that does nothing:

| Called | Stays for each call |
|---|---|
| `policy_minimal`, `config_*`, `sandbox_create`, `wasm_exec`, `sandbox_destroy` | 1,432 bytes |
| the same with `sandbox_exec` in place of `wasm_exec` | 2,752 bytes |

The block for the output, 1 MB, is given back.

## What would do

One of these:

- an allocator in the config, `config_allocator(c, a)`, from which all that belongs to a sandbox is taken, so that a caller gives it an arena,
- or `sandbox_destroy` gives back what the sandbox has taken, and there is an `exec_result_free`.

## Resolution (3.14.11)

Confirmed: 1,424 bytes for `wasm_exec` and 2,672 for `sandbox_exec` here (the module's path is part of it). The first of the two ways was
taken, **an allocator in the config**; [ADR-013](../../../adr/013-an-allocator-in-the-config.md) says why not the second. In short:
code written against `sandbox_destroy` reads the sandbox and its result afterwards, and each such read would have become a use after
free.

```cyrius
var al = arena_allocator_growable(4096);        # once, one for each thread
...
var rights = policy_minimal_a(al);
var c = config_new_a(al);                       # and config_policy(c, rights), and the rest as before
var box = sandbox_create(c);
var o = wasm_exec(box, path);
...                                             # copy what is to stay
sandbox_destroy(box);
reset_via(al);
```

`alloc_used()` before and after 1,000 calls, bytes for each call:

| | 3.14.10 | 3.14.11, no allocator | 3.14.11, as above |
|---|---|---|---|
| `wasm_exec` | 1,424 | 1,464 | **0** |
| `sandbox_exec` | 2,672 | 2,720 | **0** |

The same 0 with a filter, a landlock ruleset, findings, output that is withheld or redacted, a refused command, a missing module and an
audit chain, on the WASM and the process backend. Tests: `test_a_run_gives_back_its_memory`, `test_what_a_refusal_costs`
(tests/wasm_profile.tcyr) and `test_execs_give_back_their_memory` (tests/kavach.tcyr).

⚠ Make the arena once and reset it. cyrius's `arena_free` keeps an arena's header and its Allocator, 96 bytes, so one made for each
call would still leave those. `alloc_push` was no way out for kiran: it refuses once a thread has started.
