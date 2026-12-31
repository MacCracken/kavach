# A `wasmtime` that stays, or modules that stay compiled: each call takes 6 ms, or 20 to 30 on a busy machine

**Status:** open. A decision for the maintainer: measured and thought through on 2026-12-31 (3.14.11), with a recommendation
below. Nothing of it is built.
**Placement:** unpinned. A new feature, so it is a decision.
**Discovered:** 2026-12-28, planning scripts in kiran (its probe P6, `docs/development/probes.md`).
**Severity:** Medium for games. kiran 2.0.0 lives with it.
**Affects:** kavach 3.14.10 (tag `3.14.10`, also `main`), with wasmtime 52, on x86_64 and aarch64.
**Needed by:** kiran after 2.0.0.

## Summary

Each script is a `wasmtime` process of its own, which reads and compiles its module first. That took 20 to 30 ms on 2026-12-28, with other work on the machine, and 5.6 to 5.8 ms on 2026-12-30 on a quiet one, for a module of a few lines; four side by side take 1.7 ms each. A frame of a game at 60 a second has 16.7 ms for everything. 1.1.0 had wasmtime inside the program and called a compiled module in microseconds. So scripts that run every frame have to run beside the game, one or two frames late.

## What would do

One of these:

- a process that stays and is given one call after the other, with the same limits for each,
- or `wasmtime compile` once, and `--allow-precompiled` from then on, if the sandbox can vouch for the file in between.

The time limit counts from the start of the process now, so a limit of 16 ms stops every script before it begins. For a process that stays it would count from the call.

## Measured (2026-12-31)

wasmtime 52.0.1 on x86-64, run as kavach runs it (an empty environment, `-W max-memory-size`, `fuel` and
`trap-on-grow-failure`). Whole processes, in ms, the fastest and the median of 60, on a machine with a load of 24 to 32 on 16 cores,
so the fastest is what the thing costs and the median what a busy machine makes of it. Each function of the modules is a few dozen
arithmetic instructions.

| | 1 empty function, 41 bytes | 100 functions, 25 kB | 2,000 functions, 1.2 MB |
|---|---|---|---|
| `/bin/true` | 0.8 / 1.4 | | |
| `wasmtime --version`, which runs nothing | 3.6 / 4.8 | | |
| compiled afresh (`-C cache=n`) | 11.7 / 20.9 | 24.3 / 36.5 | 164 / 199 |
| **from wasmtime's own cache** | 6.5 / 11.3 | 8.1 / 13.0 | 19.0 / 26.5 |
| **`--allow-precompiled`** | 6.5 / 12.0 | 6.6 / 11.8 | 7.2 / 12.1 |
| the same out of a sealed memfd | 7.9 / 13.5 | 6.0 / 12.2 | 8.1 / 12.9 |
| `wasmtime compile`, once | 7.5 / 14.0 | 19.1 / 32.1 | 168 / 197 |
| **one exchange with a module that stays** | 0.019 / 0.053 | | |

**The summary above is wrong in one point: a script is not compiled for each call.** wasmtime keeps what it has compiled in
`~/.cache/wasmtime`, and does so under kavach as well, though the environment is empty: it asks the system for the user's home. The 5.6 ms
of 2026-12-30 were a cache hit. Only a policy with landlock rules runs without the cache, and since 3.14.11 every run on Windows.

So what `--allow-precompiled` saves for each call is:

| | small script | 25 kB | 1.2 MB |
|---|---|---|---|
| against a run that finds its module in the cache, as kiran's do | nothing | 1.5 ms | 12 ms |
| against one that has no cache: landlock rules, or Windows | 5 ms | 18 ms | 157 ms |

Six ms are left whatever is done to the module: 3.5 for the process, and the rest for an engine, an instance and the end. **No way of
keeping a module compiled brings a script into a frame.** A process that stays does, by a factor of a hundred and more.

## What the sandbox would have to vouch for

A `.cwasm` is native code. wasmtime checks that it was made for this version and these options, and not by whom; its help says that
the option is not safe for anything but what `wasmtime compile` has written. Tried: the machine code in such a file overwritten with
twelve bytes that make a system call. `wasmtime run --allow-precompiled` ran them, outside every rule WASI has. So whoever can write to
the file between the compilation and the run is out of the sandbox, on Windows with nothing further around him.

A file on disk would need all of these, for as long as it exists: a folder that only kavach's user can write to, checked at each use; a
key made of the module's own bytes, wasmtime's version and every option that shapes the code (fuel does: a file compiled without it is
refused with it); a signature over it all, whose key an attacker with that user's rights could read; and no moment between the
check and the use.

**The same holds for wasmtime's cache today.** It is the same native code in a folder of the user's, and is not checked either: an
entry overwritten in the same way ran as well. It is in `SECURITY.md` since 3.14.11.

**A file that is on no disk needs none of it.** `wasmtime compile -o /proc/self/fd/N` writes into a memfd of kavach's. Sealed
(`F_SEAL_WRITE` and the other three), nobody can change it, kavach included, and `wasmtime run --allow-precompiled -- /proc/self/fd/N` runs
it. Both were tried and work. kavach then vouches for what it has seen written, by the wasmtime it has pinned, out of a module it
has read, and it is gone with the process. It costs one compilation for each module and start of the program. On Windows there is no
memfd; a file held open with no sharing for writing, as `kv_win_pin_program` holds wasmtime, comes close, and leaves a file behind if
the program crashes.

## Recommendation

1. **For scripts that run every frame: a module that stays, and not a compiled one.** A module written as a loop reads a question from
   its stdin and writes the answer; wasmtime runs once. An exchange took 19 to 53 µs here. kavach has the shape of it in
   `persistent_spawn`, which knows neither WASM nor a policy. What has to be decided, because it is no longer what a call is now:
   - the module keeps its memory between two calls, so one call can prepare the next. For a game's own scripts that is a
     feature. For modules of strangers it is not, and they keep the process for each call;
   - fuel is given once for the life of the process, as wasmtime's command line has no way to refill it. A limit by instructions for
     each call would be lost, and with it that a script stops at the same place on every machine. The limit by the clock
     would count from the question, as asked above, and would end the process: the next call pays the 6 ms;
   - one process for each entity's script, or one for each module, and how many.
2. **Then, if at all, the sealed memfd**, as a trade against the cache and not for speed: `-C cache=n` on every run, one compilation
   for each module and start, and no native code from a folder that kavach does not vouch for. It is as fast as the cache for small
   modules, faster for large ones, and gives a policy with landlock rules the 5 to 157 ms it pays today.
3. **`--allow-precompiled` with a file on disk should not be built.** It saves a small script nothing, and everything it would need to be
   safe is something the memfd has for free.

Not looked into: a program of kavach's own around wasmtime as a library, which could refill fuel and make a fresh instance for each call
within one process. It would do both, and would make kavach the host of the engine again, which the
Rust line was and the port to Cyrius gave up (`src/backend_wasm.cyr`, its header).
