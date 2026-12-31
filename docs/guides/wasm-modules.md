# Running WASM modules, on Linux and Windows

For a program that runs modules and needs nothing else of kavach: a game with scripts, a tool host. It covers the
`[lib.wasm]` bundle, a wasmtime of the program's own, memory for a program that never stops, and what holds a module on each
system. Since v3.14.11.

## The bundle

`dist/kavach-wasm.cyr` has the policy, the config, the sandbox and `wasm_exec`. It needs no sigil and no TLS. It compiles for
Linux (x86-64, aarch64) and Windows (x86-64):

```toml
[deps.kavach]
git     = "https://github.com/MacCracken/kavach.git"
tag     = "3.14.11"
modules = ["dist/kavach-wasm.cyr"]
```

It has no `sandbox_exec`, so nothing scans what a module says: no gate, no audit chain, no attestation. A program that needs
those takes `dist/kavach.cyr`, on Linux. There `sandbox_exec` runs a WASM sandbox too, and all below holds as well.

## A wasmtime of the program's own

kavach runs the `wasmtime` program. Without a name for it, it takes the first there is of `/usr/local/bin/wasmtime`,
`/usr/bin/wasmtime` and `$HOME/.cargo/bin/wasmtime`, on Linux, and does not look in PATH
([ADR-014](../adr/014-the-wasmtime-a-program-names.md) says why). On Windows it looks nowhere.

```cyrius
include "lib/kavach-wasm.cyr"

# Once, before the first run. The path is absolute: a program that keeps wasmtime in its own
# folder puts the two together itself.
if (wasm_binary_set("/opt/mygame/wasmtime") != 0) {
    # Not there, not a program, or not an absolute path. There is no wasmtime now, and the
    # system's does not take its place: wasm_health(0) is 0, and every run says so.
}
```

What was checked is what runs, even when an update puts another file there: that takes effect at the program's next start.

## A run

```cyrius
fn run_module(al, path, input, n) {
    var rights = policy_minimal_a(al);
    SandboxPolicy_set_memory_limit_mb(rights, 16);
    var c = config_new_a(al);
    config_backend(c, KavachBackend.WASM);
    config_policy(c, rights);
    config_timeout_ms(c, 2000);              # by the clock, from the start of the process
    config_fuel(c, 100000000);               # and by instructions
    config_stdin(c, input, n);
    var box = sandbox_create(c);
    if (box == 0) { return 0; }
    var r = wasm_exec(box, path);
    if (exec_result_is_diagnostic(r) == 1) {
        # kavach's own words, in ExecResult_stderr(r): it did not run.
    }
    # ExecResult_exit_code(r): 0, wasmtime's or the module's own, or 137 at the deadline
    # ExecResult_timed_out(r), ExecResult_stdout(r) with exec_result_stdout_len(r), ExecResult_stderr(r)
    sandbox_destroy(box);
    return r;
}
```

A module reaches no file, no network and no environment unless the config gives it something: `config_workdir` names a
folder it may read and write, and on Linux `policy_landlock_add` names several, read-only ones among them. stdout is kept up to
1 MiB and stderr up to 64 KiB.

## Memory

`al` above is one of cyrius's Allocators. A run takes all it needs from there, its result included, and the caller resets it:

```cyrius
var al = arena_allocator_growable(4096);     # once, one for each thread that runs modules
...
var r = run_module(al, "/opt/mygame/a.wasm", input, n);
...                                          # read the result, and copy what is to stay
reset_via(al);                               # and all of it is gone
```

After 1,000 such runs nothing is left on the heap. With 0 in the place of `al`, or with the functions that have no `_a`, every
run keeps some 1.5 kB of it for good. `config_allocator` says what does not come from `al`, and
[ADR-013](../adr/013-an-allocator-in-the-config.md) why kavach frees nothing itself.

## What holds a module

wasmtime holds the module on both systems: its memory, its instructions, its files, what it may call. The difference is what
is there if wasmtime itself has a fault.

- **On Linux** a policy can put more around the wasmtime process: `policy_basic()` a seccomp filter, no network and a
  landlock domain of its own, `policy_landlock_add` the files it may reach. `policy_minimal()` asks for none of it.
- **On Windows there is nothing more.** wasmtime runs with the user's own rights, and a module that gets out of it has them. kavach
  refuses a policy that asks for seccomp or landlock there, so name `policy_minimal()`; the default of `config_new()` asks for
  seccomp. What kavach does see to is that the program is the file that was named, that it inherits nothing of the caller's
  but its three streams, and that it and all it started end at the deadline, or with the caller
  ([ADR-015](../adr/015-the-wasm-profile-and-windows.md)).

wasmtime 52.0.1's `wasmtime.exe` was tried on a real Windows and held all of this. A run takes some 100 ms there, the first one
longer. A module that has used up its fuel ends with 3, where it is 134 on Linux: any exit code but 0 is a failure.
