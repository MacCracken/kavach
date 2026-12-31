# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **CI: the `windows-native` job blocks.** It has passed, and wasmtime 52.0.1's own `wasmtime.exe` was tried with the released
  bundle on a real Windows: input, fuel, memory, files, the deadline and exit codes ([ADR-015](docs/adr/015-the-wasm-profile-and-windows.md)).

## [3.14.11] — 2026-12-31

What kiran found writing scripts for its games, in four issues of 2026-12-30, of which three are repaired. A program can name the one
`wasmtime` its modules run on. A run takes its memory from an allocator the config names, so nothing of it stays on the heap. And a
bundle of its own, `dist/kavach-wasm.cyr`, runs modules on Windows as well. The fourth, modules that stay compiled, is a decision for
the maintainer; its [issue](docs/development/issues/2026-12-30-modules-that-stay-compiled.md) has the measurements and a
recommendation, and stays open. **2491** assertions on x86-64, from
2445, **1982** on aarch64 under qemu, from 1941, and the profile's own suite: **113** on Linux and **139** under wine.

### ⚠ Behaviour changes

- **A relative HOME no longer finds a wasmtime.** `$HOME/.cargo/bin/wasmtime` is looked for only where HOME is absolute. A relative
  one gave a relative path, which is not pinned and is exec'd by what the working directory holds.
- **The WASM backend's error for a missing wasmtime reads differently.** It said "wasmtime not found in PATH", and nothing looks in
  PATH. It names the three places that are looked at, and `wasm_binary_set`.
- **`file_write_secure_modal` refuses on Windows**, where there is no mode to set. kavach did not build there before.

A config that names no allocator and a program that names no wasmtime run as they did.

### Added

- **`wasm_binary_set(path)`**: the wasmtime that modules run on, this one and no other
  ([issue](docs/development/issues/archived/2026-12-30-a-wasmtime-of-the-programs-own.md),
  [ADR-014](docs/adr/014-the-wasmtime-a-program-names.md)). The path is absolute, and the file is checked once and kept open. Each
  run execs that file, so one put at the path later does not run, nor does one that has got its descriptor or its inode's number:
  the time that the file was made is compared as well. A name that is refused (-1) leaves no wasmtime, and not the system's in its
  place. 0 takes the name back.
- **`config_allocator(c, a)`, `config_new_a(a)`, `policy_new_a(a)`** and `policy_minimal_a`, `policy_basic_a`, `policy_strict_a`: a
  cyrius Allocator, such as an arena, that a sandbox and its runs take their memory from
  ([ADR-013](docs/adr/013-an-allocator-in-the-config.md)). The WASM, process and noop backends, the gate, the threat assessment and an
  audit record all use it, through forms of their functions that end in `_a` (`check_command_a`, `gate_apply_a`, `classify_threat_a`,
  `audit_chain_record_a`, `confine_capture_new_a`, …). A block it refuses comes from the heap, so a small arena never costs a
  payload one of its limits.
- **The `[lib.wasm]` profile, `dist/kavach-wasm.cyr`**: the policy, the config, the sandbox and `wasm_exec`, for Linux and Windows
  ([issue](docs/development/issues/archived/2026-12-30-modules-on-windows.md),
  [ADR-015](docs/adr/015-the-wasm-profile-and-windows.md)). 343,625 bytes of source against 740,138 for `dist/kavach.cyr`, 15 stdlib leaves,
  and no sigil, `sandhi` or TLS.
  - **On Linux** it is the same code as before: the pin, landlock and the filter on wasmtime, the capability bound.
  - **On Windows wasmtime is the whole boundary.** A policy that asks for seccomp or landlock is refused, which the default of
    `config_new()` does: name `policy_minimal()`. `src/win_capture.cyr` starts the program in a job object that ends it and all it
    started, at the deadline or with kavach; hands it three pipe ends by an explicit list and `SystemRoot`, and nothing else; and
    keeps the named file open so that nobody can replace it.
  - ⚠ **Run under wine, with a stand-in for wasmtime. No real `wasmtime.exe` was tried, and no real Windows.** CI has a
    `windows-native` job for the stand-in, informational until it has been seen to pass.
- `ConfineCapture_pin`: a caller of `confine_capture_run` can hand it a pinned binary.

### Fixed

- **A run left its memory on the heap for good** ([issue](docs/development/issues/archived/2026-12-30-memory-that-stays-for-each-call.md)).
  `alloc_used()` over 1,000 calls of a module that does nothing, with wasmtime 52.0.1, bytes for each call:

  | | 3.14.10 | 3.14.11, no allocator | 3.14.11, an arena reset after each |
  |---|---|---|---|
  | `wasm_exec`, `policy_minimal()` | 1,424 | 1,464 | **0** |
  | `sandbox_exec`, `policy_minimal()` | 2,672 | 2,720 | **0** |
  | `wasm_exec`, `policy_basic()` | 1,936 | 1,984 | **0** |
  | `sandbox_exec`, `policy_basic()` | 3,184 | 3,240 | **0** |

  The 40 to 56 bytes more without one are the fields that carry it.
- `getenv("HOME")` was asked, and its answer copied onto the heap, on every look for a wasmtime that is not in `/usr`. Once now.
- `cgroup_supported` took 512 bytes of the heap for each run with a limit, and reads into the stack now.

### Changed

- Code that is Linux's alone is under `#ifdef CYRIUS_TARGET_LINUX` where it was under `#ifndef CYRIUS_TARGET_AGNOS`, in `util`,
  `security`, `confine` and `backend_wasm`. Built from that change alone, `src/main.cyr` was byte for byte the same for x86-64,
  aarch64 and agnos.
- `SANDBOX_CONFIG_SIZE` 184, from 176, `SANDBOX_POLICY_SIZE` 184, from 176, `SCAN_RESULT_SIZE` 32, from 24, and
  `CONFINE_CAPTURE_SIZE` 176, from 160. Each is appended to, so no field moves.
- `sandbox_exec_last_scan_result` and `sandbox_exec_last_assessment` read 0 after an exec whose config names an allocator. The
  sandbox's own, `sandbox_last_scan_result` and `sandbox_last_assessment`, are there until its reset.
- `src/util.cyr` includes `lib/process.cyr`: once the confine modules compiled for Windows, distlib left the leaf out of
  `dist/kavach-confine.deps` (CLAUDE.md, hazard 5). `check-bundles.py` caught it.
- `scripts/check-bundles.py` builds `dist/kavach-wasm.cyr` for Windows too, and `scripts/check-symbols.py` reads that profile's
  names a second time as Windows sees them.

### Documentation

- ADR-013, ADR-014 and ADR-015, and a guide, [Running WASM modules](docs/guides/wasm-modules.md).
- **`SECURITY.md` says what holds a module on Windows**, and that a wasmtime with no landlock rule on it runs native code out of
  its own cache, `~/.cache/wasmtime`. Measured: a file changed there made its own system call in place of the module. It is not
  new, and is a decision that goes with the open issue.

### Tests

- **`tests/wasm_profile.tcyr`**, a suite for the profile, with the test program itself standing in for wasmtime: it is run and
  heard, 700,000 bytes each way, too much said on either stream, the deadline, the arguments, what it inherits, the name and what
  it holds, 1,000 runs that leave nothing, four threads. 113 assertions on Linux,
  139 under wine 11.23 (one group of them only in a UTF-8 locale, as wine makes no file with another name in the C locale). It skips
  itself under qemu-user, which cannot start an aarch64 program from one; CI's native aarch64 job runs it. Behind a script that starts
  qemu again, 107 of its assertions passed on aarch64 and two failed, both on the name of the program, which is then the script's.
- **`test_a_program_names_its_wasmtime`** and **`test_execs_give_back_their_memory`** in the main suite: `sandbox_exec` with findings,
  a withheld output, a refused command, a filter, landlock rules, a port and an audit chain, each leaving 0 bytes.
- `test_config_stdin` asserts the config's new size: 184, where it had 176.
- **Mutants.** 29 changes to the new code, one at a time: 16 to the Linux side and the allocator, 13 to `src/win_capture.cyr` and the
  refusals. 28 fail a test or hang the suite; three of those were missed at first, and the tests were tightened until they were not.
  One is still missed: what a program wrote last is read from the pipes after its end, and without that step nothing was lost here,
  since the threads had always read it by then.
- The arena in the memory tests hands out blocks filled with 0xAA once, and refuses every block once.

### Benchmarks

3.14.10 as it shipped against this release, both built with cyrius 6.7.24: ten interleaved runs a side, pinned to one CPU of a busy
machine (load 23 to 29 on 16 cores). The ranges of all 33 rows overlap, which reads as no measured change. The fastest of each:

| | 3.14.10 | 3.14.11 |
|---|---|---|
| `process_exec_echo` | 3.87 ms | 3.78 ms |
| `process_exec_echo_arena`, new | | 3.66 ms |
| `process_exec_confined` | 4.01 ms | 4.32 ms |
| `process_exec_large_output` | 137.9 ms | 137.9 ms |
| `gate_clean_output` | 125 µs | 129 µs |
| `sandbox_full_lifecycle` | 7.76 µs | 8.49 µs |
| `config_builder_full` | 182 ns | 199 ns |
| `cgroup_wrap_argv` | 415 ns | 501 ns |

`benches/bench-history.csv` has all 34 benches as `3.14.11`, one run at a load of 17.

### Verified

`tests/kavach.tcyr` on x86-64 and on aarch64 under qemu 11.1.4, `tests/wasm_profile.tcyr` on x86-64 and under wine,
`tests/samay_integration.tcyr` (12 of 12; it includes `src/util.cyr` and `src/security.cyr` now, which a policy needs), the fuzzer,
`cyrius fmt --check` on every source and test file, `cyrius lint` with 0 warnings on `src/`, `cyrius vet`, `cyrius deps --locked`,
`cyrius distlib --all`, both scripts, builds for `--aarch64` and `--agnos`, and CI's security scan and documentation checks run
locally. A project with only `dist/kavach-wasm.cyr` and its sidecar's stdlib ran a module on wasmtime 52.0.1, and builds for Windows
and aarch64.

Not run: CI itself, its new Windows job among it; the suite as root; a real Windows and a real `wasmtime.exe`. Under wine 11.23 the
prefix stuck three times, each after hundreds of processes or more: every new one, wine's own `cmd` too, waited for wine's font mutex.
`wineserver -k` cured it, and the runs meanwhile ended at their deadline.

## [3.14.10] — 2026-12-24

kavach moves to cyrius 6.7.24, whose stdlib carries sigil 3.14.9. That sigil reads Intel's TDX quote layout and quote v5, so
kavach's workaround goes and a TD 1.5's quote is verified by both TCBs it names, which closes the last open issue. The
tables kavach builds once and keeps are in static storage, so they outlive a caller's allocation scope. And a payload started
while another thread allocates no longer hangs before it runs. **2445** assertions on x86-64, from 2241, and **1941** on aarch64
under qemu, from 1737.

### ⚠ Behaviour changes

- **A TDX quote of format v5 is verified**, with a TD 1.0, TD 1.5 or extended TD 1.5 report. It was refused as not parsing. A
  TD 1.5 report names two TCBs, the one the TD was launched under and the one the platform runs now
  (TEE_TCB_SVN2), and `policy_attest_accept_tcb`'s statuses are asked of both. `details` names both
  ("…; now TCB UpToDate, TDX module UpToDate"). `AttestationResult_tcb_status` stays the platform's at launch.
- **A TD bound to a service TD is refused** ("the TD is bound to a service TD"): its MRSERVICETD is not zero, and a policy has no
  field to name one. Only a TD 1.5 report says so.
- **sigil's verifiers ask more of a quote** (its 3.14.1): the Quoting Enclave must be Intel's by vendor id and MRSIGNER, whatever
  the collateral says, and a TDX quote without Intel's type-6 wrapper does not parse. No TD produces the flat layout, but sigil
  3.13.15 and so kavach read it. A test fixture made for an earlier release needs both; `tests/attest_vectors.cyr` and
  `scripts/gen-collateral-vectors.py` have them.
- **`kavach_lock_cell(cell)` returns the cell itself**, which is the mutex. Through 3.14.9 it returned a mutex on the heap and kept
  its address in the cell. A caller that locks what it returns is unaffected.
- **`AUDIT_CHAIN_SIZE` is 120**, from 48: a chain holds its own copy of its head. `AuditChain_last_hmac` points at that copy, which
  the next record writes over; an entry's `prev_hmac` is the entry's own.

### Fixed

- **What kavach builds once and keeps died with a caller's allocation scope.** Since cyrius 6.7.19 a program may send every
  `alloc` to an allocator of its own (`alloc_push`) and reset that allocator afterwards, and `alloc_reset` has always taken the
  heap back. A table first asked for in such a scope then pointed at memory holding something else. 3.14.9's sources, built with
  6.7.24: first use inside a scope, the scope popped, its arena reset and written over, second use:

  | Kept on the heap | Bytes | Second use |
  |---|---|---|
  | the seccomp deny list and its names | 816 | crash |
  | the seccomp allow list | 408 | crash |
  | the capability names | 920 | crash |
  | the syscall name map | 5,824 | crash |
  | the code scanner's patterns and automaton | 1,775,592 | crash |
  | the quote verifier's scratch, and its collateral's | 131,144 + 65,648 | crash, each |
  | the OCI path lists' JSON | 1,280 | a 7,200-byte string of the arena's new bytes, from 268 |
  | the gate's default policy | 40 | a size limit of whatever was written there |
  | a lock made on first use | 8 | waits for ever |
  | the copy of the container image's name (`sy_agnos_set_image`) | the name's | the arena's new bytes |
  | the copy of the next quote's nonce (`sandbox_exec_set_attest_nonce`) | up to 64 | the arena's new bytes |

  The tables, the JSON, the automaton, the default policy and the next quote's nonce are static arrays now, and each lock is its
  own cell. The audit chain's head had the same fault, in a different place: the chain kept the last entry's string, so a record
  made in a scope left the next one linked to whatever stood there.
- **A quote's scratch is taken for the quote and given back after it**, from the stdlib's freelist (`fl_alloc`), which no scope and
  no reset takes back. A quote costs a scope, or the heap, its result with the strings made for it, and 80 bytes more, which
  stay as the result does: the 40-byte records of two allocators, the quote's and its collateral check's. That is 736 bytes for the
  tests' TDX quote and 440 for their SGX one, and a scope of 1 KiB verifies either. 3.14.9's sources, built with 6.7.24, take 656 and
  360, after a first quote that also makes the scratch. Once a program has started a thread cyrius opens no scope: the 128 KiB arena
  then comes from the heap, once, and each quote takes the last one's. The arena's 56-byte header is a new one each time, so a quote
  costs 792 and 496 bytes there, where 3.14.9's sources still take 656 and 360. Inside sixteen nested scopes, cyrius's limit, the
  arena comes from the innermost, which needs room for it.
- **A nonce given to `sandbox_exec_set_attest_nonce` has one place, and a name given to `sy_agnos_set_image` is kept once.** Each
  call left another copy on the heap. The nonce waits in static storage for the exec that takes it, which holds it in 64 bytes
  allocated with the rest of that exec. A name is kept in the freelist once, however often it is set, and the one
  `sy_agnos_set_image` returns stays good. With no memory for a new name the image becomes an empty one, which docker refuses. An
  attesting exec with no memory for its nonce fails, and leaves the nonce for the next.
- **A payload could hang before it ran, where another thread was allocating.** fork copies the calling thread alone, so a thread
  inside `alloc` at that moment left the allocator's lock held in the child for good. Before it executes the payload the child
  allocates to join a cgroup, as a confined payload of a policy with a memory, CPU or process limit does, and to describe a
  confinement step that failed. It then waited on that lock until `timeout_ms` killed it (exit 137, `timed_out` 1), or for good
  with no timeout. Measured on x86-64 with two threads capturing `/bin/true`, a directory standing in for its cgroup, beside
  two threads scanning code: 4 of 1,400 captures met their 2-second deadline with the old fork, and none of 1,400 with this
  one. `kv_fork` holds the allocator's locks across the fork (`alloc_fork_prepare`, cyrius 6.7.19). This is also what failed
  `concurrent_runs_keep_their_own_results` on aarch64 under qemu, which 3.14.9 recorded without a cause.
- **The code scanner's automaton takes 888,576 bytes**, from 1.77 MB: its transitions are 32-bit, and node numbers never passed
  846. It is in the program's static data, untouched until the first scan, so cyrius's "large static data" note reads 1,485,152
  bytes for `src/main.cyr`, from 665,216.
- **sigil refused every TDX quote a real TD produces**
  ([archived issue](docs/development/issues/archived/2026-11-02-sigil-tdx-quote-type6-wrapper.md)), and kavach unwrapped the
  type-6 certification data itself from 3.14.2. `_attest_tdx_parse` is deleted. Two real v5 quotes from dcap-qvl join the test
  data. With Intel's collateral, `tdx_quote_td15ex` is affirmed, and `tdx_quote_outdated` verifies to Intel's root and is refused,
  since its platform is below every TCB level.
- **The suite failed where the runtime's filter names `open_tree_attr`.** libseccomp 2.6.0, under runc 1.5.2, does not know the
  call, so the capability holds it, and `test_oci_payload_observes_the_filter` expected the EPERM. Under runc 1.6.1 with libseccomp
  2.6.2 the filter kills the payload at the call, and two assertions failed on 3.14.9. The test takes either and says which.
- **The toolchain install in `ci.yml` and `release.yml`** downloads the installer and then runs it. In `curl … | sh` a failed download is an
  empty script, which succeeds, and the job stopped later at a missing `cyrius`.
- The test, bench and fuzz programs, and two examples, end in `SYS_EXIT` rather than the literal 60, which is another call on agnos.
  The suite's exit status is capped at 255, so 256 failures cannot read as none.

### Changed

- **`cstr_contains` goes through the stdlib's `strstr`**, which since cyrius 6.7.21 moves from one candidate to the next a word at a
  time. The naive code scan, which is 107 such searches of one text, takes a fifth of the time (below). The roadmap said the stdlib
  had nothing faster.
- **cyrius 6.7.18 → 6.7.24**, and with it bayan 1.11.7, sakshi 2.7.1, sandhi 1.14.10 and sigil 3.14.9; ai-hwaccel 2.5.6 → 2.6.0
  and samay 1.5.1 → 1.5.2, both optional. `[deps.sigil]` names 3.14.10. The build uses the snapshot's 3.14.9, which is the same
  code on kavach's targets: 3.14.10 changes Windows builds alone (CLAUDE.md, hazard 4).
- `build/kavach` with `CYRIUS_DCE=1` is 472,960 bytes on x86-64, from 2,283,544. It loads 447,720 bytes of code, from 1,198,032, and
  its zero-filled static data is no longer in the file.
- `dist/kavach.deps` names `bayan` too.

### Documentation

- **[ADR-012](docs/adr/012-user-and-agent-ids.md), proposed**: user ids and agent ids, held in userland and enforced by kavach. Nothing
  of it is built, and its open questions are the maintainer's. The roadmap gains the identity surface it describes, ahead of 3.16.
- The roadmap loses the sigil item and two recorded negatives that no longer hold (no faster search in the stdlib; read-only
  slices), and gains the five secret patterns that waited for a regex engine. ADR-004 records that its regex and async items no
  longer wait on the toolchain. `docs/guides/getting-started.md`, which still named cyrius 6.6.6, is current.

### Tests

- **`test_caches_outlive_a_scope`** (68 assertions, first of all the groups), **`test_a_quote_gives_back_its_memory`** (41),
  **`test_what_a_caller_sets_is_kept_once`** (19), **`test_shared_state_is_behind_its_lock`** (12; a second thread makes each call
  while the first holds its lock), **`test_attest_tdx_quote_v5`** (30, over eleven generated quotes), **`test_cstr_contains`** (12,
  against a search written in the test, over 1,368 texts) and **`test_a_child_forked_beside_an_allocation_runs`** (5; a thread holds
  the allocator's lock, so the fork meets it every time). `test_attest_real_intel_quotes` runs the two real v5 quotes.
- **`test_attest_verifies_on_two_threads` gives each thread a quote of its own**, an SGX one that is affirmed and a TDX one that is
  refused. Both had the same quote before, so a thread that read the other's mostly got the right answer. With the lock released
  before the verification, in the SGX function, the TDX one or both, 20 runs each, the earlier test failed 5 of the 60 runs and
  this one fails all 60. The code as it ships passes: 20 of 20 on x86-64, 10 of 10 on aarch64 under qemu.
- **Mutants.** 120 changes to the new code, one at a time: a repair undone, or a condition, a lock or a free dropped, moved or turned
  round. Each failed a test, crashed the suite or hung it. The memory fences before a table is published are not among them; no
  test here sees one go.
- `ATT_SGX_*` and `ATT_TDX_*` in `tests/attest_vectors.cyr` are sigil 3.14.9's fixtures, remade upstream in 3.14.1 with Intel's
  Quoting Enclave identity. Two assertions that sigil refuses Intel's layout are gone with the fault.
- `concurrent_runs_keep_their_own_results`, run alone 40 times on aarch64 under qemu 11.1.4 on a busy machine: 3.14.9 failed "nor its
  exit code" 11 times and hung twice, and this release failed none and hung seven times. The hang is qemu's own, between its
  mmap lock and its RCU lock when a threaded guest forks (roadmap). CI's qemu test step now stops a run after ten minutes, where
  3.14.7 to 3.14.9 took 45 to 104 seconds, and starts the suite again, twice at most. A failed assertion, a crash, a missing
  summary, or fewer than the 1,674 assertions 3.14.9 passed there fails the step at once; the last two passed it before, when
  the suite exited 0. The native aarch64 job runs the same binary with one try.

### Benchmarks

3.14.9 as it shipped, built with cyrius 6.7.18, against this release. Ten interleaved runs a side, pinned to one CPU of a busy
machine, the fastest iteration of each. The quote rows are ten more such runs, of those three benches alone:

| | 3.14.9 | 3.14.10 |
|---|---|---|
| `code_scan_large_naive` | 7.41 ms | 1.18 ms |
| `code_scan_large_ac` | 627 µs | 208 µs |
| `gate_clean_output` | 422 µs | 90.4 µs |
| `oci_spec_filtered` | 54.0 µs | 18.8 µs |
| `audit_chain_record_to_tmpfs` | 18.2 µs | 11.3 µs |
| `process_exec_large_output` | 312 ms | 136 ms |
| `attest_sgx_quote` | 183 ms | 36.3 ms |
| `attest_tdx_quote_p384` | 90.2 ms | 21.6 ms |
| `attest_tdx_quote` | 192 ms | 36.5 ms |

Most of it is the toolchain and its sigil. 3.14.9's sources built with 6.7.24 as well differ clearly from this release in two rows
only, both through `cstr_contains`: `code_scan_large_naive` is 8.58 ms there and 1.57 ms here, and `process_exec_large_output` 174 ms
and 130 ms. A quote costs the same with its scratch from the freelist: 36.4, 22.0 and 36.2 ms there, 36.9, 21.9 and 36.8 ms here, in
the table's order. `process_exec_echo` read 27% slower than 3.14.9 in the ten runs, and 16% faster in thirty runs of the exec benches
alone (3.32 ms to 2.80).

`benches/bench-history.csv` has all 33 benches as `3.14.10`. That row is one run on the same busy machine, so it does not compare with
the rows before it.

## [3.14.9] — 2026-11-08

A capture now stores how many bytes it wrote. 3.11.7 made the externalization gate measure an artifact by its true length
and scan past an embedded NUL, but no capture ever set that length, so a real payload's stdout went on being measured by
`strlen`, and a credential behind a NUL was released as PASS. Filed from mehman, whose surface capture stopped at the first
NUL. **2241** assertions on x86-64, from 2227, and **1737** on aarch64 under qemu, from 1726.

### ⚠ Behaviour changes

- **A payload's stdout is scanned and sized past its first NUL**, on every backend, because all nine capture through
  `backend_capture_finish`. Output with no NUL was scanned whole already and is unchanged.
- **Binary stdout can now be quarantined where it passed.** The gate is a text scanner, and until now it saw binary output
  only up to its first NUL. Under `ext_policy_default()`, 256 KiB of random bytes (four rounds) and a 256×256 XRGB gradient
  each read QUARANTINE, on the code scanner's `command_injection` (HIGH). A solid colour and all zeros read PASS.
  `sandbox_exec` returns 0 for those, as for any quarantined output. There is no binary path through the gate yet; see the
  roadmap.
- **That output now costs a scan.** A 256 KiB random frame through `sandbox_exec`, in mehman's capture path, took 8 ms on
  3.14.8 and 153 ms here.

### Fixed

- **A capture never stored its length** (mehman). `backend_capture_finish` set stdout with the bare setter, so `stdout_len`
  stayed -1 and `exec_result_stdout_len` fell back to `strlen`. It now stores the clamped count through
  `exec_result_set_stdout_n`. stderr already stored its own. Nothing replaces a result's stdout afterwards but the gate's
  redaction, which stores its own length too.

  `/usr/bin/printf` as the payload, against 3.14.8's `backend.cyr` with the same test:

  | | 3.14.8 | 3.14.9 |
  |---|---|---|
  | `exec_result_stdout_len` of `ABC\0DE`, under `policy_new()` and `policy_basic()` | 3 | 6 |
  | gate verdict on `ok\0AKIAIOSFODNN7EXAMPLE` | **PASS** | BLOCK |
  | gate verdict on the same with a newline for the NUL (the control) | BLOCK | BLOCK |

### Tests

- **`test_capture_records_its_length`**: 14 assertions, on real payloads down the unconfined and confined captures, with the
  control. `test_gate_scans_past_an_embedded_nul` builds its result by hand, which is how this went unseen. An emulated
  build takes the unconfined capture only, for 11.
- **Before-run and mutant.** Against 3.14.8's `backend.cyr`, six of the 14 fail. Storing the count before its clamp fails one.
- ⚠ In a default-privilege `ubuntu:26.04` container the suite fails 78 checks as root and 9 as uid 1000, on 3.14.8's tree and
  on this one, and the two lists of failures are identical. CI's runners are not that container.
- ⚠ **`concurrent_runs_keep_their_own_results` fails intermittently on aarch64 under qemu**, at "nor its exit code", and did
  before this release: run alone, 8 of 40 runs on 3.14.8 and 7 of 40 here. This release does not touch that path. See the
  roadmap.

### Benchmarks

Recorded as `3.14.9` in `benches/bench-history.csv`, 33 benches. Interleaved against the 3.14.8 tag (`scripts/bench-ab.py`,
five rounds a side, pinned to one CPU), 32 of the 33 rows' ranges overlap, which reads as no measured change. The other is
`score_backend_process_strict`, 13 ns to 14 ns, on a path this release does not touch.

| | 3.14.8 | 3.14.9 |
|---|---|---|
| `process_exec_echo` | 2.674 ms | 2.676 ms |
| `process_exec_confined` | 2.667 ms | 2.674 ms |
| `process_exec_large_output` | 119.937 ms | 120.127 ms |
| `gate_clean_output` | 341.89 µs | 341.29 µs |

### Verified

`cyrius fmt --check` clean on every source and test file, `cyrius lint` 0 warnings on `src/` (the test file's 103 are
3.14.8's), `cyrius vet`, `scripts/check-symbols.py`, `cyrius distlib --all` and `scripts/check-bundles.py` (both sidecars
unchanged), `cyrius deps --locked`, builds for `--aarch64` and `--agnos` with no new `duplicate fn`, layout or `undefined`
warning, and the CI security scan run locally. `tests/samay_integration.tcyr` passes 12 of 12, and the smoke banner reads
`kavach v3.14.9`. Consumer check: mehman's 134 assertions pass built against this tree.

## [3.14.8] — 2026-11-07

The last of the process-backend issue, and agnosai's two issues. Every confined process-path payload now has a landlock
domain of its own, so it reaches no other payload through `/proc/<pid>/root` and, from landlock ABI v6, signals nothing
outside it. A rootfs's `dev` is kavach's own, so a caller's rbind of the host's `/dev` no longer hands a root payload the
host's disks. A confined payload with no rootfs holds the twelve capabilities, as one with a rootfs has since 3.14.6, and
`sandbox_spawn` on an OCI sandbox runs `runc run`. A policy denying network has it denied with no namespace, by landlock's
TCP rights and a network filter, with a TCP port list. And two runs on two threads are two runs: through 3.14.7 a run read
another's stderr, the gate another scan's findings, and two audit records took one serial. This is the roadmap's 3.14.8,
with every open issue in `docs/development/issues/`. The maintainer's four choices are in
[ADR-011](docs/adr/011-dev-pids-and-network-on-the-process-path.md). **2227** assertions on x86-64, from 2003, and
**1726** on aarch64 under qemu, from 1649.

### ⚠ Behaviour changes

- **A confined payload denied network has no network, without a namespace**, where the kernel has landlock ABI v4 (Linux
  6.7). `policy_basic()` and `policy_strict()` set `network_enabled = 0` and confine, so their payloads with no rootfs lose
  the host's network, which they kept through 3.14.7: TCP connects and binds, UDP and every other family but AF_UNIX and
  AF_NETLINK read EACCES, and `io_uring_setup` ENOSYS. To keep it, set `network_enabled = 1`, or name the ports with
  `policy_network_allow_tcp`. `policy_new()` asks for no confinement and is unchanged. agnosai sets `network_enabled = 1`.
  Below ABI v4 nothing changes.
- **Every confined process-path payload is in a landlock domain of its own**, whatever the policy names, on
  `sandbox_exec`, `sandbox_spawn`, persistent guests and the wasmtime process. It opens no other process's
  `/proc/<pid>/root` or `environ` outside it, kavach's included (`environ` with the default capabilities: see Security), and
  from ABI v6 sends no signal outside it: a payload signalling its parent reads EPERM. Its own children share its domain.
- **A confined payload with no rootfs holds `config_capabilities`**, the twelve by default, on the same paths and on
  `confine_child_caps`, which agnosai calls. Through 3.14.7 a uid 0 payload there held every capability kavach held. A
  rootless one holds nothing either way and runs as before. A capability list is now read, and an unknown name refused, with
  no rootfs too.
- **A rootfs's `dev` is kavach's own**, as runc makes one: a tmpfs holding runc's default devices bound from the host's, a
  devpts, a tmpfs `/dev/shm` and runc's links. A caller's `/dev`, and an image's own device nodes, are no longer seen. A
  rootfs with no `dev` keeps none, and one whose `dev` is a symlink is refused with SPAWN_EXIT_DEV (113).
- **`sandbox_spawn` on an OCI sandbox runs `runc run`** in the foreground. The handle's pid is runc's, which forwards
  signals and exits with the container's status, and the payload has runc's PID namespace, `/proc`, masks and device rules.
  It is PID 1 there, so a SIGTERM it has no handler for does nothing, as under `docker stop`, and `spawned_terminate` ends it
  by its SIGKILL after the grace. stiva's `run -d` lands here. `score_spawn` scores it as OCI.
- **A payload no longer inherits another thread's capture pipes**: every capture child closes what it inherited, as the
  confined path has since 3.9.1, the unconfined capture and `kv_exec_capture` included.
- **`score_config` gives the process backend 5 for `network_enabled = 0` with no namespace**, on a confined payload where
  the kernel has landlock ABI v4, and 3 for a port list there. `policy_strict()` with no rootfs scores 66 there, where it
  scored 61.

### Added

- **`policy_network_allow_tcp(p, port, access)`**, with `KAVACH_TCP_BIND` and `KAVACH_TCP_CONNECT`, and
  `policy_network_tcp_rules(p)`: the TCP ports a payload denied network may still bind or connect to, as landlock NET_PORT
  rules. The roadmap's "landlock TCP port rules". `network_tcp_bind_len` and `network_tcp_connect_len` follow the lists, and
  `merge_policies` keeps the ports both sides allow.
- **`security_apply_landlock_domain(rules, count, scopes, net_deny, tcp_bind, tcp_connect)`** and
  **`security_net_seccomp_filter()`**: the domain, and the network rules landlock's TCP rights leave to a filter.
- **`ConfineCapture`'s results**: `total`, `exit`, `timed_out`, `err`, `err_len`, with `confine_capture_release(c)` and
  `confine_capture_stderr(c)`. **`backend_capture_result(c, …)`**, **`backend_run_start`**,
  **`backend_set_capture_stderr_of(r, c)`**: a result from the capture a backend ran.
- **`exec_result_is_diagnostic(r)`** (`ExecResult.diagnostic`), **`sandbox_last_scan_result`**, **`sandbox_last_assessment`**,
  **`sandbox_last_attestation`**, **`backend_sandbox_nonce`**, **`backend_sandbox_nonce_len`**,
  **`backend_sandbox_attach_quote`**: what an exec found, on its result and its sandbox.
- **`backend_register_spawn`**, **`backend_spawn_fn`**, **`oci_spawn`**, **`oci_spawned_bundle`**, **`spawned_process_new`**,
  and `SpawnedProcess`'s `kill_fn`, `reap_fn` and `ctx`: a backend's own detached spawn.
- **`kavach_lock_cell(cell)`**: a mutex made on first use, which `audit_chain_record` and attestation take.
- **SPAWN_EXIT_DEV (113)**, "cannot give the payload a /dev of its own in the rootfs".

### Changed

- **The backends read the capture they ran**: process, WASM, OCI, gVisor and SY-agnos. `confine_last_*`,
  `backend_set_capture_stderr`, `backend_run_capture`, `backend_run_finish`, `oci_last_exit`, `_oci_run`,
  `backend_result_is_diagnostic` and `sandbox_exec_last_*` stay, as the process's most recent, for a caller on one thread.
- **`kavach_init` builds the shared caches** (the code scanner's automaton, the seccomp and capability tables, the syscall name
  map, the OCI path lists) before a consumer starts a thread, and the syscall name map is published only when whole.
- **`oci_container_id`'s counter and the audit netlink sequence are atomic.**
- **`SANDBOX_POLICY_SIZE` 176, `SANDBOX_SIZE` 112, `EXEC_RESULT_SIZE` 64, `CONFINE_CAPTURE_SIZE` 160,
  `SPAWNED_PROCESS_SIZE` 64**, each appended so no field moves.
- **`[deps]` gains `sync`**, and `src/audit.cyr` includes `lib/atomic.cyr` and `lib/sync.cyr`, so `dist/kavach.deps` names
  them. `dist/kavach-confine.deps` is unchanged.
- **`tests/kavach.bcyr` includes `src/spawn.cyr`**: the OCI backend's spawn builds its handle there, and the bench build warned
  of three undefined functions without it.

### Fixed

- **Two runs at once read each other's stderr** (agnosai,
  [archived issue](docs/development/issues/archived/2026-11-07-agnosai-concurrent-runs-read-each-others-stderr.md)), and the
  same class beside it. Each capture now has a stderr buffer, an exit code and a deadline flag of its own,
  and each backend reads the capture it ran; the diagnostic flag is the result's, and the scan, assessment, attestation, nonce
  and quote the sandbox's. Found beside it and fixed: the code scanner's hit table was a module global; the audit chain had no
  lock; a payload inherited another thread's capture pipes, which held a capture open until that payload exited; any exec
  cleared an attesting exec's nonce mid-dispatch, and quote verification shared one arena; `oci_container_id`'s counter and
  the audit netlink sequence were a read and a write; the syscall name map was published before it was filled. The issue's
  ⚠ on `_kv_exec_keep_fd` does not hold: every site sets it in the child, after `fork`. Four threads, `/bin/ls` and `/bin/cat`
  on missing paths under `policy_new()` and `policy_basic()`, 30 runs each through `sandbox_exec`, against 3.14.7's `src/`
  with the same test, three runs:

  | | 3.14.7 | 3.14.8 |
  |---|---|---|
  | runs whose stderr was not their own, of 120 | 64 to 80 | 0 |
  | runs whose exit code was not their own, of 120 | 0 | 0 |
  | code scans on two threads finding another scan's findings, of 800 | 552 to 600 | 0 |
  | audit records on two threads, 80 written: entries counted, with the genesis | 42 to 43 | 81 |
  | …records that took another's serial | 38 to 39 | 0 |
- **A policy denying network was enforced by a network namespace alone** (agnosai,
  [archived issue](docs/development/issues/archived/2026-11-07-agnosai-a-policy-denying-network-needs-a-namespace.md)).
  Now, as the issue proposed: landlock's TCP rights in the payload's domain, the
  issue's second ask as a network filter of its own, and its ports as `policy_network_allow_tcp`. The filter is loaded
  whether the policy enables seccomp or not, because landlock alone let an MPTCP connect and an SCTP connect through
  (measured). From inside the payload, rootless, no rootfs, no namespace, `policy_basic()` and `policy_strict()` alike, against
  a driver built from 3.14.7's `src/`:

  | Payload with `network_enabled = 0` | 3.14.7 | 3.14.8 |
  |---|---|---|
  | TCP connect to a listener, TCP bind, TCP Fast Open (`sendto` with MSG_FASTOPEN) | **connect**, each | EACCES, each |
  | MPTCP connect to a listener | **connects** | EACCES |
  | SCTP connect | **goes out** (ECONNREFUSED) | EACCES |
  | UDP and UDP over IPv6 socket | **open** | EACCES |
  | raw and packet socket | EPERM, no CAP_NET_RAW | EACCES |
  | `io_uring_setup` | **a ring** | ENOSYS |
  | AF_UNIX, AF_NETLINK, a TCP socket before its connect | open | open |
  | `policy_network_allow_tcp(p, P, KAVACH_TCP_CONNECT)`: connect to P, to another port | no such call | connects, EACCES |
- **The rest of the process-backend issue**
  ([archived](docs/development/issues/archived/2026-11-06-process-backend-keeps-every-capability.md)): a caller's `/dev`,
  `/proc/<pid>/root`, no rootfs as root (Ask 3) and `sandbox_spawn` on an OCI sandbox (Ask 4), as the Security table shows.

### Security

Measured as root in a throwaway privileged container, through kavach's public paths, by a rig built from 3.14.7's `src/` and
3.14.8's (`docs/development/issues/repros/2026-11-07-consumer-images-on-3.14.8.{cyr,sh}`), `policy_basic()` and
`policy_new()` alike where both ran. The OCI row ran in a read-only chroot of this machine's root, for its runc 1.5.2:

| | 3.14.7 | 3.14.8 |
|---|---|---|
| the caller's `/dev` an rbind of the host's: open the host's disk (`/dev/nvme0n1`) read-only | **opened** | ENOENT |
| with a caller's `/proc`: open a file in a sibling sandbox's root through `/proc/<pid>/root` | **read it** | EACCES |
| …signal that sibling (`kill(pid, 0)`), and kavach | **0**, both | EPERM, both |
| no rootfs, `policy_basic()`: `CapEff` | **every capability** | `00000000a00405fb` |
| `sandbox_spawn`, OCI sandbox: the handle, and the payload's PID | the payload, in kavach's PID namespace | runc, the payload PID 1 |

And the images ADR-009 ran, their filesystems as the rootfs:

| | 3.14.7 | 3.14.8 |
|---|---|---|
| postgres entry point, the caller's `/dev` and `/proc`: answers `pg_isready`, stops on SIGTERM | yes, exit 0 | yes, exit 0 |
| postgres entry point, the caller's `/proc` only | fails: `/dev/null: Permission denied` | answers, exit 0 |
| nginx, network allowed | serves | serves |
| nginx, network denied, port 80 to bind (`policy_network_allow_tcp`) | no such list: no page | **serves** |
| nginx, network denied | no page | no page |
| nginx detached from an OCI sandbox, network allowed | serves, as the handle | serves under runc, PID 1, exit 0 on SIGTERM |

⚠ **Measured, and not closed:** a confined payload holding CAP_SYS_ADMIN or CAP_PERFMON opens kavach's `/proc/<pid>/environ`
through its domain; `/proc/<pid>/root` and a signal stay refused. The twelve plus one capability at a time, as root: those two
open it, CAP_SYS_PTRACE and the other 26 do not. Neither is in the default set. `SECURITY.md` and ADR-011 say so.

**Found by the rig, fixed before release:** kavach's `/dev` first carried runc's links into `/proc` whatever the rootfs held.
nginx:alpine's error log is a link to `/dev/stderr`, which then dangled with no `/proc`, and nginx exited 1 where 3.14.7 served.
The links are made only where the rootfs has a procfs at `/proc`.

### Still open

- **gVisor's `sandbox_spawn`** detaches on the process path, and its filter waits for a machine with runsc.
- **A uid 0 payload with no rootfs is on the host's files**, whatever it holds, unless a landlock rule bounds it.
- **CAP_SYS_ADMIN or CAP_PERFMON opens kavach's `/proc/<pid>/environ` through the domain** (measured, not traced to the
  kernel's code). Neither is in the default set.
- **sigil's TDX type-6 parse**, upstream. Rechecked, measured: `test_attest_real_intel_quotes` still finds sigil 3.13.15
  refusing Intel's quote and kavach's unwrap accepting it. The pin is still cyrius 6.7.18, the newest toolchain here.

### Tests

- **New groups.** `test_concurrent_runs_keep_their_own_results` (four threads through `sandbox_exec`, the code scanner on two,
  one audit chain on two), `test_results_carry_their_own_state`, `test_attest_verifies_on_two_threads`,
  `test_payloads_have_a_landlock_domain`, `test_network_denied_without_a_namespace`, `test_network_port_rules`,
  `test_bound_without_a_rootfs`, `test_process_rootfs_own_dev` and `test_oci_spawn_runs_through_runc`. Each payload probe runs
  inside the payload. The root halves are in CI's root job (`--kv-oci-only`), with the sibling sandbox and a caller's `/dev` in
  `test_process_rootfs_caller_proc`. `test_capability_masks` and `test_score_what_is_applied` assert the new contracts where they
  asserted 3.14.7's.
- **Counts.** 2003 to 2227 rootless on x86-64, which is the sum of the new groups as they run here; 1649 to 1726 on aarch64 under
  qemu, where the payload groups take their "emulated" skip and landlock and seccomp are absent. The root groups went from 219 to
  389 in `ubuntu:24.04`, with no runc, and 486 in a read-only chroot of this machine's root, with its runc 1.5.2.
- **Before-runs.** Against 3.14.7's `src/`: the concurrency group fails 5 of 14 (above), the network probe reads every row as
  open (above), and the rig reads every 3.14.7 cell in the Security tables.
- **26 mutants**, each a new check reverted in a scratch copy of the tree: every one fails the suite but one. The first pass left
  two standing and killed a third only by crashing the suite, and each one's test was rebuilt to fail it:
  - SIGKILL to runc instead of `runc kill`: runc's death reads 137 too, and the teardown cleans up, so the test now reads runc's
    own wait status.
  - `kv_exec_capture` keeping inherited descriptors: it had no test.
  - No OCI spawn registered: that one was killed by a segfault, a test reading the container id through a null context, and is
    now killed by assertions.

  Bounding only with a rootfs fails only as root, and did, in the container. **One survives, and the check stays:** a domain
  with nothing to handle below ABI v6 gets the allow-all ruleset, and this kernel's ABI 10 always has the signal scope, so it is
  not reached here. A runner on a kernel from 5.13 to 6.11 would reach it.
- **Found on the way.** The `/dev` links regression (Security). Under runc a test payload has a `/proc`, so it reads its mode from
  its mode file and not from having no argv. `_t_has_line` matches a prefix on the first line, which turned "pid 1" true for any
  PID starting with 1: the probe prints `pidone`.
- ⚠ Every run here shares this machine's Arch kernel, 7.2.14 with landlock ABI 10 and no AppArmor. **CI's first run of the new
  groups, on `ubuntu-26.04` x86-64 and native aarch64, failed three checks there**, each a `sandbox_spawn` whose payload was to
  report from inside: the domain, the bound with no rootfs, and the process-sandbox control in the OCI spawn group. Those runners
  refuse an unprivileged user namespace its uid_map, and `sandbox_spawn` always asks for its namespaces and refused closed, with
  118, as its contract says; the tests had assumed it would run. runc got its namespaces on the same runner, so the OCI half
  passed. Each of the three now asserts the refusal (123 or 118) and that nothing ran, and skips the payload's check with the
  reason, where `spawn_namespaces_available` says the host refuses them; where it allows them nothing changed, and the count
  here is still 2227. Reproduced here as uid 1000 in an unprivileged container, whose seccomp profile refuses the `unshare`
  (123): the two checks failed there before the change and assert the refusal after. The container's two other failures, a
  `clone3` probe and the OCI state directory's owner check, are its own: 3.14.7's suite fails the same two there.

### Verified

`cyrius fmt --check` clean on every source and test file and the rig, `cyrius lint` 0 warnings, `cyrius vet`,
`scripts/check-symbols.py`, `cyrius distlib --all` and `scripts/check-bundles.py` (both bundles; `dist/kavach.deps` gains
`atomic` and `sync`, `dist/kavach-confine.deps` unchanged), builds for `--aarch64` and `--agnos` with no new warning, and the
CI security scan run locally (`bash -e`). Under `qemu-aarch64 -strace` a confined child with no rootfs issues `prctl(PR_SET_NO_NEW_PRIVS)`, `landlock_create_ruleset` (444, which qemu-user does not know, so there is no landlock there), `capget`, `geteuid` and `capset`, each decoded by its aarch64 name, and the capture maps and unmaps its 64 KiB stderr buffer. `tests/samay_integration.tcyr` passes 12 of 12, the `duplicate fn` set is
empty, as on 3.14.7, and the smoke banner reads `kavach v3.14.8` on x86-64 and on aarch64 under qemu.

### Benchmarks

Recorded as `3.14.8` in `benches/bench-history.csv`, 33 benches with the new `process_exec_confined_net_on`. Interleaved against
the 3.14.7 tag (`scripts/bench-ab.py`, five rounds a side, pinned to one CPU), **every exec row's ranges overlap**, which reads as
no measured change:

| | 3.14.7 | 3.14.8 |
|---|---|---|
| `process_exec_echo` (unconfined, now closing what it inherited) | 2.691 ms | 2.666 ms |
| `process_exec_confined` (`policy_strict()`, now with the domain's TCP rights, the network filter and the bound) | 2.671 ms | 2.706 ms |
| `process_exec_large_output` | 120.905 ms | 119.435 ms |
| `process_exec_stdin_1mib` | 11.855 ms | 12.288 ms |

In the release row, `process_exec_confined_net_on`, the same policy with the network allowed, reads 2.671 ms against
`process_exec_confined`'s 2.678 ms: denying the network costs an exec nothing measurable. Seven rows of the 32 separate, none on
the exec path: `ct_streq_64` 13.3% slower (173 to 196 ns, code this release does not touch), `health_check_noop` 6.2% and
`sandbox_full_lifecycle` 3.1% slower, `merge_policies_plain` 4.8% slower, and `http_path_extract` 9.8%,
`code_scan_large_naive` 6.5% and `gate_clean_output` 1.9% faster. Read from the change and not profiled: a sandbox is 112 bytes
and zeroed where it was 56, and a merge now merges the port lists. The others touch nothing this release changed.

None of the benches enters a rootfs, so that was timed apart, as root in a container pinned to one CPU: both builds
interleaved, 8 windows of 150 execs a side, the first dropped as warm-up, under `policy_basic()`. Medians per exec:

| | 3.14.7 | 3.14.8 |
|---|---|---|
| a rootfs with a `dev` directory, which gets kavach's `/dev` | 6.42 ms (6.41 to 6.46) | **6.95 ms** (6.88 to 7.02) |
| a rootfs with none | 6.50 ms (6.38 to 6.72) | 6.45 ms (6.36 to 6.60) |

**kavach's own `/dev` costs a rootfs exec 0.53 ms, 8.3%**: a tmpfs, six binds, a devpts, a `/dev/shm` and the links, on every
exec. A rootfs with no `dev` is unchanged.

## [3.14.7] — 2026-11-07

A `/proc` or `/sys` that a caller mounts in a process-path rootfs is now what runc makes it, and an exec costs what its
payload wrote. Through 3.14.6, where a caller had mounted a `/proc` there, as the postgres entry point needs, uid 0
with the twelve capabilities opened `core_pattern`, `sysrq-trigger`, an IRQ affinity and a sysfs file to write. Through
an rbind of `/proc` it also opened binfmt_misc's `register`, whose handlers run for the host's execs. And every exec kept a
1 MiB buffer for good. This is the roadmap's 3.14.7, with every open issue in `docs/development/issues/`: agnosai's
capture buffer, kavach's own gVisor scoring issue, the scoring items of the process-backend issue, and a recheck of the
sigil one, which is upstream's. The maintainer's choices are in
[ADR-010](docs/adr/010-proc-and-sys-in-a-process-path-rootfs.md). **2003** assertions on x86-64, from 1900, and
**1649** on aarch64 under qemu, from 1611.

### ⚠ Behaviour changes

- **A `/proc` or `/sys` in a process-path rootfs is guarded**, on `sandbox_exec`, `sandbox_spawn` and any caller of
  `confine_child`. Where `proc` is a directory on a procfs, `runc spec`'s five read-only paths are made read-only and its
  masked paths masked: the host's `/dev/null` over a file, an empty read-only tmpfs over a directory. Where `sys` is a
  directory on a sysfs it is made read-only and `/sys/firmware` masked. The binds are not recursive, so as root a mount
  below them (binfmt_misc under `/proc/sys`, cgroup or debugfs under `/sys`) is hidden from the payload. rootfs `/` is
  guarded the same way, and its `/proc` and `/sys` are the host's. A rootfs with neither, as kavach leaves one, is
  unchanged.
- **A `/proc` symlinked to a procfs elsewhere in the rootfs is refused** with SPAWN_EXIT_PROC (115), as is any `/proc` or
  `/sys` that could not be guarded. Before the pivot an absolute symlink resolves on the host, so the guard takes only a
  directory, and after it a check follows the link as the payload would.
- **A capability list naming CAP_SYS_ADMIN, with a rootfs and no seccomp filter, is refused.** With it the payload
  unmounts the read-only paths, and as root mounts a `/proc` of its own. Under a filter it is allowed, and its `umount2`
  is killed (exit 159). `confine_capabilities_refusal` gives the reason; a `confine_child_caps` caller passing the bit
  itself gets SPAWN_EXIT_CAPS.
- **`read_only_rootfs` applies on the process path with a rootfs**: the pivoted root is remounted read-only, and a create
  at `/` reads EROFS. Through 3.14.6 it was scored and nothing on that path applied it. A failed remount is SPAWN_EXIT_READONLY
  (114).
- **`config_require_namespaces` is read under any policy.** Under one asking for no seccomp and no landlock the process
  backend took its unconfined capture, which reads no namespaces, so the payload ran in kavach's network namespace where
  the flag promises its own or a refusal. Measured: `readlink /proc/self/ns/net` read kavach's. It now runs in its own,
  or exits 123 or 118 where the host refuses.
- **`score_backend` scores only what the backend applies with no config to say more.** The process backend loses 5 for
  `network_enabled = 0` and 3 for `read_only_rootfs`, which that path applies only with a rootfs or
  `config_require_namespaces`, and gVisor loses 5 for `seccomp_enabled`, which its spec does not carry. Process under
  `policy_strict()` reads 61 where it read 69, under `policy_basic()` 55 where it read 60, and gVisor under
  `policy_basic()` 75 where it read 80. stiva's `security_score` and agnosai's `strength_for_policy` call `score_backend`
  and will read the lower numbers. `score_config` and `score_spawn` score a config, below.
- **`ExecResult_stdout` is a copy of the bytes captured**, not the capture buffer, so a result costs what its payload wrote.
  A caller holding the pointer holds the copy.

### Added

- **`score_config(cfg)`**: `score_backend` for the config's backend and policy, adding on the process backend what the
  config makes that path apply: the network namespace with a rootfs or `config_require_namespaces`, the read-only root with
  a rootfs.
- **`score_spawn(cfg)`**: what `sandbox_spawn` applies. It reads no backend, so an OCI sandbox's spawn scores as the process
  path, 60 under `policy_basic()`, where `score_backend` gave its OCI 65.
- **`security_masked_path(i)`**, **`security_readonly_path(i)`**, `SECURITY_MASKED_PATHS` (10), `SECURITY_READONLY_PATHS` (5):
  runc's lists, by index, as string literals a forked child can read.
- **`backend_capture_buf(cap)`** and **`backend_capture_release(buf, cap)`**: a capture's buffer as an anonymous mapping, and
  giving it back after `backend_capture_finish` has copied it. agnos, which has no mmap, keeps `alloc`.
- **SPAWN_EXIT_PROC (115)**, "cannot make /proc or /sys in the rootfs read-only", and **SPAWN_EXIT_READONLY (114)**,
  "cannot make the rootfs read-only".

### Changed

- **runc's two lists moved from `oci_spec.cyr` to `security.cyr`**, as the capability table did in 3.14.6, because
  `[lib.confine]` carries the one and not the other. The OCI spec writes the same JSON from them; a test holds it to 3.14.6's
  literal.
- **Every backend's exec captures into `backend_capture_buf` and releases it**, at the nine sites agnosai listed. The process
  backend takes its buffer next to each capture, so a refusal before one takes nothing.
- **The OCI spec's path lists are built once and kept.** Built from the table on every spec they cost `oci_spec_filtered`
  5.5% in the first A/B; see Benchmarks.
- **`src/util.cyr` includes `lib/mmap.cyr`**, for the confine sidecar (CLAUDE.md hazard 5): `check-bundles.py` caught
  `dist/kavach-confine.cyr` calling `mmap_anon` with no mmap in its `.deps`.

### Fixed

- **Every exec kept its 1 MiB capture buffer for good** (agnosai,
  [archived issue](docs/development/issues/archived/2026-11-06-agnosai-every-exec-keeps-its-1-mib-capture-buffer.md)). The
  result's stdout was the buffer, from a heap with no free, so a payload printing nothing cost what one printing 1 MiB
  cost. The issue's repro, both builds from this tree:

  | | 3.14.6 | 3.14.7 |
  |---|---|---|
  | process, `/bin/true`, `alloc_used()` per exec | 1,051,156 B | 2,588 B |
  | the same, VmRSS over 400 execs | 7.3 MB → 419 MB | 5.3 MB → 7.3 MB |
  | wasm, wasmtime 50.0.1, an empty guest, `alloc_used()` per exec | 1,051,513 B | 2,945 B |

  A buffer shared across execs was not taken: a result would hold a pointer into it only until the next exec, and two
  threads capturing at once would share its bytes.
- **A capture given no buffer wrote through a null pointer.** On 3.14.6 `backend_capture_finish(0, n, …)` and
  `confine_capture` with a null buffer segfaulted. Both captures, and `kv_exec_capture`, now read it as a failed capture.

### Security

Measured as root in a throwaway privileged container, through kavach's public paths, from inside the payload, opening and
never writing. The caller's `/proc` and `/sys` were mounted in the rootfs, under `policy_basic()` and `policy_new()`, on
`sandbox_exec` and `sandbox_spawn`. Both builds come from this tree:

| | 3.14.6 | 3.14.7 |
|---|---|---|
| open `core_pattern`, `sysrq-trigger`, `/proc/irq/default_smp_affinity` to write | **opened** | EROFS |
| open `/sys/kernel/mm/transparent_hugepage/enabled` to write | **opened** | EROFS |
| `/proc` an rbind carrying binfmt_misc: open its `register` to write | **opened** | ENOENT, hidden |
| read `/proc/kcore`, `/proc/timer_list` | EPERM, a byte | 0 bytes, masked |
| from a nested user namespace, `umount2` of `/proc/sys` and the mask | nothing mounted there to lift | EINVAL, locked (here; see Tests for CI) |
| a `/proc` symlinked to a procfs elsewhere in the rootfs | ran | refused, 115 |
| CAP_SYS_ADMIN in the list, no filter | ran | refused |

Rootless the writes read EACCES before and after, so that half is read from `mountinfo`. The postgres entry point, its image's
filesystem as the rootfs with the caller's `/dev` and `/proc`, as ADR-009 ran it, answers `pg_isready` on both.

### Still open

In [the process-backend issue](docs/development/issues/archived/2026-11-06-process-backend-keeps-every-capability.md), in
`SECURITY.md`, and pinned on the roadmap as 3.14.8:

- **`/proc/<pid>/root` reaches a sibling sandbox.** Measured as root on both builds and both policies: with a caller's
  `/proc`, a payload read a file in another sandbox's root, whose payload holds the same twelve. The host's PID 1 and
  kavach's own process read EACCES. A payload here has no PID namespace.
- **A caller's `/dev` is the host's.** Measured as root on 3.14.7, with the caller's `/dev` an rbind of the host's: a payload
  opened `/dev/nvme0n1` read-only. It opened and closed it and read nothing. runc's device cgroup refuses such a node, and the process path has none.
- **No rootfs, as root (Ask 3)**, unchanged, and **`sandbox_spawn` on an OCI sandbox** still detaches on the process path, now
  scored as that.
- **gVisor's filter** waits for a machine with runsc: a wrong `--oci-seccomp` fails every gVisor sandbox, so only the score
  changed ([archived issue](docs/development/issues/archived/2026-11-06-gvisor-policy-seccomp-is-not-applied.md)).
- **sigil's TDX type-6 parse**, upstream. Rechecked, measured: `tdx_quote_parse` still returns 0 on the real quote and
  kavach's unwrap 1. The pin is still cyrius 6.7.18.

### Tests

- **`test_process_rootfs_guards_proc`** runs rootless, through rootfs `/`, which carries the host's `/proc` and `/sys`: the
  mounts from `mountinfo`, `/proc/kcore` reading as `/dev/null`, no unmount, a nested user namespace finding them locked, and
  CAP_SYS_ADMIN refused with no filter and killed under one. **`test_process_rootfs_caller_proc`** runs as root, in CI's root
  job: it mounts a `/proc` and `/sys` in a real rootfs, in a child's own mount namespace so the host's table is never
  touched, and asserts EROFS from inside on both paths and both policies, and the symlinked `/proc` refused.
  **`test_process_rootfs_read_only`**, **`test_capture_costs_what_was_written`**, **`test_score_what_is_applied`**,
  **`test_require_namespaces_without_a_filter`** and **`test_proc_path_tables`** cover the rest.
  `test_backend_capture_finish_clamp` reads the clamp from the copy.
- The count went from 1900 to 2003 rootless, which is the sum of the new groups as they run here (one root group skips), and
  the root groups from 216 to 219. Built against 3.14.6's `src/`, with stand-ins for the new names and without the two null-buffer
  calls, which crash it, the new tests fail **53** times rootless and **104** times as root.
- **23 mutants**, each a new check reverted in a scratch copy, rootless and, for the root-only ones, as root with binfmt_misc
  mounted: 21 failed the suite. Two survive, and both checks stay. Requiring `proc` to be a directory before the pivot keeps the
  guard from mounting through a symlink into kavach's own copy of the host's tree, which the pivot then detaches, so nothing a
  payload sees differs. Checking that the host's `/dev/null` is a character device holds on every host here. A recursive bind first
  fails only as root with a binfmt_misc mounted, which is the case it exists for.
- ⚠ The root runs share this machine's Arch kernel (7.2.14, no AppArmor), in an `ubuntu:24.04` container with no runc, so the OCI
  group skipped there. CI's two `ubuntu-26.04` root jobs, x86-64 and native aarch64, were the first run of the new groups under
  AppArmor, and both failed three checks: from a nested user namespace, `umount2` of `/proc/sys` and the mask did not read
  EINVAL. Every check of what the payload reached passed there. Both mounts stayed, nothing mounted, and nothing opened to write.
  On the same host `test_process_rootfs_payload` reads `mount -13` from a nested namespace, so the likely reading is that a
  nested namespace's capabilities do not work there, and the unmounts are refused before the kernel reaches the lock. The payload
  now also mounts a tmpfs from that namespace, which needs only the namespace's own CAP_SYS_ADMIN. Where it mounts, EINVAL is
  required, as before. Where it does not, the check skips and prints the payload's numbers, and CI raises that as a warning.
  The skip branch was run here in a scratch copy that drops every capability in the nested namespace: 2002 rootless and 218 as
  root, each skip counting one. The cause is still read and not measured. CI's next run prints the errnos.

### Verified

`cyrius fmt --check` clean on every changed file, `cyrius lint` 0 warnings, `cyrius vet`, `scripts/check-symbols.py`,
`cyrius distlib --all` and `scripts/check-bundles.py` (both bundles), and builds for `--aarch64` and `--agnos`. Under
`qemu-aarch64 -strace` the guard issues `newfstatat(…, AT_SYMLINK_NOFOLLOW)`, `statfs` and `mount(…, MS_BIND)`, and the capture
`mmap` and `munmap` of 1 MiB. The `statfs` flags read the same on both arches (`2097166`, nosuid, nodev, noexec and
relatime). `tests/samay_integration.tcyr` passes 12 of 12, and the `duplicate fn` set is empty, as on 3.14.6. The
smoke banner reads `kavach v3.14.7` on x86-64 and on aarch64 under qemu.

### Benchmarks

Recorded as `3.14.7` in `benches/bench-history.csv`. Interleaved against the 3.14.6 tag (`scripts/bench-ab.py`, five rounds
a side, pinned to one CPU), every exec row's ranges overlap, which reads as no measured change. That includes
`process_exec_large_output`, which now copies its 1 MiB out of the mapping. `oci_spec_filtered` is 4.2% faster, 34.72 to 33.27 µs,
because the path lists are built once. A first A/B, with the lists built from the table on every spec, read it 5.5% slower
(34.98 to 36.91 µs), which is why they are cached. Two rows this change does not touch separate: `policy_strict_create` is 8.9% faster
and `merge_policies_landlock` 4.1% slower, as it read 3.7% slower in the first A/B too. Neither is traced. The first recording
of the row read many benches 3 to 22% slower than 3.14.6's row, while another session's builds held two cores. The A/B runs both
builds under the same load and does not show them, so the row was recorded again after the cache.

None of the 32 enters a rootfs, so that was timed apart, as root in a container pinned to one CPU: both builds interleaved,
8 windows of 150 execs a side, the first dropped as warm-up. Medians per exec:

| | 3.14.6 | 3.14.7 |
|---|---|---|
| a rootfs with the caller's `/proc` and `/sys` | 4.07 ms (4.05 to 4.10) | 3.93 ms (3.91 to 3.97) |
| a rootfs with neither | 4.03 ms (4.02 to 4.16) | 3.99 ms (3.96 to 4.00) |

The guard's mounts do not show at this resolution. Both rows are faster on 3.14.7, and the extra mounts cannot be the
reason. The likely one is the capture: a 3.14.6 driver grows by 1 MiB of heap per exec, so its forks copy more. That was
not isolated.

## [3.14.6] — 2026-11-06

A rootfs on the process path holds. Through 3.14.5 a payload there held every capability and left its rootfs in three
calls, as root and rootless, and `sandbox_spawn` took that path whatever backend the sandbox named, so a detached payload
never met 3.14.5's set. Now a rootfs is entered with `pivot_root` and the payload holds the same twelve capabilities as
an OCI container. Filed by kavach itself, measuring the process backend after 3.14.5. The entry is the maintainer's
choice, recorded in [ADR-009](docs/adr/009-rootfs-on-the-process-path.md). Three things stay open: see **Still open**.

### ⚠ Behaviour changes

- **A payload with a rootfs holds twelve capabilities on the process path**, on `sandbox_exec`, `sandbox_spawn` and any
  caller of `confine_child`: `oci_default_capabilities()`, in the bounding, permitted and effective sets, with inheritable
  and ambient empty. `CapEff` reads `00000000a00405fb`, where it read `000001ffffffffff` as root. A payload needing
  anything else reads EPERM until it asks with `config_capabilities`.
- **A rootfs is entered with `pivot_root`, with no fall back to `chroot`**, so a host where it cannot run refuses the
  rootfs, with SPAWN_EXIT_ROOTFS. pivot_root(2) names a root on the initial ramfs. That is read and not run. A caller
  chrooted onto a plain directory was already refused, at the private mount. `rootfs == "/"` skips the pivot and keeps
  the private mount.
- **`config_capabilities` is read on the process path with a rootfs**, and a name kavach does not know now fails the
  exec or refuses the spawn. Through 3.14.5 the path ignored the list.
- **`sandbox_spawn` on an OCI or gVisor sandbox is bounded**, by the same path. It still reads no backend.

Measured against the images ADR-008 used, as root, before and after, on the process path, nothing that ran stopped:

| | As kavach leaves a rootfs | Caller adds `/dev` and `/proc` |
|---|---|---|
| `su`, `chown` | run, as before | run, as before |
| nginx, serves a page, workers at uid 101 | runs, as before | runs, as before |
| postgres entry point, answers `pg_isready` | fails, as before: `gosu` stats `/proc/self/exe` | runs, as before |

### Added

- **`confine_child_caps`**: the confinement sequence with the capabilities as a mask. `confine_child_wd` and `confine_child`
  pass the default, so a `dist/kavach-confine.cyr` caller with a rootfs is bounded unasked.
- **`ConfineCapture`**, `confine_capture_new` and `confine_capture_run`: a capture as a struct, as the 14-positional
  function's own note asked of the next field. Every positional function stays.
- **`confine_capabilities(config)`** and **`confine_capabilities_refusal(config)`**: a config's list as a mask, built in the
  parent, and why it cannot be honoured.
- **`security_capability_names()`**, **`security_capability_mask(names)`** and **`security_capability_refusal(names)`**.
- **SPAWN_EXIT_CAPS (116)**, "cannot bound capabilities".

### Changed

- **The capability table and `oci_default_capabilities` moved to `src/security.cyr`.** `[lib.confine]` carries `confine.cyr`
  and not `oci_spec.cyr`, so leaving them would have compiled in-tree and broken thoth's build. The public name is unchanged,
  and `_oci_capability_names` is `security_capability_names`.

### Security

- **A process-path payload with a rootfs could leave it, and as root reach the host.** Measured as root in a privileged
  throwaway container, from a payload under `policy_basic()`, opening files and writing nothing. `sandbox_exec` and
  `sandbox_spawn` read the same, and `sandbox_spawn` read the same on an OCI sandbox with runc installed:

  | | 3.14.5 | 3.14.6 |
  |---|---|---|
  | `CapEff`, `CapBnd` | `000001ffffffffff` | `00000000a00405fb` |
  | leave the rootfs by `chroot`, read a file outside it | **escapes** | stays in |
  | …then open `core_pattern` to write, read `/proc/kcore` | **allowed**, a byte | ENOENT, ENOENT |
  | `mknod` a character device in the rootfs and open it | **opens** | EPERM |
  | `open_by_handle_at` a file outside the rootfs, handed a real handle | **reads it** | EPERM |
  | with no filter, `mount` a `/proc` of its own | **mounts** | EPERM |

  Rootless the `chroot` row read the same, reaching what the rootless uid can, and now stays in. A nested user namespace,
  which hands a payload every capability again, stays in too and mounts nothing.
- **`chroot` was not denied, and the code said it was.** `src/confine.cyr` and `src/spawn.cyr` said the filter denies it, and
  that a chroot needs a directory fd from outside to escape, and that the payload had no capability to re-chroot. None held.
  Those comments are gone, and the deny list is unchanged: the table is shared with the OCI filter, and ADR-008 kept
  CAP_SYS_CHROOT on purpose, which is safe now on both paths.

### Still open

In [the issue](docs/development/issues/archived/2026-11-06-process-backend-keeps-every-capability.md), and in `SECURITY.md`:

- **A `/proc` a caller mounted in a rootfs is not read-only.** kavach mounts none, but where a caller has, uid 0 with the
  twelve still opens `core_pattern` and `sysrq-trigger` to write, because that access is uid 0's, and not a capability's.
  `/proc/kcore` is closed by the set. A read-only mount with the bound held in a prototype.
- **A payload with no rootfs is unchanged.** No set would bound it, and a landlock rule does.
- **`sandbox_spawn` still reads no backend**, so an OCI sandbox gets no PID namespace, no `/proc` and no masks this way, and
  is scored as OCI.

### Tests

- **`test_process_rootfs_payload`** asserts all of this from inside a payload, on both paths, and CI's root job runs it.
  `test_capability_masks` holds the constant to the list. `test_bound_clears_inheritable_and_ambient` exists because a
  mutation pass found the `capset` could be deleted with the suite green: inheritable capabilities pass `execve` whatever
  the bounding set says, and no test held any. Every other part of the change failed the suite when reverted.
- 1900 assertions on x86-64 and 1611 on aarch64 under qemu, on a development machine. The root groups pass as root and as
  uid 65534 in containers of Arch with runc 1.5.2, Ubuntu 26.04 with 1.4.0 and Ubuntu 24.04 with 1.3.4.
- ⚠ **Those three containers share one Arch kernel, with no AppArmor**, so they vary the userspace and runc, not the kernel.
  CI's `ubuntu-26.04` root job failed the first draft of `test_process_rootfs_payload`: in a nested user namespace `unshare`
  read 0 and `chroot` then failed, where the test took a namespace for one holding every capability. The payload was held
  tighter there, not looser, with nothing mounted and nothing reached. The test now asserts that much on any host, and where
  `chroot` did not run it skips the walk and prints the payload's numbers. AppArmor's restriction on unprivileged user
  namespaces is the likely cause, read and not measured.
- ⚠ **On aarch64 the rootfs path had not met a real kernel when this was written.** Under qemu the namespaces are refused and
  the group skips, so the calls were traced instead (`pivot_root`, `umount2`, `capget`, `capset`, `prctl`). CI's native job
  ran rootless only, where a host restricting user namespaces would skip the group too, so it gains a root step, which needs
  no user namespace. That step's run is the first real one, and `release.yml` runs it too.
- **CI raises every skip as a warning**, on the rootless x86-64 and native aarch64 steps as well as the root step, because a
  skipped group read as a passed one, and job logs need admin rights where annotations do not.

### Benchmarks

Recorded as `3.14.6` in `benches/bench-history.csv`, and no exec row moved: `process_exec_confined` reads 2.787 ms against
2.786 ms. The largest shift of the 32 is `policy_strict_create`, 49 to 53 ns, which this change does not touch. None of the
32 enters a rootfs, so that was timed apart: both builds interleaved as root on one payload, 16 windows of 150 execs a side,
each a whole driver process. 3.14.5 reads a median of 6.60 ms (6.52 to 6.74), and 3.14.6 6.68 ms (6.54 to 6.78). The ranges
overlap, which reads as no measured change.

## [3.14.5] — 2026-11-06

A bounded capability set and a masked `/proc` on every OCI container, whatever the policy. Through 3.14.4 a spec
with no filter named no capabilities, so runc dropped none, one with a filter dropped only CAP_SYS_ADMIN, and
nothing was masked. A run as root was made for the first time, and the old spec let a payload open
`/proc/sys/kernel/core_pattern` to write. Filed by kavach itself, probing 3.14.4. The set is the maintainer's
choice, recorded in [ADR-008](docs/adr/008-oci-capability-default.md).

### ⚠ Behaviour changes

- **An OCI container holds twelve capabilities, under any policy.** Docker's default set less CAP_NET_RAW and
  CAP_MKNOD: CAP_AUDIT_WRITE, CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_FSETID, CAP_KILL,
  CAP_NET_BIND_SERVICE, CAP_SETFCAP, CAP_SETGID, CAP_SETPCAP, CAP_SETUID and CAP_SYS_CHROOT. `CapEff` reads
  `00000000a00405fb`, where it read `000001ffffffffff` with no filter and `0000003fffdfffff` with one. A payload
  that needs anything else, such as a raw socket for `ping`, reads EPERM until it asks.
- **Turning the filter off no longer gives a payload `mount`.** 3.14.4 said a payload that needed one of the
  denied calls should use a policy with `seccomp_enabled` off. That now also takes CAP_SYS_ADMIN from
  `config_capabilities`.
- **`/proc/sys`, `/proc/sysrq-trigger`, `/proc/bus`, `/proc/fs` and `/proc/irq` are read-only, and `/proc/kcore`,
  `/proc/keys` and the rest of `runc spec`'s list are masked.** A payload that sets a sysctl reads EACCES or
  EROFS, even holding CAP_NET_ADMIN.
- **A gVisor payload gains capabilities, from none.** runsc gives a spec with no list no capabilities at all, so
  `chown` and `setuid` failed there. They are the sentry's own, held against its emulated kernel and not the host.
  Read from runsc's source, not run: no runsc was at hand.
- **`SANDBOX_CONFIG_SIZE` 168 → 176**, with the new field appended, so no existing offset moves. Size a config by
  the constant.

### Added

- **`config_capabilities(c, v)`**: the capabilities an OCI or gVisor container runs with, as a vec of `CAP_*`
  cstrs. It replaces the default, as `config_env` replaces its own, and an empty vec is no capabilities at all.
- **`oci_default_capabilities()`**: the default as a fresh vec, so a payload that needs one more pushes onto it.
- **`oci_capabilities_refusal(config)`**: why a list cannot be written, or 0. A name kavach does not know is
  refused, and so is CAP_SYS_ADMIN under a seccomp filter, which is what `open_tree_attr` needs to get past a
  read-only rootfs. The exec reports which as a diagnostic, and no runtime starts.

### Security

- **An OCI payload running as root could reach the host's kernel through `/proc`.** Measured as root, in a
  privileged throwaway container under runc 1.5.2, opening files and writing nothing:

  | | 3.14.4, no filter | 3.14.5 |
  |---|---|---|
  | `CapEff` | `000001ffffffffff` | `00000000a00405fb` |
  | open `/proc/sys/kernel/core_pattern` to write | **allowed** | EROFS |
  | open `/proc/sysrq-trigger` to write | **allowed** | EROFS |
  | read `/proc/kcore` | a byte | none |

  A core pattern naming a program runs that program on the host, and no filter stops it, because writing a sysctl
  is an `open` and a `write`. Rootless the same open reads EACCES, with or without the mount.
- **`CapEff` is not the whole bound.** With no filter, `unshare` hands a payload every capability in a nested user
  namespace, whatever the bounding set says, and a spec cannot stop that. Measured as root and rootless, they do
  not reach what the spec set up: `umount` of `/proc/sys` and of a mask reads EINVAL, and a fresh `/proc` mount is
  refused. With no masks the same payload mounts one, so the masks are what refuses it. The filter denies
  `unshare` outright, so this concerns a policy with no filter.
- The set was chosen against what consumers run. Under `no-new-privileges`, nginx, postgres's entry point, `su` and
  `chown` all run under these twelve, and all fail under `runc spec`'s three. CAP_NET_RAW reaches nothing in the
  empty network namespace of a policy with no network, and `network_enabled` shares the host's, where a payload
  running as root could read and forge host traffic. CAP_MKNOD cannot make a device in a user namespace, and as
  root, opening one past runc's default rules read EPERM.
- The default names nothing newer than CAP_SETFCAP (2.6.24), so runc's `level=warning` for a capability the kernel
  lacks, which `_oci_exec_with` reads as a runtime failure, cannot arise from it.

### Performance

`oci_spec_filtered` 47.00 µs → 34.52 µs (−26.6%, ranges separate, `scripts/bench-ab.py 3.14.4 . --rounds 3`): the
capability list is 12 names where it was 37. `process_exec_echo` reads +7.1% in the release row and +0.5% with
overlapping ranges under `bench-ab`, on a path this release did not touch, so that row is noise.

### Tests

- `test_oci_payload_observes_the_filter` asserts the bound from inside a container, under no filter, the filter
  and a read-only rootfs, and that a payload asking for CAP_NET_RAW holds it and can open a raw socket. Passing
  rootless and as root under runc 1.5.2, 1.4.0 and 1.3.4.
- **CI runs that group as root**, as a new step in the x86-64 job, through `--kv-oci-only`. Not yet seen on a hosted
  runner: it was run in Ubuntu 26.04 and 24.04 containers with their packaged runc. A skip raises a warning.
- A rootless `/proc/sys` cannot be tested by opening a sysctl to write: `sysctl_perm` compares against the global
  root, so that open reads EACCES with or without the mount. The test reads `mountinfo`, and has a payload holding
  CAP_NET_ADMIN read EROFS, which only the mount can answer.
- The group's skip was silent, so a spec that stopped runc from starting read as a host that cannot run a
  container, and passed. It now prints `SKIP:` with the runtime's message.
- 21 mutants of this change were each run through the suite in a copy of the tree, and 5 more through the group as
  root, each judged against a no-op control. All failed it, among them a spec with no list without a filter (the
  3.14.4 behaviour), each mask removed, a list written outside `linux`, CAP_SYS_ADMIN let through under the filter,
  and a capability table out of kernel order.

## [3.14.4] — 2026-11-06

The OCI backend's confinement, and the capture every backend shares. Through 3.14.3 the OCI spec carried no
seccomp filter and no `noNewPrivileges`, on the path every container takes where runc or crun is installed,
and `score_backend` added 5 for a filter nothing applied. Filed by stiva. Two reports from agnosai are closed:
a WASM guest could hold the calling thread past its deadline for good, and the backend had no store limits.

### ⚠ Behaviour changes

- **A payload on the OCI backend dies by SIGSYS for a call the deny list names.** `policy_basic()`, which is
  what `config_new()` installs, enables seccomp, so this is the default. A container that ran `mount`,
  `unshare` or `strace` under 3.14.3 now exits 159. A payload that needs one of them uses a policy with
  `seccomp_enabled` off, and gets what the process backend gives that policy.
- **Every OCI and gVisor spec sets `noNewPrivileges`.** A setuid or file-capability binary in an image no
  longer raises privilege when exec'd. It is unconditional, as `confine_child` is on a rootfs.
- **A failed `memory.grow` or `table.grow` traps by default** on the WASM backend, where it returned -1, as
  agnosai asked. A guest at its ceiling gets a non-zero exit in place of a NULL from `malloc`, and that includes
  a guest that over-asks and falls back when refused, which exited 0 until now. A module's own declared maximum
  counts as a failed grow too. `config_wasm_trap_on_grow_failure(cfg, 0)` restores -1.
- **An OCI payload under the filter has no CAP_SYS_ADMIN.** `sethostname`, and anything else that needs it, now
  reads EPERM. See Security.
- **`SANDBOX_CONFIG_SIZE` 128 → 168**, with the new fields appended, so no existing offset moves. Size a config
  by the constant.

### Security

- **seccomp and `no_new_privs` on the OCI backend.** The spec now sets `process.noNewPrivileges` and, when the
  policy enables seccomp, `linux.seccomp`: the deny list the process backend's filter uses, from one table
  (`_seccomp_deny_row`), with clone3 as ENOSYS and clone refused for each namespace flag. Measured with
  `policy_basic()` under runc 1.5.2, inside the container:

  | | 3.14.3 | 3.14.4 |
  |---|---|---|
  | `/proc/self/status` `NoNewPrivs` | 0 | 1 |
  | `/proc/self/status` `Seccomp` | 0 | 2 |
  | `mount -t tmpfs t /mnt` | succeeds | killed, 159 |
  | `unshare -U id` | succeeds | killed, 159 |

  Every other deny entry but one, each of the seven `clone` namespace flags, an x32 call and the i386 gate were
  each made from inside the container, and each died by SIGSYS. A plain fork still runs, and clone3 reads ENOSYS.
- **CAP_SYS_ADMIN is dropped when the filter is on, because the filter cannot hold one entry by name.** A runtime
  resolves names through libseccomp and skips one it does not know, silently, and a spec cannot give a number.
  runc 1.5.2 with libseccomp 2.6.0 does not know `open_tree_attr` (Linux 6.15), and that call bypassed a read-only
  rootfs. An independent review of this patch found it; the first draft had called it harmless. Measured with
  `read_only_rootfs` under the filter:

  | | filter alone | with this |
  |---|---|---|
  | direct `open(O_CREAT)` | EROFS | EROFS |
  | `open_tree_attr` clone, `attr_clr` = RDONLY | returns an fd | EPERM |
  | create through that clone | **a file in the rootfs** | not reached |

  So a filtered spec lists `process.capabilities`, every capability but this one (`_oci_capabilities_json`):
  `CapEff` reads `0000003fffdfffff`. Docker's default set leaves it out as well, and the calls it guards are
  denied anyway. The list stops at `CAP_AUDIT_READ` (Linux 3.16): runc logs a capability the kernel lacks at
  `level=warning`, into the log kavach reads as a runtime failure, so naming a newer one would fail every
  container on an older kernel. A policy with no filter gets no list, as before.
- **A payload exiting with stdin unread killed the host.** The write had no reader, and SIGPIPE's default is to
  die: rc 141 with `/bin/true` and 200,000 B, in a host that had not ignored the signal. SIGPIPE is held on the
  writing thread for the capture and consumed if a write raised it, so the process-wide disposition and the
  caller's mask are left as they were. The payload does not inherit the hold.
- **A payload could outlive `timeout_ms`.** All three below are one capture, shared by the process, OCI, gVisor,
  SY-agnos and WASM backends:
  - Writing while reading a large stdin (agnosai's report): kavach blocked writing stdin, the guest blocked
    writing stdout, and the deadline was checked only in the drain loop kavach never reached. stdin now goes out
    from inside that loop, non-blocking.
  - Closing stdout and stderr and carrying on: the drain ended at EOF, and the wait after it was blocking. A
    payload doing that under a 1000 ms deadline was still running 6 s later. It is now killed at 1004 ms.
  - Writing without pause: the deadline was read only on an idle pass, so a 1000 ms deadline fired at 2049 ms. It
    is read on every pass, and fires at 1033 ms.

  | echoing guest, 4 s deadline | 3.14.3 | 3.14.4 |
  |---|---|---|
  | 100,000 B | 61 ms | 55 ms |
  | 200,000 B | hangs | 100 ms |
  | 1 MiB | hangs | 479 ms |
  | 10 MiB | hangs | 600 ms |

  `config_stdin` has no size limit now; its comment and this capture's used to tell a caller to pass a large
  input by file. 1 MiB and 10 MiB come back cut to the 1 MiB stdout cap, as any output does.

### Added

- **WASM store limits:** `config_wasm_max_instances`, `config_wasm_max_tables`,
  `config_wasm_max_table_elements` and `config_wasm_max_memories`, each emitting the `-W` option of that name.
  0, the default, leaves the bound to wasmtime. `config_wasm_trap_on_grow_failure(cfg, on)`, on by default. Each
  limit was run under wasmtime 50.0.1 at its value and over it.
- `security_seccomp_deny_names()` and `security_seccomp_oci_arch()`.

### Known limits

- **The filter's strength depends on the runtime's libseccomp.** `open_tree_attr` is denied by number on the
  process backend, and on the OCI backend reads EPERM for want of a capability. A libseccomp older than 2.6.0
  may skip more of the mount API, each call of which needs the same capability;
  `test_oci_payload_observes_the_filter` reports what a host denies.
- **A foreign ABI kills the thread under runc, not the process.** libseccomp's bad-arch action is a thread kill,
  where kavach's own filter kills the process. The call never runs either way.
- **A caller that blocks SIGPIPE keeps one kavach raised.** It stays pending, as after the caller's own write, so
  unblocking it delivers it. The stdlib names no `rt_sigpending` to tell it from one the caller already had.
- **Not closed here, filed in `docs/development/issues/`:**
  - A container keeps every capability but CAP_SYS_ADMIN, and all of them with no filter, and `/proc` is neither
    masked nor read-only. The filter does not cover that, since it filters syscalls and not files. It matters
    most when kavach runs as root. Measured rootless; a run as root was not made.
  - gVisor's `seccomp_enabled` is still scored and not applied. runsc needs `--oci-seccomp`, and refuses
    `SCMP_ACT_KILL_PROCESS`; read from its source, since this machine has no runsc. A gVisor spec gains only
    `noNewPrivileges`.
  - sigil's TDX parser is unchanged: its fix is sigil's to ship and reaches kavach with a cyrius pin, and
    kavach's unwrap from 3.14.2 stays until then.
- crun was not run; kavach falls back to it only where runc is absent, and no crun is installed here.

### Tests

**1448 → 1596** on x86-64, with and without `CYRIUS_DCE=1`, and **1357 → 1453** on aarch64 under qemu, where the
payload group skips and the spec groups run. 12 more in `samay_integration`.

- **`test_oci_payload_observes_the_filter` runs a real container.** The test binary is a static ELF, so it copies
  `/proc/self/exe` into a rootfs and runc runs it as its own payload, which makes each probed call from inside
  and prints what happened. An unfiltered control run tells a filter's kill from a host that cannot start a
  container, and the group skips on the latter. This test is what found `open_tree_attr` passing: every spec
  assertion was green with that call open.
- **It skips an emulated build, because a control cannot see one.** The first push of this work failed CI's cross
  job with 29 assertions. With binfmt registered for qemu, runc ran the aarch64 test binary inside the container
  under qemu, and the control passed. The filter sees qemu's host calls, though, and qemu answers most guest calls
  itself, so only the calls it forwards were killed: reproduced by hand, with the same `unshare`, `setns`,
  `reboot` and `syslog` among them. The filter was not at fault. The group now reads the runtime's ELF machine, and
  skips when it is not this binary's.
- **On aarch64 the deny table's numbers cannot be handed to `syscall()`.** That failure was also hiding the next
  one, in the native job, which is skipped while the cross job fails. A variable number goes through cyrius's
  ESYSXLAT stub as an x86 number, so native 39, 41 and 280 ran `getpid`, `socket` and `utimensat`. The probe now
  uses `SYS_UMOUNT2` and `SYS_PIVOT_ROOT`, and an `svc` by hand for `bpf`, which has no stdlib name and no route
  through the stub. Checked row by row under `qemu-aarch64 -strace`, which is how a wrong immediate in that `svc`
  was caught before it was pushed: it ran `geteuid`.
- **The capture's tests use real payloads** (`/bin/cat`, `/bin/sleep`, `yes`, `wc`), so they need no wasmtime. A
  regression of the SIGPIPE fix ends the test binary with rc 141, since SIGPIPE is left at its default there.
- **Each WASM limit runs at its value and over it**, so neither half passes on a run that failed for another
  reason.

45 mutations, each judged against a no-op control: 42 caught. The first pass counted every one as caught, because
one test fails in any copy of the tree under `/tmp`. Reading it against the control showed two real gaps
(input left when both streams close; the write end surviving a deadline kill), which now have tests, and one
flaky test, the busy pipe, now made deterministic with four writers and caught 4 of 4. The two that survive each
remove one term from the spec's buffer size: the fixed slack covers either alone today, and `pos >= cap` refuses
the spec if it stops doing so. The third, removing the emulated-build skip, cannot fail on x86-64, and the CI run
above is what it looks like where it can.

An independent review of the patch found the `open_tree_attr` write-through above, and a regression in the first
draft (the deny table published before it was filled, so a concurrent first caller could compile a partial
filter). Both are fixed.

### Verified

- Replayed CI on the tree: lock, symbols, fmt, lint (0), vet, DCE build, bundle freshness, bundle compile, smoke,
  tests, fuzz, the aarch64 and agnos builds, and the aarch64 suite under qemu. All pass. `cyrius audit` exits 1
  on 3.14.3 and here, on the older undocumented-function count, and is not a CI gate.
- **stiva against this tree**, from a scratch copy (`CYRIUS_LOCAL=kavach`): all six suites and 102 smoke
  assertions pass, unchanged, and a real `stiva run` went from `NoNewPrivs: 0`, `Seccomp: 0` with `mount`
  succeeding to `NoNewPrivs: 1`, `Seccomp: 2` with `mount` exiting 159, reported as the payload's own exit.
- Not run: crun, runsc, a run as root. **A real aarch64 container has not run here:** the numbers were checked under
  qemu, but the kills on aarch64 are first exercised by CI's native job.

### Performance

`scripts/bench-ab.py 3.14.3 .`, 5 interleaved rounds pinned to one CPU, 30 benchmarks. 28 ranges overlap, which
reads as no measured change, among them `process_exec_echo` (2.703 → 2.687 ms) and `process_exec_confined`
(2.721 → 2.685 ms), so the deadline read on every pass and the reap after EOF cost a payload nothing.

| bench | 3.14.3 | 3.14.4 | |
|---|---|---|---|
| `config_builder_full` | 112 ns | 119 ns | +6.2 %: `config_new` zeroes five more fields |
| `code_scan_large_ac` | 521.49 µs | 506.81 µs | -2.8 %: code this release did not touch; read as layout |

Two benchmarks are new, since neither path was measured before, so they have no 3.14.3 row:
`process_exec_stdin_1mib` (12.382 ms, with an exec's 2.7 ms in it) and `oci_spec_filtered` (47.5 µs). A real
container under runc took 30 ms with no filter and 30 ms with one, median of 8 through `sandbox_exec_argv`, so the
filter's cost does not show against the run. The release row is in `benches/bench-history.csv`.

## [3.14.3] — 2026-11-06

Real argv for a caller that holds it. `sandbox_exec` and `sandbox_spawn` take one string and split it
on spaces and tabs, so an argument could hold neither and an empty one vanished. stiva, which holds
real argv and had to flatten it to call kavach, printed an empty line for
`run IMG -- /bin/sh -c 'echo one; echo two'`. This is additive: a command string is split as before.

### Added

- **`sandbox_exec_argv(sandbox, argv)` and `sandbox_spawn_argv(sandbox, argv, log_path)`.** `argv` is a
  vec of cstr, and each element reaches the payload as one argument. The process, OCI and gVisor
  backends and spawn all deliver it as given.
  - **Only the payload's argv changes.** The runtime guard and the audit chain read the elements
    joined with spaces, so what the string form refuses is refused here too. That includes a newline
    on the process backend and on spawn, and `is_safe_argument`'s other control characters.
  - **`argv[0]` must be a word: not empty, no space, no tab.** The guard's blocklist reads the first
    word of the joined text as the program, so an `argv[0]` of `/tmp/a b/bash` would have shown it `a`
    and then exec'd a file named `bash`.
  - **A backend that takes a command line refuses what it cannot carry.** Firecracker, WASM, SGX, SEV,
    TDX, SyAgnos and noop refuse an empty element or one holding a space or tab, rather than flatten it.
    Elements a join would not change run as they always did.
  - **OCI without a rootfs.** An argv call gets real `process.args` there too. The string form's
    `/bin/sh -c` wrapper would have handed the arguments to a shell to parse.

### Changed

- **`SANDBOX_SIZE` 48 → 56.** A sandbox carries the argv for the length of the call (`Sandbox_argv`),
  and it is cleared on every path out. Size a sandbox by the constant, never a number.

### Tests

**1415 → 1448** on x86-64, with and without `CYRIUS_DCE=1`, and **1357** on aarch64 under qemu.
Each delivery test reads what the payload received: a `printf` of `a  b`, an empty argument and a tab
prints `[a  b][][c\td]`, where a command string gives `[a][b][c][d]`. Six mutations were each caught:
delivery removed, the `argv[0]` check removed, string backends flattening, the no-rootfs wrapper kept,
and the argv left on the sandbox by exec and by spawn.

### Performance

`scripts/bench-history.sh` against the 3.14.2 row: `process_exec_echo` +7.0 % and `process_exec_confined`
+2.5 %, with the median row −4.7 %. Those two rows are not a regression. The change adds one field read
to that path, and interleaved on one pinned CPU over four rounds 3.14.3 is +0.8 % and +1.4 % (2.831 →
2.855 ms, 2.808 → 2.848 ms), inside the spread between rounds.

## [3.14.2] — 2026-11-02

The roadmap's open items, as far as this machine can take them. A TDX or SGX quote now has to
clear Intel's collateral: the platform's TCB level, the Quoting Enclave's identity, and the PCK
and root CRLs. A TDX quote also has to clear its RTMRs, so the TD's kernel and command line are
checked, not only its firmware. Checking TDX against real Intel data found that sigil 3.13.15
cannot parse a quote in Intel's layout at all, so kavach's TDX verification had never accepted a
real quote. kavach now parses those quotes itself, and it accepts Intel's sample from a real
platform as UpToDate. Against Intel's collateral sixteen months later, the same quote is refused
as OutOfDate; through 3.14.1 it would have passed. gVisor's and docker's own failures are now
diagnostics rather than the payload's stderr. On aarch64 a sandbox gets namespaces and a rootfs,
because the stdlib names `unshare` and `chroot`. Fetching the quote from a running guest (Gramine,
the TD quote) still needs SGX or TDX hardware and stays open. Results:

| | x86-64 | aarch64 under qemu |
|---|---|---|
| Arch host | 1284 → **1415** of 1415 | 1195 → **1324** of 1324 |
| Ubuntu 26.04 rootfs (uutils) | 1239 → **1356** of 1356 | 1155 → **1270** of 1270 |

### Breaking — a quote passes only with Intel's collateral, and a TD only with its RTMRs pinned

Through 3.14.1 `kavach_attest_quote` checked the signatures, the nonce and the measurement. A
genuine platform that Intel had since rated out of date, or whose PCK key it had revoked, passed.
For TDX only MRTD, the TD's firmware, was checked, so any kernel with any command line passed.
Both now fail closed:

- **`"the policy carries no collateral"`** for a policy without all five parts of
  `kavach_collateral_new()`.
- **`"the policy pins no RTMR0"`** (or 1, or 2) for a TDX quote under a policy that does not pin
  all three.

**Migration:**

1. Fetch the collateral from Intel's PCS (`api.trustedservices.intel.com`, the v4 `tcb`,
   `qe/identity` and `pckcrl` endpoints, under `/sgx/` or `/tdx/`) or from a PCCS. Pass each part
   as served:

   ```cyrius
   var c = kavach_collateral_new();
   kavach_collateral_tcb_info(c, tcb_body, tcb_len);          # {"tcbInfo":…,"signature":"…"}
   kavach_collateral_qe_identity(c, qe_body, qe_len);         # {"enclaveIdentity":…,"signature":"…"}
   kavach_collateral_signer_chain(c, chain_pem, chain_len);   # TCB-Info-Issuer-Chain, URL-decoded
   kavach_collateral_pck_crl(c, pck_crl_der, pck_crl_len);    # pckcrl?ca=platform|processor&encoding=der
   kavach_collateral_root_crl(c, root_crl_der, root_crl_len); # IntelSGXRootCA.der
   policy_attest_collateral(policy, c);
   ```

   Collateral expires: Intel's CRLs and TCB info carry a `nextUpdate` about 30 days out, and kavach
   refuses any part that is past it. kavach makes no network call.
2. For TDX, pin RTMR0 (TDVF's configuration), RTMR1 (the kernel) and RTMR2 (the command line and
   initrd) with `policy_attest_rtmr(policy, i, hex)`. RTMR3 is checked once pinned.
3. To pass a platform that is not UpToDate, name its status:
   `policy_attest_accept_tcb(policy, KAVACH_TCB_SW_HARDENING_NEEDED | …)`. Revoked is never
   accepted.

`AttestationResult` gains `tcb_status`, the platform's status (64 bytes, was 56). On a pass,
`details` names the statuses, for example
`"verified; TCB UpToDate, TDX module UpToDate, QE UpToDate"`. `ATTEST_PASSED` and
`ATTEST_PASSED_DEBUG`, which said what was not evaluated, are gone. `SandboxPolicy` is 160 bytes,
up from 136, with the three new fields appended. kavach's own SGX and TDX launchers still refuse a
policy that requires attestation, so no exec that ran through 3.14.1 is affected.

### Added — Intel's collateral: TCB level, QE identity, revocation (`src/attest_collateral.cyr`)

After the quote verifies to the policy's root, `kavach_collateral_check` checks the following, in
the order of Intel's QVL and google/go-tdx-guest:

- **The signing chain and its bodies.** The TCB Signing certificate chains to the policy's root.
  It signed the exact bytes of the TCB info's `tcbInfo` member and of the QE identity's
  `enclaveIdentity`. kavach evaluates only what it parses from those signed bytes, and refuses an
  envelope that carries a member twice. Each body must be current at `now` (`issueDate` ≤ now <
  `nextUpdate`) and be TCB info v3 or QE identity v2, for the right kind (`SGX`/`TDX`,
  `QE`/`TD_QE`).
- **The CRLs.** Each CRL's issuer name and ECDSA signature belong to its issuer: the PCK CA from
  the quote's chain, or the root. Each must be current. Neither may list the PCK certificate, its
  CA or the TCB Signing certificate.
- **The platform's TCB level.** The PCK certificate's SGX extension (OID 1.2.840.113741.1.13.1,
  read from its DER) gives the FMSPC, PCE-ID, 16 component SVNs and PCESVN. The FMSPC and PCE-ID
  must be the TCB info's, and the first level the platform meets gives its status. For TDX that
  level's TDX components must be met by the TEE_TCB_SVN, from byte 2 when the module's major
  version (TEE_TCB_SVN[1]) is above 0.
- **The TDX module.** With a major version above 0, the identity `TDX_<major>` must exist, its
  MRSIGNER must be MRSIGNERSEAM, and its masked attributes must match SEAMATTRIBUTES. The minor SVN
  selects its status. With major version 0, `tdxModule` applies.
- **The Quoting Enclave.** Its masked MISCSELECT and ATTRIBUTES, MRSIGNER and ISVPRODID must
  match the QE identity, and its ISVSVN selects its status.
- **The statuses.** The platform's, the module's and the QE's must each be accepted. Revoked
  never is.

The JSON is parsed with bayan into a growable arena that is reset per check. The certificates use
the attestation arena, now 128 KiB, so repeated verification does not grow the heap.

### Added — the TDX RTMRs

`policy_attest_rtmr(p, index, hex)` pins an RTMR to a list of 96-hex-digit values, and
`policy_attest_rtmr_list` reads one back. A TDX quote passes only when RTMR0, RTMR1 and RTMR2 are
pinned and each is on its list. RTMR3, which the guest extends at run time, is checked when pinned
(`"RTMR3 not in the allowlist"`). `merge_policies` pins any index either side pins, to the values
both allow. It keeps the accepted TCB statuses both sides accept, and either side's collateral.

### Fixed — kavach's TDX verification could not parse a real TDX quote

Intel's v4 quote puts the QE report, its signature, the QE auth data and the PCK chain inside
certification data of type 6, after the attestation key. sigil 3.13.15's `tdx_quote_parse` reads
the QE report straight after the key, so it returns 0 for every quote a real TD produces. This
was measured on Intel's sample from a real platform: sigil parses and verifies the matching SGX v3
sample, and refuses the TDX one. sigil's own TDX fixtures are synthesized without the wrapper,
which is why its tests pass.

`_attest_tdx_parse` tries sigil's parse first. When that fails, the quote is v4, and the type-6
data runs exactly to the end, kavach parses a copy without the 6-byte header. No signature covers
those bytes. The real sample then verifies to Intel's root and clears Intel's collateral. The
issue is filed for sigil, with a request for v5 quotes too:
`docs/development/issues/2026-11-02-sigil-tdx-quote-type6-wrapper.md`.

### Fixed — runsc's and docker's own failures read as the payload's

Since 3.13.2 these runtimes' stderr reached the result, and through it the externalization gate.
A runtime error could then read as a finding and fail the exec as "externalization blocked", as
runc's did before OCI took `--log` (3.9.2).

- **gVisor.** runsc now runs with `--log <file>`, a file in the OCI state directory. runsc reports
  each failure of its own through `util.Errorf`/`Fatalf` (runsc/cmd/util/util.go): the message
  goes to stderr, a JSON line goes to the `--log` file, and Fatalf exits 128. runsc's internal
  logs go nowhere unless `--debug-log` asks (runsc/cli/cli.go). So a non-empty log means runsc
  failed, and the exec returns `"gVisor runtime run failed: <msg>"` as a diagnostic. This is read
  from runsc's source: there is no runsc on this machine, and running a downloaded one was refused.
  The tests drive a stand-in that does what the source does.
- **SY-agnos (docker, podman).** `docker run` prints its own errors (`docker: Error response from
  daemon: …`) on the stderr the container's goes to, and exits 125, 126 or 127. Measured on docker
  29.9.2, a missing image, a refused `--memory 1m` and a missing entrypoint each reached the result
  as the payload's stderr. A payload that exits 127 itself looks the same. The run is now
  `create`, then `start -a -i` with the payload's stdin and the rest of the deadline, then
  `inspect --format {{.State.Error}}`, then `rm --force`:
  - a failed create is `"sy-agnos: container create failed: …"`;
  - a container that never started (`.State.Error` set) is `"sy-agnos: container start failed:
    …"`;
  - a payload's own 127 stays the payload's.

  An inspect that fails is a diagnostic too, since the stderr cannot then be shown to be the
  payload's.
- **`sy_agnos_set_image(name)` / `sy_agnos_image()`** (new) run another image: a mirror, a pinned
  digest or a local build. The default stays `ghcr.io/maccracken/agnos:latest`.

### Changed — aarch64 gets namespaces and a rootfs

`security_create_namespace` calls `sys_unshare`, and `_spawn_enter_rootfs` calls `sys_chroot`.
The stdlib has named both in both Linux peers since the 6.6.14 pin. Through 3.14.1 both refused
on aarch64: kavach's x86-64 272 and 161 run as `kcmp` and `sethostname` there, and the native
numbers are not kavach's to write (ADR-007). `src/sys_security_syscalls.cyr`, which held those two
x86-64 numbers, is deleted. That takes `SYS_UNSHARE` and `SYS_CHROOT_NR` out of the bundle;
`SYS_UNSHARE` is the stdlib's. The CI security scan now allows a `SYS_*` declaration only in
`src/kernel_audit.cyr`. An aarch64 build traced under `qemu-aarch64 -strace` issues `chroot(…)` and
`unshare(…)`. qemu-user refuses `unshare(CLONE_NEWUSER)` in its multi-threaded process (EINVAL),
so the namespace and rootfs tests run fully only on the native `ubuntu-26.04-arm` job.

### Tests

131 more assertions (1284 → 1415 on x86-64).

- **The collateral, on generated vectors.** `scripts/gen-collateral-vectors.py` writes
  `tests/attest_collateral_vectors.cyr`: SGX v3 and TDX v4 quotes in Intel's layout under a test
  root, with TCB info, QE identity and CRLs. There is one quote per branch: each TCB status, a
  platform below every level, a PCESVN that alone drops a level, a QE out of date, a revoked PCK
  certificate, a TDX module out of date, a missing or foreign TDX module identity, and a debug
  guest. The collateral variants cover forged, edited, stale, wrong-kind, wrong-version,
  duplicate-member, foreign-root and foreign-issuer cases.
- **Real Intel data** (`tests/data/`, from dcap-qvl's MIT-licensed samples, with provenance and
  checksums):
  - the SGX quote is ConfigurationAndSWHardeningNeeded on 2025-06-20, refused by default and
    affirmed when that status is accepted;
  - the TDX quote is UpToDate throughout on 2025-06-20, and OutOfDate against the 2026-10-08
    collateral;
  - another FMSPC's collateral is refused, and so is the test root;
  - the TDX sample file has 70 bytes of capture padding after the quote, and the padded file is
    refused.
- **The RTMRs and merges:** each unpinned and off-list index, and RTMR3.
- **The runtime diagnostics:** stand-ins for runsc's failure and for each docker failure, and the
  real docker on this host. The real-docker test imports an empty image, so nothing is pulled,
  and checks a failed start and a refused create; when `ubuntu:24.04` is present it also checks a
  payload's own exit 7 and 127. Without docker the test says so and stops.
- **aarch64:** `rootfs_entry_confines_to_the_root` replaces `aarch64_refuses_unnamed_calls`. In a
  child it makes a user and mount namespace, enters a one-file root, and sees the marker at `/`
  and no `/etc`. A host that refuses namespaces must refuse cleanly.
- **Mutants of the collateral check, each caught (20):** CRL revocation ignored, FMSPC unchecked,
  every status accepted, a body's signature unchecked, TDX components compared from byte 0, RTMRs
  unchecked, the module signer unchecked, QE attributes unchecked, a CRL's window unchecked, the
  signing chain unchecked, duplicate members accepted, the TCB info's window unchecked, a CRL's
  issuer unchecked, any certification type unwrapped, RTMR pins not required, the first QE level
  always taken, PCESVN unchecked, the root CRL's second serial ignored, collateral not required,
  and the QE identity's kind unchecked. The first pass left five standing. They exposed a test bug
  of mine: an early return compared the TDX quote's length after it had been corrected, so the
  real TDX checks never ran. The other gaps were a duplicate-member body that was not
  NUL-terminated and two missing vectors (QE attributes, PCESVN). All five are caught now.
- The sigil fixtures (`tests/attest_vectors.cyr`) stay for the signature paths, P-384 among them,
  and for the refusals before the collateral.

### Verified

- **The release tree (cyrius 6.7.18):**
  - the Arch host: 1415 of 1415 on x86-64 with seccomp loaded and the real docker, and 1324 of
    1324 on aarch64 under qemu-aarch64 11.1.3;
  - the Ubuntu 26.04.1 rootfs (non-root, user namespace and chroot): 1356 of 1356 on x86-64 with
    uutils 0.8.0, and again with Ubuntu's uutils 0.10.0; 1270 of 1270 on aarch64 under 26.04's
    qemu 10.2.1;
  - also: `tests/samay_integration.tcyr` (12 of 12), the fuzz harness, the smoke banner on x86-64
    and aarch64, the agnos build, `cyrius fmt --check` (no drift), `cyrius lint` (0 warnings),
    `cyrius vet`, `scripts/check-symbols.py`, and the CI security scan.
- **The bundles:** `cyrius distlib --all` is idempotent and leaves both sidecars as they were (16
  and 13 leaves). Both compile with only their sidecar's stdlib. The sidecar-only consumer and the
  README's consumer build and run.
- **`cyrius deps --locked`** passes; `cyrius.lock` is unchanged.
- **Not yet run:** this release on GitHub Actions, including the namespace and rootfs tests on the
  native `ubuntu-26.04-arm` job, which is their first native aarch64 run.

### Performance

**The release tree against 3.14.1, both on cyrius 6.7.18:** `scripts/bench-ab.py 3.14.1 .`, 5
interleaved rounds per side, pinned to one CPU.

- **19 of the 29 shared benchmarks overlap: no measured change.** That includes every exec row
  (`process_exec_echo` 2.683 → 2.708 ms, `process_exec_confined` 2.722 → 2.708 ms,
  `process_exec_large_output` 124.74 → 124.76 ms), the scanners and the gate.
- **`attest_sgx_quote` 52.76 → 116.60 ms (+121%), the cost of the collateral.** On top of
  sigil's three verifications come five more ECDSA P-256 verifications: the signing chain, the
  two signed bodies and the two CRLs. The root CRL is verified once for both of its serials; a
  first version that verified it twice ran at about 125 ms. The JSON parse and the TCB-level
  walk are small beside those. The new `attest_tdx_quote`, in Intel's layout through every check,
  is 96.4 ms. `attest_tdx_quote_p384` overlaps (49.24 → 49.31 ms): it verifies as before, then
  stops at the collateral.
- **The policy grew from 136 to 160 bytes, and `policy_new` zeroes it:** `policy_strict_create`
  45 → 51 ns (+13.3%), `merge_policies_plain` and `merge_policies_landlock` +5.9% (204 → 216 ns,
  340 → 360 ns), `config_builder_full` 104 → 108 ns (+3.8%).
- **Faster, in code this release does not touch:** `http_allowlist_hit` 76 → 70 ns (−7.9%),
  `http_path_extract` 108 → 101 ns (−6.5%), `http_allowlist_miss` 85 → 82 ns (−3.5%) and
  `ct_streq_64` −1.5%. `cgroup_wrap_argv` is +1.7%. These are layout, not a change.
- The `3.14.2` rows in `benches/bench-history.csv` are the release run
  (`scripts/bench-history.sh 3.14.2`, pinned). Against the `3.14.1` rows they agree:
  `attest_sgx_quote` +118%, `policy_strict_create` +11%, the `http_*` rows −6.5% and −7.9%, and
  `audit_chain_record_to_tmpfs` +6.2%, which overlaps in the A/B (−2.2%).
- **Binary sizes** of `src/main.cyr` with `CYRIUS_DCE=1`: x86-64 2,162,552 → 2,239,480 (+3.6%);
  agnos 2,118,320 → 2,195,248 (+3.6%); aarch64 4,353,480 → 4,356,760 (+0.1%). Without DCE, x86-64
  is 3,792,760 → 3,841,016 (+1.3%).

## [3.14.1] — 2026-11-02

The `basic` seccomp filter admits a socket write again, and the toolchain moves to cyrius 6.7.18
with the newest release of every dependency: sigil 3.13.15, ai-hwaccel 2.5.6 and samay 1.5.1.
Since cyrius 6.6.16 the stdlib writes every socket with `sendto`. The filter now admits that call
in the one shape that is a write, plus the `fcntl` and `poll` a deadline needs, and still kills
everything else, so a native TLS client runs under it. 6.7.18's new lint check found a stderr
message that dropped its last byte. On x86-64, 6.7.18's DCE now removes dead code instead of
NOPing it, and `src/main.cyr` is 36% smaller. Results:

| | x86-64 | aarch64 under qemu |
|---|---|---|
| Arch host | 1242 → **1284** of 1284 | 1170 → **1195** of 1195 |
| Ubuntu 26.04 rootfs (uutils) | 1197 → **1239** of 1239 | 1130 → **1155** of 1155 |

### Fixed — the `basic` seccomp filter killed a socket write ⚠

Since cyrius 6.6.16 (its CVE-74 fix), every stdlib socket write is
`sendto(fd, buf, n, MSG_NOSIGNAL, NULL, 0)`. That covers `sock_send`, `sock_send_all`, the async
writers, and sandhi, http and native TLS through them. A deadline-bound socket read or write also
sets `O_NONBLOCK` with `fcntl` and waits with `poll` (cyrius 6.6.13). The allowlist of
`security_create_basic_seccomp_filter()` had none of those, so from 3.13.3 a process that loaded
the filter on itself died of SIGSYS on its first socket write. No spawn path loads that filter,
and no first-party project calls it.

The design is the one the issue measured
(`docs/development/issues/archived/2026-10-02-basic-seccomp-kills-native-tls-writes.md`). The miss
action is still `KILL_PROCESS`.

- **`sendto` only with no destination.** `dest_addr` must be NULL in both of its 32-bit words and
  `addrlen` 0. On a connected socket that is exactly `write(2)`, so the filter admits no new reach;
  it still refuses a datagram to an address, and `MSG_FASTOPEN`, which needs one. The flags are
  left free: `MSG_NOSIGNAL`, `MSG_DONTWAIT` and `MSG_OOB` reach nothing new.
- **`fcntl` only `F_GETFL` and `F_SETFL`**, so no `F_DUPFD`, locks, leases or owners.
- **`poll` (x86-64 only) and `ppoll`**, unconditionally: each reads and writes only the caller's
  own pollfd array.
- **The filter is 40 instructions on x86-64 and 37 on aarch64, was 27 and 25.** The plain
  allowlist JEQs jump to ALLOW, then the `sendto` and `fcntl` argument checks, then RET KILL and
  RET ALLOW. The architecture check's x32 branch lands on the new KILL. `_seccomp_build`, whose
  only caller this was, is gone; the four `struct seccomp_data` argument offsets it reads are named
  in `BpfConst`.
- **Measured with 3.14.0's filter against 3.14.1's,** each loaded by a forked child holding one end
  of a socketpair:

  | the child does | 3.14.0 | 3.14.1 |
  |---|---|---|
  | `sock_send_all(fd, "abc", 3)` | SIGSYS | 3 |
  | `sendto(fd, …, MSG_NOSIGNAL, NULL, 0)` | SIGSYS | 3 |
  | `fcntl` `F_GETFL`, `F_SETFL \| O_NONBLOCK` | SIGSYS | runs |
  | `ppoll` for `POLLOUT` | SIGSYS | 1 |
  | a native TLS 1.3 client: handshake, 40000 bytes each way, close, under a deadline | SIGSYS | byte-exact |
  | `sendto` to an address; NULL with `addrlen` 16; a pointer with only its high word set | SIGSYS | SIGSYS |
  | `fcntl(fd, F_DUPFD, 10)` | SIGSYS | SIGSYS |

  Unfiltered, each refused shape returns, and NULL with `addrlen` 16 even sends, since the kernel
  ignores the length. The filter is what refuses them.

### Fixed — a stderr message dropped its last byte

`kavach_syserr_print` wrote `"kernel module not loaded: "`, 26 bytes, with a length of 25, so
the message ran straight into the module's name. cyrius 6.7.18's lint compares a write's length
with its literal and flagged it (`src/sys_error.cyr`). It is the only one in `src/`.

### Changed — cyrius 6.7.9 → 6.7.18, with the newest sigil, ai-hwaccel and samay

- **`cyrius = "6.7.18"`**, the newest cyrius.
- **`[deps.sigil]` 3.13.11 → 3.13.15**, the 6.7.18 snapshot's sigil (hazard 4) and also sigil's
  newest tag.
- **ai-hwaccel 2.4.2 → 2.5.6 and samay 1.2.0 → 1.5.1**, the newest tags of each (checked with
  `git ls-remote`). samay 1.5.1 pins ai-hwaccel 2.5.6 and bayan 1.11.1, the versions kavach
  resolves.
- **`cyrius.lock`: 76 → 83 stdlib files.** bayan 1.11.1, the snapshot's fold, includes seven
  `lib/unicode/` files: case folding, categories and normalization tables, and a decoder. bayan's
  repo has an open issue about its bundle carrying those tables into every binary. `[deps]` is
  unchanged.
- **Binary sizes** of `src/main.cyr`:

  | | 3.14.0 | 3.14.1 |
  |---|---|---|
  | x86-64 | 3,386,808 | **2,162,552** (−36%) |
  | agnos | 3,342,520 | **2,118,320** (−37%) |
  | aarch64 | 3,869,728 | **4,353,480** (+12.5%) |

  On x86-64, 6.7.18's DCE removes the unreachable code instead of NOPing it ("1629870 bytes of
  dead code eliminated"). On aarch64 it still declines ("aarch64 has no compaction repair model
  yet") and carries the larger bayan and sandhi. Static data falls from 986,016 to 664,000 bytes
  on x86-64: sigil 3.13.15 no longer keeps a 256 KiB static buffer, and its "array local over the
  per-fn frame budget" warning is gone.
- **The warnings:** no `duplicate fn` and no `undefined` in any build. What is left is the sigil
  stdlib-leaf note and the static-data size. `cyrius fmt --check` finds no drift on 6.7.18.
  `cyrius lint` has one new check, which found the stderr length above. Under `CYRIUS_DCE=1`,
  6.7.18 no longer refuses to lint `src/backend_oci.cyr` and `src/backend_sy_agnos.cyr`; CI keeps
  linting without DCE, and its comment says so. `scripts/check-symbols.py` passes, and both
  sidecars are unchanged.
- **Without DCE** (CI builds with `CYRIUS_DCE=1`), x86-64 `src/main.cyr` grows instead:
  3,386,840 → 3,792,760 bytes. Most of the growth is bayan 1.9's Unicode tables (about 308 KB of
  literals), which the bundled `lib/sigil.cyr` reaches through its own include of `lib/bayan.cyr`.
  So they are in every binary, DCE or not, though kavach calls no bayan function.
- **What 6.7.10–6.7.18 changes, read from cyrius's changelog and checked against the two
  snapshots and a build:**
  - the stdlib's socket write is still `sendto(…, MSG_NOSIGNAL, NULL, 0)`, its socket read
    `read`, and its readiness wait `poll` (`ppoll` on aarch64). Native TLS adds only
    `clock_gettime` and `getrandom`, so the filter above covers those paths;
  - two calls outside the filter, neither on a path kavach takes under it: on aarch64,
    `sys_dup2(fd, fd)` now asks `fcntl(F_GETFD)`, and `thread_local`'s foreign-TLS mode calls
    `getpid` in a fork child;
  - 6.7.11 adds cyrlint's write-length rule (the stderr fix above), 6.7.12 removes `cyrius tests`
    (CI does not use it), and 6.7.14 makes `CYRIUS_DCE=1` compact past 4,096 dead runs (the x86-64
    shrink);
  - sigil 3.13.12 shrinks its static data, and 3.13.14 serves crypto from a pool of 64 lanes, so a
    65th concurrent ECDSA verify is refused. `tls_native_close` now wipes the context's secrets;
  - 376 new public names, none of them a kavach name. `scripts/check-symbols.py` does not parse
    `const`, which the stdlib uses more each release; a `const` that collides with a kavach `var`
    is a compile error, not a silent one;
  - security fixes CYRIUS-2026-0036 to 0050. Those in code kavach builds:
    - sigil's Poly1305 accepting forged records when threads shared a lane (0040);
    - X.509 nameConstraints ignored (0042);
    - unbounded HPACK in sandhi (0044);
    - `file_write_atomic`'s temp briefly readable (0047);
    - `http_get` with no deadline (0049).
### Tests

42 assertions are new, all for the basic filter.

- **`basic_seccomp_filter_shape` (rewritten)** pins all 40 or 37 instructions: the counts, every
  plain JEQ's target, the `sendto` and `fcntl` checks with each load offset, value and jump, and
  the KILL that the x32 branch lands on.
- **`basic_seccomp_admits_write_shaped_calls` (new)** loads the real filter in a forked child for
  each shape in the table above. The shapes it must refuse each have an unfiltered control.
- **`basic_seccomp_admits_a_tls_client` (new)** is the issue's acceptance test, ported from its
  probe: a native TLS 1.3 client under the filter, with a deadline, against a server in the parent.
- On a host that refuses seccomp (qemu-user) the two live tests say so and stop, as the other
  seccomp tests do. They ran on the Arch host and in the 26.04 rootfs.
- **Mutants, each caught:**
  - against 3.14.0's basic filter, 28;
  - `dest_addr`'s high word not checked: 2;
  - `addrlen` not checked: 2;
  - any `fcntl` command allowed: 2;
  - `ppoll` dropped: 4;
  - `sendto` allowed unpinned: 6.

### Verified

- **The release tree (cyrius 6.7.18):**
  - the Arch host: 1284 of 1284 on x86-64 with seccomp loaded, and 1195 of 1195 on aarch64 under
    qemu-aarch64 11.1.3;
  - the Ubuntu 26.04.1 rootfs (non-root, user namespace and chroot): 1239 of 1239 on x86-64 with
    seccomp loaded and 1155 of 1155 on aarch64 under 26.04's qemu 10.2.1, with uutils 0.8.0; on
    x86-64 also with Ubuntu's uutils 0.10.0;
  - also: `tests/samay_integration.tcyr` (12 of 12), the fuzz harness, the smoke banner on x86-64
    and aarch64, the agnos build, and the CI security scan.
- **The bundles:** `cyrius distlib --all` leaves both sidecars as they were (16 and 13 leaves), and
  both compile with only their sidecar's stdlib. Each sidecar-only consumer runs on the host and
  in the 26.04 rootfs: the base bundle's audit chain and capture, and the confine bundle's capture.
  So does the README's `[deps.kavach]`-only consumer.
- **CI's dependency steps, in a copy of the tracked files:** `cyrius deps --locked` passed;
  `cyrius deps --verify` passed 83 of 83, and `cyrius deps` left the committed lock unchanged.
- **3.14.0 on GitHub Actions**, the image this release keeps:
  - 1195 of 1195 on `ubuntu-26.04` x86-64 with seccomp loaded;
  - 1128 of 1128 under its qemu;
  - 1186 of 1186 natively on `ubuntu-26.04-arm` with seccomp loaded.
- **Not yet run:** this release on GitHub Actions. The native aarch64 run there is the first
  native run of the new filter; qemu-user refuses seccomp.

### Performance

**The release tree on cyrius 6.7.18 against 3.14.0 on 6.7.9:** `scripts/bench-ab.py 3.14.0 .`, 7
interleaved rounds per side, pinned to one CPU. The filter change reaches no benchmark, so every
delta comes from the toolchain and the dependencies.

- **21 of the 29 benchmarks overlap: no measured change.** That includes the exec rows:
  `process_exec_echo` 2.717 → 2.806 ms, `process_exec_confined` 2.734 → 2.765 ms and
  `process_exec_large_output` 123.5 → 124.2 ms.
- **Three are faster, with separate ranges:** `cgroup_wrap_argv` 378 → 358 ns (−5.3%),
  `gate_clean_output` 342.1 → 336.1 µs (−1.7%) and `code_scan_large_ac` 517.0 → 511.6 µs (−1.0%).
- **Five are slower, with separate ranges:**
  - `http_path_extract` 101 → 108 ns (+6.9%);
  - `merge_policies_plain` 198 → 204 ns (+3.0%);
  - `http_allowlist_hit` 74 → 76 ns (+2.7%);
  - `merge_policies_landlock` 333 → 338 ns (+1.5%);
  - `http_allowlist_miss` 83 → 84 ns (+1.2%).

  `http_path_extract` and `merge_policies_plain` are the two short paths that moved at 3.13.3
  too (a byte loop and an `alloc`). Not traced.
- The `3.14.1` rows in `benches/bench-history.csv` are the release run
  (`scripts/bench-history.sh 3.14.1`, pinned). Against the `3.14.0` rows they agree in direction:
  `cgroup_wrap_argv` −6.7%, `http_path_extract` +4.9%, `merge_policies_plain` +6.0%, the rest
  within ±4.3%.

## [3.14.0] — 2026-11-02

kavach runs uutils coreutils, and CI runs on the current Ubuntu LTS. Since 3.12.7 a pinned exec
named its program `/dev/fd/N`. uutils, Ubuntu's coreutils since 25.10, then refused to run
(`coreutils: unknown program 'N'`, or with Ubuntu's own patch "Requested utility `N` does not
match executable name"). So every uutils payload, `/bin/echo` and `/bin/cat` among them, exited 1.
The pinned exec now goes through `/proc/self/fd/N`, which runs the same file. 3.13.3 worked around
the CI failure by moving CI back to Ubuntu 24.04; 3.14.0 removes that pin and puts every job on
`ubuntu-26.04` / `ubuntu-26.04-arm`. Two tests that passed on uutils without testing what they
claimed now test it. The toolchain moves from cyrius 6.6.20 to 6.7.9, with sigil 3.13.11 and
samay 1.2.0. Results:

| | x86-64 | aarch64 under qemu |
|---|---|---|
| Arch host (GNU coreutils) | 1230 → **1242** of 1242 | 1158 → **1170** of 1170 |
| Ubuntu 26.04 rootfs, uutils 0.8.0 and 0.10.0 | 44 failed → **1197** of 1197 | 35 failed → **1130** of 1130 |

### Fixed — a pinned exec could not run uutils coreutils (Ubuntu 25.10 and later) ⚠

ADR-005 §H4 (3.12.7) pins a payload's binary in the parent as an `O_PATH` fd, and the child ran
`execveat(fd, "", argv, envp, AT_EMPTY_PATH)`. The kernel records that program as `/dev/fd/N` in
`AT_EXECFN`. uutils' multicall binary (`src/common/validation.rs`, `binary_path`, 0.8.0 and 0.10.0)
takes its utility name from `AT_EXECFN`. It falls back to argv[0] only when the two basenames
match, when `AT_EXECFN` starts with `/proc/`, or when the file is a `#!` script. So a pinned
`/bin/echo` ran as utility `N`. Ubuntu's 0.10.0 build adds a patch
(`require-utility-to-be-invoked-at-matching-path.patch`): that name must also equal the basename
of `readlink /proc/self/exe`.

- **`kv_exec_pinned` first runs `execve("/proc/self/fd/N", argv, envp)`.** A procfs fd entry is a
  magic link to the open file, not to a path, so the same inode runs and the H4 guarantee holds.
  The kernel records a `/proc/` name, so uutils takes argv[0] (`/bin/echo` → `echo`), which is
  also `/proc/self/exe`'s basename.
- **It goes through `/proc` only when that is safe.** `/proc/self/fd` must be a real procfs
  (`statfs` magic `0x9fa0`), and the link must open to the pinned inode (`st_dev` and `st_ino`).
  `#!` scripts stay on the fd exec, because their interpreter has to reopen the name after the
  close-on-exec fd is gone; uutils accepts an interpreter run for a `#!` file. When `/proc` is
  missing, is not procfs, or the `execve` fails, the child falls back to the `execveat` path
  unchanged. The new code makes only syscalls, as the child must, and is compiled out on agnos.
- **A child that enters a rootfs already execs by path (ADR-005),** so a planted
  `/proc/self/fd/N` in a rootfs never reaches this code. The procfs and inode checks are there
  regardless.
- **Measured in an Ubuntu 26.04.1 base rootfs** (`ubuntu-base-26.04.1-base-amd64`, sha256
  `a496a960…`). The suite ran as a non-root uid with a user namespace and chroot, the image's
  dash, no wasmtime, and both uutils builds. 0.8.0 is the image's own; 0.10.0-1ubuntu2~26.04.1,
  from 26.04's updates, carries Ubuntu's patch.

  | run | before (3.13.3's exec) | after |
  |---|---|---|
  | x86-64, uutils 0.8.0 | 1117 of 1161 (44 failed) | 1197 of 1197 |
  | x86-64, uutils 0.10.0 | 1117 of 1161 (44 failed) | 1197 of 1197 |
  | aarch64 under 26.04's qemu 10.2.1, uutils 0.8.0 | 1075 of 1110 (35 failed) | 1130 of 1130 |
  | aarch64 under qemu 10.2.1, uutils 0.10.0 | — | 1130 of 1130 |

  The before failures are CI's: the same 44 assertions, by message, as the x86-64 job on
  `ubuntu-26.04`, and the 35 of its qemu job.
- **Both bundles run against uutils too.** Each sidecar-only consumer, built on 6.7.9 (the base
  bundle's audit chain and `confine_capture` of `/bin/echo`, and the confine bundle's capture),
  gives the same output on the host and in the 26.04 rootfs.

### Changed — CI runs on Ubuntu 26.04, every job

- **`ubuntu-26.04` for the four x86-64 jobs and `release.yml`'s release job; `ubuntu-26.04-arm`
  for the native aarch64 job.** 3.13.3 had moved CI back to `ubuntu-24.04` instead of fixing the
  exec, and the native job was already on `ubuntu-24.04-arm`. The labels are named, not
  `ubuntu-latest`: GitHub moves that label from 24.04 to 26.04 between 2026-10-19 and 2026-11-19,
  so during the move it hands out either image.
- **The lock check is real.** CI ran `cyrius deps`, which rewrites `cyrius.lock`, and then
  `cyrius deps --verify`, so it verified the lock it had just written. A new first step,
  `cyrius deps --locked` (cyrius 6.7.6), resolves the pinned tags and compares them with the
  committed lock, writes nothing, and fails on any difference. On a copy of the tree it passed,
  and it failed with exit 1 on one altered hash. `release.yml`, which publishes the lock, runs it
  too.
- The qemu job's note names 26.04's qemu, 10.2.1.

### Changed — cyrius 6.6.20 → 6.7.9, with sigil 3.13.11 and samay 1.2.0

- **`cyrius = "6.7.9"`; `[deps.sigil]` 3.13.10 → 3.13.11**, the 6.7.9 snapshot's sigil (hazard 4).
- **samay 1.1.7 → 1.2.0**, the release pinned to 6.7.9. It pins bayan 1.5.13 and ai-hwaccel
  2.4.2. **ai-hwaccel stays 2.4.2**: no ai-hwaccel release is pinned to 6.7.9 (2.4.2 is 6.6.20's;
  2.5.x are 6.7.18's), and 2.4.2 is the one samay 1.2.0 itself uses.
- **`cyrius.lock`:** 76 stdlib files, the same set. The four commit pins move to the new tags.
  The 6.7.9 snapshot adds and removes no module, so `[deps]` is unchanged.
- **No new warning:** 0 `duplicate fn` and no `undefined` in `src/main.cyr`, the suite, the
  benchmarks, the fuzz harness and the aarch64 and agnos builds. The same three warnings as
  before. `cyrius fmt --check` finds no drift on 6.7.9. `cyrius lint` gives 0 warnings in 47
  files. `scripts/check-symbols.py` passes.
- **What 6.6.21–6.7.9 changes, read from cyrius's changelog and checked by diffing the two
  snapshots:**
  - new reserved words: `trait`, `const`, `true`/`false`, `do`, `dyn` (kavach uses none as a name);
  - `!` is an operator;
  - stricter arity and type checks, which kavach's code passes;
  - from 6.7.9 the stdlib's `_proc_child_guard`, which `kv_exec_capture` calls, also resets
    SIGXFSZ and the signal mask in the child;
  - `cyrius deps --locked` (above);
  - sigil 3.13.11 wipes its decoded PEM and its SHA-2 contexts.
- **Binary sizes** of `src/main.cyr`: x86-64 3,380,944 → 3,386,808 bytes, aarch64 3,872,064 →
  3,869,728, agnos 3,336,632 → 3,342,520.

### Tests

Twelve assertions are new. Two tests changed because they passed on a uutils host without
testing what they claimed.

- **`exec_pin_names_the_program_through_proc` (new):**
  - `/proc/self/fd/N` is built correctly (fd 9, 1023 and 0);
  - an ELF runs through `/proc/self/fd`;
  - the procfs exec declines a `#!` script, which the pinned exec still runs;
  - `/bin/sh` run under `LD_SHOW_AUXV=1` shows glibc's loader reporting a `/proc/self/fd/` name
    for `AT_EXECFN`, not `/dev/fd/`. On a host whose loader prints no auxv (not glibc) that part
    says so and skips; on the Arch host and in the 26.04 rootfs it ran.
- **`exec_pin_survives_a_binary_swap`:**
  - Before: it copied `/bin/true` and `/bin/false` to random names. On a uutils host both copies
    are the multicall binary, which picks its utility by name. The control, which expects exit 1
    from `false`, got exit 1 from uutils refusing the random name
    (`coreutils: unknown program 'kavach-h4-bin-…'`) and passed without running `false`.
  - Now: the stand-in is `/bin/true` under its own name, `true`, in a directory of its own, and
    the replacement is a `#!` script that exits 1. On a uutils host the pinned exec runs a real
    uutils binary, so the test covers this release's fix.
- **`capture_ends_a_full_stream`:**
  - Before: it read `head -c 300000 /dev/zero` and expected exit 141 (SIGPIPE). uutils 0.10's
    `head` exits 0 when its reader closes mid-stream, in a plain shell pipeline too
    (`head … | gnuhead -c 65535`). GNU's exits 141.
  - Now: the payload is the shell writing in an endless loop. Its reaction to a closed pipe is
    fixed (SIGPIPE at its default, which kavach restores), and only the capture closing the pipe
    can end it, so a capture that failed to close would now hit the 20 s deadline.
- **Mutants, each caught:**
  - the procfs exec removed: 2 assertions on the host, 44 in the 26.04 rootfs;
  - the `#!` guard removed: 41;
  - the fd digits reversed: 1.

  The procfs-magic and inode checks need a planted `/proc` to fail, and the suite has no such
  test.

### Known issue — the `basic` seccomp filter kills a socket write ⚠

Unchanged from 3.13.3. Since cyrius 6.6.16 the stdlib writes sockets with `sendto`, which
`security_create_basic_seccomp_filter()`'s allowlist lacks. No spawn path loads that filter. See
`docs/development/issues/2026-10-02-basic-seccomp-kills-native-tls-writes.md` and the roadmap.

### Verified

- **The release tree (cyrius 6.7.9):**
  - the Arch host: 1242 of 1242 on x86-64 with seccomp loaded, and 1170 of 1170 on aarch64 under
    qemu-aarch64 11.1.3;
  - the Ubuntu 26.04 rootfs: 1197 of 1197 on x86-64 and 1130 of 1130 on aarch64 under 26.04's
    qemu 10.2.1, each with uutils 0.8.0 and 0.10.0;
  - also: `tests/samay_integration.tcyr` (12 of 12), the fuzz harness, the smoke banner on x86-64
    and aarch64, `cyrius distlib --all` (both sidecars unchanged, both bundles compile with only
    their sidecar's stdlib), and the CI security scan.
- **Not run:** the native aarch64 job on `ubuntu-26.04-arm` (no arm64 host here). Its code path
  is the one the qemu runs execute; the `struct stat` and `statfs` offsets it reads are the same
  on both architectures.

### Performance

**The release tree on cyrius 6.7.9 against 3.13.3 on 6.6.20:** `scripts/bench-ab.py 3.13.3 .`, 7
interleaved rounds per side, pinned to one CPU.

- **All 29 benchmarks overlap: no measured change** by this repo's reading.
- **The exec rows do not show the procfs exec's extra child syscalls** (a `statfs`, two opens, two
  `fstat`s, a 2-byte read): `process_exec_echo` 2.826 → 2.807 ms, `process_exec_confined` 2.918 →
  2.780 ms, `process_exec_large_output` 123.1 → 125.7 ms.
- **The two medians 3.13.3 lost are back,** though inside the ranges here: `http_path_extract`
  121 → 103 ns and `merge_policies_plain` 238 → 202 ns.
- **The `secrets_*` rows and `gate_clean_output` lean 3–5% slower,** ranges overlapping.
- The `3.14.0` rows in `benches/bench-history.csv` are the release run
  (`scripts/bench-history.sh 3.14.0`, pinned). Against the `3.13.3` rows: `http_path_extract`
  −15.6%, `merge_policies_plain` −17.0%, the `secrets_*` rows and `gate_clean_output` +4 to +5%,
  and `process_exec_echo` −4.9%, which the A/B reads as −0.7%.

## [3.13.3] — 2026-11-02

A toolchain release. cyrius moves from 6.6.14 to 6.6.20, with sigil 3.13.10, ai-hwaccel 2.4.2 and
samay 1.1.7, the last releases of each pinned to 6.6.20. kavach's behaviour does not change. The
suite's output is byte-identical to 3.13.2's: 1230 of 1230 assertions on x86-64 and 1158 of 1158
on aarch64 under qemu. The move brings two things with it. cyrius 6.6.18's distlib left four
stdlib leaves out of `dist/kavach-confine.deps`, so the confine bundle no longer compiled for a
consumer without sigil; that is fixed here. And from 6.6.16 the stdlib writes sockets with
`sendto`, which the `basic` seccomp filter kills; that is a known issue, below. CI is now pinned
to Ubuntu 24.04. GitHub's `ubuntu-latest` moved to 26.04, whose uutils coreutils refuse kavach's
pinned exec. That is the second known issue.

### Changed — cyrius 6.6.14 → 6.6.20, with sigil 3.13.10, ai-hwaccel 2.4.2 and samay 1.1.7

- **`cyrius = "6.6.20"`; `[deps.sigil]` 3.13.7 → 3.13.10**, the 6.6.20 snapshot's sigil. Per
  hazard (4) in `CLAUDE.md` the tag is inert: the snapshot's `lib/sigil.cyr` is what builds.
- **ai-hwaccel 2.4.1 → 2.4.2 and samay 1.1.6 → 1.1.7.** Both are the last releases pinned to
  6.6.20; their next releases move to cyrius 6.7. samay 1.1.7 pins ai-hwaccel 2.4.2 and bayan
  1.5.12, the same versions kavach resolves.
- **`cyrius.lock`: 75 → 76 stdlib files.** `lib/poison.cyr` is new. It is 6.6.18's shared poison
  core, which `lib/freelist.cyr` now includes; its poison paths compile only under
  `CYRIUS_POISON`. `[deps]` is unchanged, because nothing in 6.6.15–6.6.20 retires, renames or
  makes opt-in a module kavach declares. The four commit pins move to the new tags, and the lock
  now sorts them by name.
- **No new warning.** `src/main.cyr` and the suite still build with 0 `duplicate fn` and no
  `undefined`, and with the same three warnings: the sigil stdlib-leaf note, sigil's static array
  and the static-data size. `cyrius fmt --check` finds no drift. `cyrius lint` gives 0 warnings in
  47 files. `scripts/check-symbols.py` passes: no name the new stdlib adds is one kavach defines.
- **Binary sizes** of `src/main.cyr`: x86-64 3,301,256 → 3,380,944 bytes (+2.4%), agnos
  3,252,736 → 3,336,632 (+2.6%), aarch64 4,197,880 → 3,872,064 (−7.8%). The vendored
  `lib/sigil.cyr` grows from 31,172 to 31,912 lines; sigil 3.13.9 added constant-time ECDH. The
  sizes were not traced further.
- **CI's lint step still lints without DCE.** Measured on 6.6.20: under `CYRIUS_DCE=1`, the
  compiler still refuses `src/backend_oci.cyr` and `src/backend_sy_agnos.cyr` on their own, as
  6.6.14 did. The workflow's comment names both versions.

### Changed — CI runs on Ubuntu 24.04, not `ubuntu-latest`

GitHub moves the `ubuntu-latest` label to Ubuntu 26.04 from 2026-10-19 (its own annotation on
every job). 26.04's coreutils are uutils. On that image the suite fails the same assertions it
fails on a uutils host, on unchanged code:

| run | image | x86-64 | aarch64 under qemu |
|---|---|---|---|
| 3.13.2 (`88dc85d`, 2026-10-03) | 24.04 | 1183 of 1183 | 1116 of 1116 |
| `237098d` (cyrius 6.6.14, docs only), 2026-11-02 | 26.04 | 1115 of 1159 (44 failed) | 1073 of 1108 (35 failed) |
| 3.13.3 (cyrius 6.6.20), 2026-11-02 | 26.04 | 1115 of 1159 (44 failed) | 1073 of 1108 (35 failed) |

The 44 x86-64 failures are the groups the uutils issue lists. The job log names the cause in one
line: `coreutils: unknown program 'kavach-h4-bin-…'`, uutils' multicall refusing a binary the H4
test had copied under a new name.

- **Every `ubuntu-latest` job in `ci.yml` (build and test, aarch64 cross-build and qemu, security
  scan, docs) and `release.yml`'s release job run on `ubuntu-24.04`.** That image ships GNU
  coreutils and qemu 8.2.2, the image 3.13.2 was certified on. The native aarch64 job was already
  pinned (`ubuntu-24.04-arm`).
- The pin keeps CI testing what it tested. It does not fix kavach on 26.04; see the known issue
  below.

### Fixed — the confine bundle did not compile for a consumer without sigil

Since cyrius 6.6.18, `distlib` writes a sidecar of only the stdlib leaves its compile-verify still
needs after it has spliced in the producer's named deps. It also opens each bundle with a
`# Requires` include block of those leaves. 6.6.20's `lib/sigil.cyr` includes `io`, `ct`, `slice`
and `random` itself, so the verify credited all four to sigil and left them out of
`dist/kavach-confine.deps`. The confine modules call `file_open`, `getenv`, `ct_eq_bytes_lens` and
`random_bytes`, and subscript `[u8]` slices. `scripts/check-bundles.py` caught it. Built with only
the sidecar's 9 leaves, the bundle had 12 undefined names, 5 of them reachable, and cyrius refused
to emit it. thoth, the confine bundle's consumer, declares all four and sigil as well, so its build
was not broken. But the sidecar is what tells a consumer what to vendor.

- **`src/util.cyr`, first in both profiles, includes `lib/io.cyr`, `lib/ct.cyr`, `lib/slice.cyr`
  and `lib/random.cyr`**, next to its explicit chrono include and for the same reason. distlib's
  include scan carries an `include` into the sidecar, whatever a named dep happens to include.
  Include-once makes them no-ops in the in-tree build: `src/main.cyr` and the suite are the same
  size to the byte with and without them.
- **The sidecars are now the compile-verified sets:** `dist/kavach.deps` goes from 36 leaves to
  16, and `dist/kavach-confine.deps` from 18 to 13. The base sidecar no longer lists `tls`,
  `keccak`, `thread`, `thread_local` or the rest of kavach's `[deps]`. They arrive through
  `sandhi`, whose requires block includes `tls`, `sigil`, `thread`, `thread_local` and `async`.
- **Both bundles also run from their sidecars alone.** Hazard (1) fails as a runtime SIGILL,
  which the check's empty `main` cannot see. So each bundle was built into a consumer that
  vendors only its sidecar's leaves, and that consumer was run:
  - the base bundle's audit chain recorded two HMAC entries, verified one, and refused it under a
    wrong key;
  - both bundles' `confine_capture` ran `/bin/echo` and captured its output.

### Known issue — a pinned exec cannot run uutils coreutils (Ubuntu 25.10 and later) ⚠

Open since 3.13.2 and unchanged in this release. It now reaches the current Ubuntu LTS and
GitHub's default runner image. Since 3.12.7 (ADR-005 §H4), kavach execs a payload's binary with
`execveat(fd, "", …, AT_EMPTY_PATH)`. The kernel then records the program as `/dev/fd/<fd>`.
uutils' multicall binary compares that name with its own and exits 1 without running ("Requested
utility `9` does not match executable name"). Every uutils payload is affected: `/bin/echo`,
`/bin/cat`, `printf`, `env` and the rest. GNU coreutils run normally. The options (exec through a
pinned directory, or document the limit and make the suite host-aware) are in
`docs/development/issues/2026-10-03-pinned-exec-breaks-uutils-coreutils.md`, and the roadmap pins
the decision in 3.13.x.

### Known issue — the `basic` seccomp filter kills a socket write ⚠

Since cyrius 6.6.16 (its CVE-74 fix), every stdlib socket write is
`sendto(fd, buf, n, MSG_NOSIGNAL, NULL, 0)` on Linux. That covers `sock_send`, `sock_send_all`,
`async_send`, and sandhi, http and TLS through them. `write(2)` is left only for an fd that is not
a socket. The allowlist of `security_create_basic_seccomp_filter()` has no `sendto`, and the
filter kills the process on a miss.

Measured with a probe that forks, loads the basic filter and writes 3 bytes to an inherited
`socketpair`. On 3.13.2 (cyrius 6.6.14), both `write(2)` and `sock_send_all` return 3. On 3.13.3,
`write(2)` returns 3 and `sock_send_all` dies of SIGSYS.

- **What it reaches:** only a process that loads the basic filter on itself
  (`security_create_basic_seccomp_filter` + `security_load_seccomp`). No spawn path loads it. The
  process backend, `sandbox_spawn`, persistent guests, `confine` and the WASM backend load the exec
  filter, a deny-list that allows `sendto`. No first-party project calls kavach's basic filter.
  The `lib/agnosys.cyr` copies in other repos define their own function of that name.
- **The fix is designed but not in this release.** It allows `sendto` only with no destination,
  which on a connected socket is exactly `write(2)`, plus `poll`/`ppoll` and
  `fcntl(F_GETFL/F_SETFL)`. The design is measured in
  `docs/development/issues/2026-10-02-basic-seccomp-kills-native-tls-writes.md`, and the
  roadmap pins it in 3.13.x.

### Verified

- **The release tree (cyrius 6.6.20):**
  - 1230 of 1230 on x86-64 (seccomp loaded) and 1158 of 1158 on aarch64 under qemu-aarch64. The
    suite's output is byte-identical to 3.13.2's on 6.6.14.
  - Also: `tests/samay_integration.tcyr` (12 of 12), the fuzz harness, the `--agnos` and
    `--aarch64` builds of `src/main.cyr` (no raw-number warning), and the smoke banner on x86-64
    and aarch64.
- **CI's build-and-test, security-scan and docs steps, run in a copy of the tracked files with
  an empty `lib/`:**
  - `cyrius.lock` was reproduced byte for byte, and `cyrius deps --verify` passed 76 of 76.
  - `cyrius distlib --all` left `dist/` unchanged, and both bundles compiled with only their
    sidecars.
  - The security scan passed.
  - Unlike 3.13.2, this run kept the existing dependency cache.
- **Not rerun natively on aarch64.**
- **GitHub Actions:** the runs on `237098d` and on this release's first commit failed on the
  Ubuntu 26.04 image (above). The run on the pinned workflow had not happened when this entry was
  written.
- **The roadmap's aarch64 namespace blocker is lifted.** The stdlib has named `sys_unshare` and
  `sys_chroot` in both Linux peers since the 6.6.14 pin at the latest. An aarch64 build run under
  `qemu-aarch64 -strace` issues `unshare(0)` and `chroot(…)`. The roadmap entry now says so; the
  work itself is not done.

### Performance

**The release tree on cyrius 6.6.20 against 3.13.2 on 6.6.14:** `scripts/bench-ab.py 3.13.2 .`,
7 interleaved rounds per side, pinned to one CPU. kavach's code did not change, so every delta
comes from the toolchain.

- **18 of the 29 benchmarks overlap: no measured change.** Those include `process_exec_echo`
  (2.852 → 2.806 ms), `process_exec_confined` (2.838 → 2.844 ms) and both attestation rows.
- **Seven are faster, with separate ranges:**
  - `ct_streq_64` 212 → 200 ns (−5.7%);
  - `secrets_scan_clean_text`, `secrets_scan_with_secrets` and `secrets_redact` −1.8 to −2.3%;
  - `gate_clean_output` 340.6 → 331.6 µs (−2.6%);
  - `process_exec_large_output` 125.7 → 123.0 ms (−2.2%);
  - `code_scan_large_ac` 521.3 → 510.1 µs (−2.1%).
- **Four are slower, with separate ranges:**
  - **`http_path_extract` 102 → 121 ns (+18.6%).** It also rose at 3.13.2's toolchain move,
    86 → 102 ns.
  - **`merge_policies_plain` 208 → 237 ns (+13.9%).**
  - `http_allowlist_miss` 78 → 83 ns (+6.4%).
  - `merge_policies_landlock` 343 → 352 ns (+2.6%).

  The first two are a short byte loop plus one `alloc`. The `lib/alloc.cyr` changes in this
  range are in its `CYRIUS_POISON` arms. Not traced.
- The `3.13.3` rows in `benches/bench-history.csv` are the release run
  (`scripts/bench-history.sh 3.13.3`, pinned). Compared with the `3.13.2` rows, the same four
  rise: +19.6%, +11.1%, +5.1% and +3.4%. `process_exec_echo` reads +4.3% row against row, which
  the A/B does not reproduce (−1.6%, ranges overlapping).

## [3.13.2] — 2026-10-03

The roadmap's 3.13.2 items: what kavach accepted, scored or documented and did not apply, each
measured before its change. The gVisor, OCI and SY-agnos backends now report their runtime's run;
an unset `config_stdin` is an empty stdin; landlock scopes and `IOCTL_DEV` are applied; the WASM
backend runs wasmtime under the policy's seccomp and scopes; TCP port counts are no longer
scored. Four defects found on the way are fixed with them: the capture hung on a payload that
filled its buffer, a result's stderr changed when the next exec ran, a payload outlived a kavach
killed mid-capture, and a payload inherited kavach's SIGPIPE ignore. Every behaviour change is
marked ⚠. The release also moves the toolchain from cyrius 6.6.6 to 6.6.14.

### Changed — cyrius 6.6.6 → 6.6.14, with sigil 3.13.7, ai-hwaccel 2.4.1 and samay 1.1.6

- **The 130 `duplicate fn` warnings are gone.** On 6.6.6 every build of `src/main.cyr` and of the
  suite printed them: 129 because samay's `dist/bayan-json.cyr` and the stdlib's `lib/bayan.cyr`
  were both vendored, and 1 because the snapshot's sigil and `lib/sys.cyr` both defined
  `uname_release`. On 6.6.14 the resolver keeps the stdlib's bayan and does not vendor samay's
  sublib, and sigil 3.13.x no longer defines `uname_release`. No `undefined` name appeared. The
  remaining deprecation warnings came from ai-hwaccel 2.4.0's and samay 1.1.5's bundles (3 and
  18), and their new releases remove them.
- **`[deps.sigil]` 3.12.18 → 3.13.7**, the 6.6.14 snapshot's sigil. Per hazard (4) in
  `CLAUDE.md` the tag is inert: the snapshot's `lib/sigil.cyr` is what builds.
- **ai-hwaccel 2.4.0 → 2.4.1 and samay 1.1.5 → 1.1.6**, both moved to 6.6.14 with their
  deprecated bayan getter calls renamed.
- **The three `path` overrides are commented out** (`# path = "../sigil"` and the same for
  ai-hwaccel and samay), not removed. While they were active, a local `cyrius deps` resolved from
  sibling checkouts and wrote no commit pin for those deps. The lock now matches what CI
  resolves.
- **`dist/*.deps` regenerated** with the stdlib sets 6.6.14 computes: `kavach-confine.deps` gains
  `tagged` and `sync` and loses `assert` and `thread`, and `kavach.deps` loses `sys`.
  `scripts/check-bundles.py` passes: both bundles compile with only their sidecar's stdlib.
- **CI's lint step lints every file again.** cyrlint compiles a file before linting it. Under the
  workflow's `CYRIUS_DCE=1`, 6.6.14's DCE refuses `src/backend_oci.cyr` and
  `src/backend_sy_agnos.cyr` ("dead-code elimination corrupted 3 live function body/bodies;
  refusing to emit"), so cyrlint reported that it had not linted them. The step counted only
  warnings, so it passed with both files unlinted. It now lints without DCE (both files are
  clean, as they were on 6.6.6) and fails on any file cyrlint skips.

### Fixed — the gVisor, OCI and SY-agnos backends did not report their runtime's run

gVisor and SY-agnos ran `runsc` and `docker`/`podman` through `kv_exec_capture`, the stdlib's
`exec_capture` with a pinned exec, which sends the runtime's stderr to `/dev/null` and returns a
byte count that `backend_capture_finish` reports as exit 0. The config's deadline never reached
the run (the stdlib's own is opt-in and kavach never set it), and the runtime inherited kavach's
stdin. OCI has had its own capture with the exit status and stderr since 3.9.2, but no deadline
and no stdin either.

Measured before the change, each backend driven with a stand-in runtime (a script that prints to
stdout and stderr, copies its stdin and exits 7): gVisor and SY-agnos reported exit 0 and an empty
stderr, all three passed the runtime kavach's stdin instead of the config's, and a stand-in that
slept 5 s under a 300 ms deadline ran the full 5 s and reported `timed_out = 0`.

- **One capture for the three.** `backend_run_capture` runs the runtime as the process backend
  runs a payload (`confine_capture_input_env_wd`, unconfined): its stdout, its own stderr, its
  exit status, the config's deadline, and the config's stdin as its stdin.
  `backend_run_finish` builds the result from it. After the change all three report exit 7, the
  stand-in's stderr and the config's stdin, and the slow stand-in is killed at the deadline:
  `timed_out = 1`, exit 137.
- **The container is removed after every run, the deadline's included.** gVisor and OCI already
  ran `delete --force` after each run. Killing the docker or podman client leaves its container
  running, so SY-agnos now names its container (`--name`, from `oci_container_id`) and runs
  `rm --force` on that name after each run, a harmless failure when `--rm` has already removed it.
- **SY-agnos passes `-i`**, without which docker and podman do not attach the container's stdin,
  so it read nothing whatever the config held.
- **OCI's stderr is a pipe, not a temp file.** 3.9.2 sent it to a file so that a runtime
  writing past a pipe buffer could not block; the shared capture drains both pipes, and reads
  stderr past its 64 KiB cap into a sink (below). runc's own log stays in its own file (`--log`),
  so its diagnostics still do not reach the gate. The stderr file and `_oci_take_stderr` are gone.
- Each backend's exec now calls `_gvisor_exec_with`, `_oci_exec_with` or `_sy_agnos_exec_with`
  with the runtime it found, which is how the tests drive the whole path with a stand-in.
- ⚠ **gVisor and SY-agnos report the runtime's exit status**, where they reported 0 for any run:
  the container's, when it ran, and the runtime's own otherwise (docker and podman use 125 to 127).
- ⚠ **The config's deadline bounds the run: 30 s unless the config says otherwise**
  (`config_new`'s `timeout_ms`), as it has on the process backend since 3.11.4. A longer run is
  killed and reported as timed out. For SY-agnos that includes a first `docker run` that has to
  pull the image: pull it beforehand, or raise `config_timeout_ms` (0 is no deadline).
- ⚠ **Their stderr is in the result, and the gate scans it.** That includes `runsc`'s and
  docker's own diagnostics, which OCI keeps apart with runc's `--log`. Separating them needs the
  runtimes to try it on, which the development machine does not have, so a runtime error can now
  read as "externalization blocked" where it read as an empty success. The roadmap carries it.

### Changed — an unset `config_stdin` is an empty stdin ⚠

Since 3.11.8 a config with no stdin handed the payload kavach's own, kept for interactive
payloads, so a payload could read, and consume, whatever the host process had there. Measured
before the change, with kavach's stdin holding a marker: `/bin/cat` with no `config_stdin`
printed it on the process backend's unconfined capture, under landlock and under seccomp alike.

- ⚠ **An unset `config_stdin` is an immediate EOF** on the process, WASM, gVisor, OCI and SY-agnos
  backends. A payload that must read kavach's stdin, a terminal say, now says so:
  `config_stdin_inherit(c, 1)`. Bytes set with `config_stdin` take precedence over it.
- `_config_payload_stdin` is the one resolver every one of those backends uses.
- `SandboxConfig` grows to 128 bytes: `stdin_inherit` is appended, so no field moves.
- The SGX, SEV, TDX and Firecracker launchers still shell out through `kv_exec_capture` and still
  inherit kavach's stdin; each takes the shared capture in the arc that rebuilds it.

### Fixed — landlock scopes were scored and never applied ⚠

`policy_strict()` sets `landlock_abstract_unix` and `landlock_signal`, and `score_backend` adds 2
for each, but nothing applied either. Measured before the change: a `policy_strict()` payload ran
`/bin/kill -0 <kavach's pid>` and exited 0, and a policy with only the signal scope took the
unconfined capture.

- The scopes (landlock ABI v6) go into the payload's ruleset: `security_apply_landlock_scoped`
  takes them next to the rules, and `_spawn_apply_landlock` passes the policy's. A policy with
  scopes and no rules gets a ruleset of scopes alone, which handles no filesystem right.
  `policy_wants_confinement` answers 1 for a scope, so such a policy takes the confined capture.
- The ruleset attribute grows to its 24-byte form only when there is a scope; with none it stays
  the 8 bytes every landlock kernel knows. A kernel older than ABI v6 cannot express a scope, and
  the scopes are left out there, as a kernel without landlock leaves out the whole ruleset.
- After the change, on kernel 7.2.6 (ABI 10): the same `kill -0` exits 1 under `policy_strict()`
  and under the signal scope alone. From a child, the signal scope refuses `kill` of its parent
  with `EPERM` and the abstract-unix scope refuses a connect to the parent's abstract socket with
  `EPERM`, each leaving the other alone.
- ⚠ **A payload under a scope can no longer signal a process outside its landlock domain**,
  kavach included, **or connect to an abstract unix socket one created.**

### Fixed — `IOCTL_DEV` was never handled ⚠

kavach handled the filesystem rights up to landlock ABI v3, so no ruleset restricted `ioctl` on a
device file. Measured before the change: under one read-only rule on `/dev`, `TCGETS` on
`/dev/null` reached the device (`ENOTTY`).

- `IOCTL_DEV` (ABI v5) is handled from v5, and granted by read-write rules only, on a directory
  and on a file (`_landlock_file_rights` takes it). An `ioctl` drives a device, as a write does.
- After the change the same `TCGETS` fails with `EACCES` under a read-only rule on `/dev` or on
  `/dev/null`, and reaches the device under a read-write one.
- ⚠ **A payload can no longer `ioctl` a device it opened under a read-only rule.** Landlock
  checks this right when the device is opened, so descriptors opened before the ruleset, the
  payload's stdio among them, are not affected.

### Fixed — the WASM backend ran wasmtime outside the policy's seccomp and scopes ⚠

`score_backend` adds 5 for `seccomp_enabled` on every backend, and since 3.13.1 the WASM backend
confined wasmtime only for a policy with landlock rules. Measured before the change with a probe
that prints wasmtime's own `/proc/<pid>/status` (`tests/wasm_status_probe.wat`): under
`policy_basic()` wasmtime ran with `Seccomp: 0`, and under a policy with only the signal scope
with `NoNewPrivs: 0`, unconfined.

- A policy asking for any child-side confinement (`policy_wants_confinement`: seccomp, landlock
  rules or a scope) confines wasmtime. With seccomp it loads kavach's exec filter
  (`_wasm_seccomp_info`; a filter that cannot be built fails the exec closed). wasmtime 49 runs
  under it: after the change the probe shows `Seccomp: 2`, and `NoNewPrivs: 1` under the scope.
  `_wasm_host_policy`, the ruleset for a policy with rules, carries the policy's scopes.
- WASI is still the guest's syscall boundary; the filter holds wasmtime to its deny list.
- ⚠ **`config_new()`'s default policy is `policy_basic()`, so every default-config WASM exec now
  runs wasmtime under the filter.** A host that cannot load seccomp (qemu-user) refuses the run
  with 125 (`SPAWN_EXIT_SECCOMP`), as the process backend already does there.

### Changed — TCP port counts are no longer scored ⚠

The policy's `network_tcp_bind_len` and `network_tcp_connect_len` are counts with no port list
behind them and no setter, so nothing builds a landlock network rule (ABI v4) from them, and
either added 3 to the score. They no longer do: `policy_minimal()` on the PROCESS backend with a
bind count of 2 scored 58 and scores 55. The fields stay, read by the merge. ⚠ A policy with
either count scores 3 lower. Applying port rules needs a list and a setter; the roadmap carries it.

### Fixed — a payload that filled a capture buffer hung the capture

Found while moving OCI onto the process backend's capture. A full buffer only stopped the drain
loop's reads. The payload then blocked writing to that pipe and never closed the other, and the
loop waited for an EOF that could not come. Measured before the change: `/bin/cat` of a 2 MB file
through `sandbox_exec` on the PROCESS backend ran into its 3000 ms deadline (3540 ms, exit 137,
`timed_out = 1`, the first 1 MiB captured) and hung with no deadline. Called directly, the
capture ran a script writing 200 KB to stderr before `echo done-stdout; exit 3` into its 4000 ms
deadline, exit 137 and no stdout, and hung with none. It is the capture of the process and WASM
backends, and now of the three above.

- **A full stdout is closed**, so the payload's next write fails: SIGPIPE, exit 141, as under the
  stdlib's `exec_capture` and 3.9.2's OCI capture. A payload now always starts with SIGPIPE at
  its default (below), so this holds whatever kavach's own disposition. The same `cat` returns
  in 4 ms from the capture and 546 ms from `sandbox_exec`, whose gate then scans the 1 MiB, with
  exit 141.
- **A full stderr is read on into a sink**, so diagnostics never stop a payload. The script
  returns in 48 ms with exit 3, `done-stdout`, and its first 64 KiB of stderr.
- ⚠ **A payload that writes more stdout than the buffer holds (1 MiB on each of these backends)
  is cut off by SIGPIPE at the cap**, where it hung, or with a deadline was killed there and
  reported as timed out.

### Fixed — a result's stderr changed when the next exec ran

`confine_last_stderr()` is one static buffer, rewritten by every capture, and the process and WASM
backends stored that pointer in their results. Measured before the change: after a second
`sandbox_exec`, the first result's stderr read the second's error. The process, WASM, gVisor, OCI
and SY-agnos backends now store a copy (`backend_set_capture_stderr`).

### Fixed — a capture's payload outlived kavach ⚠

The stdlib's `exec_capture` sets a parent-death signal in its child, so gVisor's and SY-agnos's
runtimes died with kavach; the process backend's capture set none, and those two lost it when
they moved onto it. Measured before the change: a process running the capture of a shell that
recorded its pid and then ran `sleep 30`, SIGKILLed, left the `sleep` running. The capture's child
now sets `PR_SET_PDEATHSIG` to SIGKILL before `execve` (`_spawn_die_with_parent`), and exits if
its parent is already gone; after the change the same `sleep` is gone. ⚠ **A payload no longer
outlives the kavach process that captures it.** `sandbox_spawn` and persistent guests, which
hand the caller a handle to a process meant to run on, are unchanged.

### Fixed — a payload inherited kavach's SIGPIPE ignore ⚠

A signal set to SIG_IGN stays ignored across `execve`, and no kavach exec path reset one, so a
payload inherited SIGPIPE ignored whenever kavach's own process ignored it: a server often does,
and the GitHub Actions runner starts its steps that way. A payload writing to a closed pipe then
got EPIPE where it would die of SIGPIPE outside a sandbox, the divergence agnosai filed against
the stdlib, which added `signal_default` for it (cyrius 6.5.7). Found when the full-buffer fix
above failed CI on x86-64 and aarch64: `head` writing past the capture's closed pipe exited 1,
not 141, which `trap '' PIPE` reproduces locally. Measured before the change, with this process
ignoring SIGPIPE: a payload's own `/proc/self/status` had SIGPIPE in `SigIgn` on the capture,
`sandbox_spawn` and persistent guests alike.

- The capture, `sandbox_spawn` and persistent guests call `signal_default(SIGPIPE)` first in the
  child (`_spawn_default_sigpipe`). After the change the bit is clear on all three, and `head`
  dies of SIGPIPE (141) whatever kavach's disposition.
- ⚠ **A payload starts with SIGPIPE at its default**, not ignored because kavach's process
  ignored it. A payload that wants it ignored sets that itself. The other dispositions and the
  signal mask are inherited as before.

### Tests

Ten new tests and fourteen changed, 1104 → **1230** assertions on x86-64 and 1046 → **1158** on
aarch64 under qemu. Built against 3.13.1's `src/`, with the new names stood in by 3.13.1's
behaviour (an unset stdin inherits, no scope reaches a ruleset, no filter reaches wasmtime, the
old gVisor, OCI and SY-agnos exec bodies behind the new `_*_exec_with` seam), **66** assertions
fail. Three of those are the OCI tests that now read stderr from the shared capture, which
3.13.1's `_oci_run` did not fill, and one is the struct size; the other 62 fail on the
behaviours above.

- `capture_ends_a_full_stream`: `head` of 300 KB into a 64 KiB buffer ends with SIGPIPE (141)
  and 65535 bytes, not at the 20 s deadline, with this process ignoring SIGPIPE as the runner's
  steps do; a shell writing 200 KB of stderr, then `done-stdout` and `exit 3`, finishes with both
  and its first 64 KiB of stderr.
- `payloads_start_with_default_sigpipe`: with this process ignoring SIGPIPE, `grep SigIgn
  /proc/self/status` as a captured payload, a spawned one and a persistent guest: SIGPIPE's bit is
  clear on all three.
- `capture_payload_dies_with_kavach`: a helper process runs a capture of a shell that records its
  pid and `exec`s `sleep 30`, and is SIGKILLed; the `sleep` must be gone within 2 s.
- `results_keep_their_own_stderr`: two `ls` of missing paths through `sandbox_exec`, unconfined
  and under landlock, and two modules wasmtime cannot parse on the WASM backend: the first
  result's stderr names its own path and not the second's.
- `payload_stdin_is_empty_unless_asked`: the resolver (no config, unset, inherit, set wins), then
  `/bin/cat` with kavach's stdin swapped for a pipe holding a marker, unconfined, under landlock
  and, where the host loads a filter, under seccomp: EOF with no config stdin, the marker with
  `config_stdin_inherit`.
- `landlock_scopes_are_applied`: which scopes a policy asks for; from a child, `kill` of the
  parent and a connect to its abstract socket, with no scope, each scope, and (ABI ≥ 6) each
  refused by its own scope only; `/bin/kill -0 <kavach>` under a scope-only policy and
  `policy_strict()` on the PROCESS backend.
- `landlock_confines_device_ioctls`: the masks, then (ABI ≥ 5) `TCGETS` on `/dev/null` under a
  read-only and a read-write rule, on `/dev` and on `/dev/null` itself.
- `score_does_not_count_tcp_ports`: a bind count and a connect count leave the score as it was.
- `shell_out_backends_report_the_run`: gVisor, OCI and SY-agnos, each under a stand-in runtime
  that records its arguments: exit 7, stdout, stderr and the config's stdin; with no config stdin
  and a marker on kavach's, EOF; a 5 s stand-in under a 300 ms deadline killed (137,
  `timed_out`); and the runtime's removal of the container after every run, by name for
  SY-agnos, which runs with `-i`.
- `wasm_runs_under_the_policys_confinement`: `tests/wasm_status_probe.wat`, carried as 274
  hand-assembled bytes, prints wasmtime's `/proc/self/status`: `Seccomp: 0` and
  `NoNewPrivs: 0` unconfined, `Seccomp: 2` under `policy_basic()` (125 where the host cannot load
  a filter), `NoNewPrivs: 1` under a scope alone; `_wasm_host_policy` keeps the scopes.
- Changed: `config_stdin` (the struct is 128 bytes, `stdin_inherit` defaults to 0),
  `landlock_handled_access_covers_the_abi` (v4 adds no filesystem right, v5 adds `IOCTL_DEV`, a
  newer ABI clamps to v5), `policy_wants_confinement` (a scope alone), the OCI run tests (the
  config argument and the capture's stderr; the large-stderr run is 200 KB under a 20 s deadline),
  `oci_stale_runtime_log_is_cleared` and `oci_log_path_is_uid_scoped` (the stderr file's two
  tests, on the log file, the scratch file left), and `wasm_default_memory`, which checks the
  ceiling under `policy_minimal()` where the host cannot load a filter. And the two quarantine
  tests that write a store now remove it: `quarantine_store` stored its two entries in a shared
  `/tmp/kavach-test-quar` and left them there on every run, and
  `quarantine_update_refuses_a_symlinked_entry` left its store directory and the entry's `.bin`.

39 mutants of the change, each reverting one piece, all caught: the capture's two full-stream
rules (3 and 6 assertions); the stderr copy in each of the four places it is made (2 to 6); the
stdin resolver's two rules and the process backend reading the raw field (3 to 7); each of the
three `IOCTL_DEV` changes (2 to 17: a right granted and no longer handled makes the kernel refuse
the rule); the scopes dropped from the ruleset, the attribute kept at 8 bytes, filesystem rights
handled for a scope-only ruleset, the child passing no scopes and the routing ignoring them (2 to
8); the port score (2); each of the WASM changes (1 or 2); each of the runtime capture's settings
and result fields (3 to 9); each backend passing no config or building its result the old way (4
or 5); SY-agnos's `-i` and removal (1 each); OCI's exit status and log unlink (4 and 1); the
parent-death guard (1); and the SIGPIPE reset at each of its three call sites (1 or 2).

### Verified

- **The release tree (cyrius 6.6.14, ai-hwaccel 2.4.1, samay 1.1.6):** 1230 of 1230 on x86-64
  (seccomp loaded) and 1158 of 1158 on aarch64 under qemu-aarch64, with every step of the CI
  jobs (build and test, aarch64, security scan, docs) run in a clone with no sibling checkouts
  and an empty dependency cache. `cyrius.lock` was reproduced there byte for byte. The lint
  step covers all 47 files with 0 warnings.
- **Natively on aarch64** (a Raspberry Pi with Ubuntu 26.04 and kernel 7.0): 1108 of 1152. The 44
  failures are the same 44 that 3.13.1, built on cyrius 6.6.6, fails on that host. The host's
  coreutils are uutils, which refuse kavach's pinned exec; see
  `docs/development/issues/2026-10-03-pinned-exec-breaks-uutils-coreutils.md`. CI's
  `ubuntu-24.04-arm` runner has GNU coreutils.
- **The 3.13.2 work alone, on cyrius 6.6.6, before the toolchain move:**
  - The suite: 1230 of 1230 on x86-64 (kernel 7.2.6, landlock ABI 10, wasmtime 49), and 1158 of
    1158 on aarch64 under qemu-aarch64 11.1.1, where seccomp and landlock are unavailable and their
    assertions take the refusal branches. Both again under `trap '' PIPE`, as the GitHub Actions
    runner starts its steps.
  - `cyrius fmt --check` over `src/` and `tests/`, `cyrius lint` (0 warnings in 47 files),
    `cyrius vet src/main.cyr`, `scripts/check-symbols.py`, `cyrius distlib --all` with
    `scripts/check-bundles.py` (both bundles compile with only their sidecar's stdlib), the CI
    security scan, the fuzz harness, and the `--agnos` and `--aarch64` builds of `src/main.cyr`
    (no raw-number warning).
  - The `duplicate fn` warning sets of `src/main.cyr` and the suite are the same as 3.13.1's.
    `src/main.cyr`'s static data grows by 4144 bytes, the stderr sink.

### Performance

**The release tree on cyrius 6.6.14 against 3.13.1 on 6.6.6:** `scripts/bench-ab.py 3.13.1 .`,
7 interleaved rounds per side, pinned to one CPU, on a host other sessions held at a load of
about 5.

- **All 29 benchmarks overlap**: no measured change by this repo's reading. The medians lean
  faster. The three `secrets_*` rows are 10–12% down, the 8–12% the roadmap's 3.20 item records
  them losing to the cyrius 6.6.5 / 6.6.6 codegen. `process_exec_large_output` is
  137.6 → 125.4 ms, and `score_all_backends_strict` is 174 → 146 ns, the port branches gone as
  below.
- **`http_path_extract` is the one median that rose in both measurements**: 89 → 102 ns here,
  and 86 → 102 ns between the 3.13.1 and 3.13.2 rows of `benches/bench-history.csv`. This
  release did not change its code. Not traced.
- The `3.13.2` rows in `benches/bench-history.csv` are the release run
  (`scripts/bench-history.sh 3.13.2`, pinned).

**The 3.13.2 work alone, on cyrius 6.6.6:** `scripts/bench-ab.py`'s method against the 3.13.1
tag, 7 interleaved rounds per side, pinned to one CPU, on the tree with every change above.

- **26 of the 29 benchmarks show no measured change**, the exec paths among them:
  `process_exec_echo` 2.717 → 2.691 ms, `process_exec_confined` 2.714 → 2.701 ms and
  `process_exec_large_output` 127.8 → 129.3 ms, each with overlapping ranges. The empty stdin
  pipe an unset `config_stdin` now costs, and the child's parent-death `prctl` and SIGPIPE
  `rt_sigaction`, do not show.
- **Scoring is faster**, the port branches gone: `score_backend_process_strict` 16 → 15 ns and
  `score_all_backends_strict` 160 → 145 ns (−9.4%), ranges separate.
- **`http_allowlist_hit` moved apart, 70 → 76 ns**, on code this work did not change; what moved
  it is not measured here. An earlier run on the tree before the SIGPIPE reset had it at 76 ns
  too, with `policy_strict_create` and `http_allowlist_miss` apart as well; those two overlap in
  this one.

### Docs — the roadmap after 3.13.1

- Shipped work removed from `docs/development/roadmap.md`. The open fixes found in 3.13.1 and
  before are pinned instead of left unpinned. **3.13.2**, next, gathers the ones that need no
  special hardware: one capture for the gVisor, OCI and SY-agnos backends (the runtime's exit
  status, its stderr, the config's deadline and stdin, none of which reach those runs today), a
  decision on what an unset `config_stdin` means, `IOCTL_DEV`, seccomp on the WASM backend, and
  the landlock network rules and scopes.
- A backend's fixes now ride with the arc that rebuilds it: the SGX and TDX launchers in 3.13.x,
  SEV in 3.14 and Firecracker in 3.15, and 3.19's VM backend is built on the same capture. The
  generic public names are pinned as 4.0.0, a breaking release, with the decision it needs.
- The claims that stay were rechecked against the source and the 6.6.6 stdlib: aarch64 namespaces
  and rootfs are still blocked upstream, and the typed-`slice` negative still holds.

## [3.13.1] — 2026-09-25

Landlock as documented, and a payload's stdin. A fix release: five defects, each measured before
its fix, where a policy or a config said one thing and the payload got another.
- `merge_policies` denied every path whenever either side named a landlock rule.
- `policy_landlock_deny_all` left a policy's rules in force.
- A landlock rule naming a file failed every exec.
- The WASM backend read no landlock rule at all.
- The process backend never handed its payload `config_stdin`, so the payload read kavach's own
  stdin, and its unconfined capture also dropped `config_env` and `config_workdir`.

Three of these reached further than the policy or the config said: deny-all kept its rules, the
WASM guest kept its workdir under deny-all, and a payload read the host's stdin. The others failed
closed. Found on the way and recorded: a deny-all payload cannot exec at all on kavach's exec
paths, since landlock refuses its own binary, although the code had called deny-all the right
shape for a payload reading stdin. Each behaviour change is marked ⚠ below. 971 → **1104**
assertions on x86-64; 942 → **1046** on aarch64 under qemu.

### Fixed — `merge_policies` denied every path when either side had a landlock rule

`merge_policies` set `landlock_rules_len` to the sum of the two inputs' counts and never merged
their `landlock_rules` lists. A count over no list is the deny-all sentinel
(`policy_landlock_deny_all`), so `confine_child` installed a ruleset with no path rules and the
payload could open nothing, not even its own binary. The composite guide documents the rule as a
union ("Additive — both sets allowed"). The merge has failed closed this way since 3.11.3, when
`confine_child` began applying the rule list; before that, no landlock ruleset was applied at all.

Measured on 3.13.0. Policy `a` allows `/tmp`, `/usr`, `/lib` and `/lib64`; policy `b` allows
`/etc`; all read-only. `merge_policies(a, b)` gave `landlock_rules_len` 5 and `landlock_rules` 0.
Through `sandbox_exec` on the PROCESS backend, `/bin/cat` of a file in `/tmp` exited 0 with the
file's contents under `a`, and 127 with no output under the merge. With the fix it exits 0 with
the contents under the merge as well.

- **Union, as documented.** The merge copies both inputs' `security_fs_rule` entries into a fresh
  list, and its count is that list's length. Neither input's list is shared, so a later
  `policy_landlock_add` on the merge or on an input changes only that policy. Each input
  contributes the rules `confine_child` applies for it, its first `landlock_rules_len`. The union
  was checked against three sources, which agree: the guide's table, `composite.cyr`'s header
  ("additive (concat)"), and the Rust original, whose comment gives the reason: landlock names
  allowed paths, and the inner layer may need paths of its own.
- **A deny-all input keeps the merge deny-all**, as an empty list with a count of one. That side
  has said the payload gets no path, and a union would let the other side's rules hand it
  whatever they allow. (The payload `policy_landlock_deny_all` was written for, one reading its
  input from stdin, cannot start under it at all; see the next entry.) This is the stricter
  reading, the one `network_enabled` (AND) and the attestation merge take. It holds when the deny-all input's list
  also holds rules. Deny-all is recognised the way `policy_landlock_deny_all` writes it, a count
  above the list's length; the next entry makes a deny-all policy apply no rule on its own either.
- ⚠ **A composite exec whose policies name landlock rules now runs its payload.** On a kernel
  with landlock, from 3.11.3 through 3.13.0, the merge enforced deny-all and the payload's own
  binary could not be opened. It now gets the union of both policies' paths: the documented
  behaviour, and wider than what those releases enforced.
- `docs/guides/composite-backends.md`: the landlock rows (the list's union and deny-all), with the
  reasons. `composite.cyr`'s header no longer says the merge always takes the stricter side.

### Fixed — `policy_landlock_deny_all` left the policy's rules in force

`policy_landlock_deny_all` is documented as "Deny the payload every filesystem path", but on a
policy that named rules it set `landlock_rules_len` to the list's length plus one and kept the
list. `confine_child` and the persistent guest's child sequence passed the list and the count to
`security_apply_landlock`, which walks min(count, list length) rules, so every rule still
applied. Call order changed the meaning as well: `policy_landlock_add` after
`policy_landlock_deny_all` reset the count to the list's length and ended the deny-all. And the
merge above reads any count over the list as deny-all, so one policy allowed its rules alone and
denied every path merged.

Measured on this tree before the change (3.13.0's `policy.cyr`, `confine.cyr` and
`persistent.cyr`, with the merge fix above), landlock ABI 10. A policy allowing `/bin/cat`'s
runtime paths and a probe directory, then made deny-all (count 6 over a list of 5), read the probe
through `sandbox_exec` (exit 0) and as a persistent guest. With the calls the other way round
(count 5, list 5; the add returned 0), the same. `merge_policies` of the first with a plain policy
gave a count of 1 over an empty list, and `/bin/cat` exited 127 under it, directly and through
`composite_exec`. After the change none of these reads the probe, and the rules alone still do.

**Deny-all means no path.** The function's name and first doc line, the 3.11.3 entry that added it
("a ruleset that permits nothing"), the 2026-08-04 filing from agnosai it answered ("a total-deny
landlock"), the merge and the composite guide all read it that way. Only the `+ 1` did not, and
it made the call a no-op on any policy with a rule. The other reading, a ruleset only when there
are no rules, keeps that no-op: a caller who asked for no path would get the paths an earlier call
named.

- `policy_landlock_deny_all` replaces the list with a fresh empty one and sets the count to one,
  the form the merge gives a deny-all side. A caller holding the old list, or another policy
  sharing it, keeps its rules.
- `policy_landlock_add` returns -1 on a deny-all policy and leaves it deny-all. The two calls give
  the same policy in either order, as the merge does for two policies.
- One function now turns a policy into a ruleset in the child, `_spawn_apply_landlock`
  (`confine.cyr`), called by `confine_child` and by the persistent guest's sequence. For a
  deny-all policy it passes no list, so the ruleset names no path whatever the list holds; every
  other policy is walked as before. It makes no list in the child: for a count with no list, both
  paths used to allocate an empty one there, after `fork`.
- Added `policy_landlock_is_deny_all(p)`: whether the count is above the list. The child's step,
  `merge_policies` and `policy_landlock_add` all ask it, and `composite.cyr`'s private
  `_landlock_denies_all` is gone. A count set above a list of rules through the raw accessor is
  now deny-all in the child as well as in the merge; through 3.13.0 the child applied the whole
  list.
- ⚠ **A deny-all payload does not start, and never did.** Every path includes the payload's own
  executable: landlock goes on in the child before `execve`, and the exec opens the binary. Under
  a ruleset naming no path, `execveat` of the pinned binary fails with EACCES and the child exits
  127: measured with `/bin/true` and `/usr/bin/echo` through `sandbox_exec`, `/bin/cat` as a
  persistent guest, and `execveat`'s return in a forked child (-13, `/bin/true` and
  `/usr/bin/true`). This was already so on 3.13.0 for a deny-all policy with no rules.
  `policy.cyr` called deny-all "exactly right for a payload that needs no files", with agnosai's
  `cxvm` reading its bytecode from stdin as the example; that was never true for an exec'd
  payload, and the doc now says what the call does. A payload that has to start is confined with
  `policy_landlock_add`, naming its binary and, if it is dynamically linked, its loader and
  libraries.
- ⚠ **A policy that names rules and calls `policy_landlock_deny_all`, in either order, now denies
  every path, so its payload no longer starts** (exit 127). Through 3.13.0 it ran with its rules. A
  caller that used deny-all as a "deny everything else" switch should drop the call: landlock
  already denies every path the rules do not name.
- `docs/guides/composite-backends.md`: a deny-all policy applies no rule alone either, and a
  composite exec with a deny-all side does not start its payload.

### Fixed — the WASM backend ignored the policy's filesystem rules

`_wasm_append_preopens` read no landlock rule. It preopened the workdir, if one was set, and
nothing else, whatever the policy said. Its comment said the policy carried only a count, which
stopped being true at 3.11.3, and called the preopen read-only; wasmtime's `--dir` is read-write.
`score_backend` still added 3 for the rules on WASM.

Measured before the change with wasmtime 49 and landlock ABI 10, using a WASI probe that lists
its preopens and tries to read and write in each. A deny-all policy's guest read and wrote its
workdir. A policy allowing one directory, read-only or read-write, gave its guest the workdir
instead, or no directory at all when none was set. With no landlock the guest got the workdir,
and created a file in it.

**A policy with landlock is the guest's whole filesystem grant**, as it is for a process:

- Each rule the child would apply (the first `landlock_rules_len`) is preopened at its own path,
  as the Rust original mapped rules to WASI preopens. Nothing else is, the workdir included: a
  process under landlock cannot use its workdir either unless a rule names it.
- A deny-all policy preopens nothing. The guest still runs, because wasmtime reads the module on
  the host. On WASM, unlike the backends that exec their payload, a deny-all guest that reads its
  input from stdin can start.
- **Read-only rules are held by landlock on the wasmtime process.** wasmtime's CLI has no
  read-only preopen: wasmtime 49 accepts `--dir X::/a::ro` and ignores the `::ro`, and the Rust
  original used the API's `DirPerms::READ`. So the child confines wasmtime to the policy's rules,
  plus read-only access to what wasmtime needs: its binary, `/usr`, `/lib` and `/lib64` where
  they exist, and the module (see the next entry for why these began as the binary's and the
  module's directories). A guest's write under a read-only rule
  fails with WASI's EACCES. On a kernel without landlock nothing holds it, as on the process
  backend, and the guest still sees only the rules' directories, read-write.
- A confined run passes `-C cache=n`. Under the ruleset wasmtime cannot find its cache
  configuration ("config file not specified and failed to get the default"), so it compiles the
  module on every run.
- A path holding `::` is refused (exit 1) before wasmtime runs. `--dir` splits its value there
  into a host and a guest path, so `/srv/a::/etc` would preopen the host's `/srv/a` under the name
  `/etc`. This applies to the workdir as well.
- A rule on a missing path fails closed (exit 124), as on the process backend: landlock cannot
  open it.
- With no landlock nothing changes: the workdir, if set, is preopened read-write, and wasmtime
  runs unconfined. The comment now says read-write.
- Scoring is unchanged; its +3 for landlock rules now describes what WASM applies.
  `docs/architecture/overview.md` says so.
- ⚠ **A WASM guest under a policy with landlock rules now sees exactly those rules' directories.**
  It gains them (a rule allowing `/data` read-only now gives the guest `/data`), and it loses the
  workdir unless a rule names it; a deny-all guest loses the workdir too.

Found on the way, and fixed in the next entry: a landlock rule naming a file failed the exec
closed on every backend that applies landlock. So this entry first granted wasmtime the
directories of its binary and its module rather than the files. With file rules fixed, wasmtime
gets its binary and its module, each alone, and a rule naming a file gets no preopen.

### Fixed — a landlock rule naming a file failed every exec

`policy_landlock_add` accepts any path, and its doc said a rule allows "`path`, and everything
beneath it". But `security_apply_landlock` gave every rule the directory rights of its access
level: `READ_DIR` in the read-only mask, and the `MAKE_*`, `REMOVE_*` and `REFER` rights in the
read-write one. `landlock_add_rule` refuses rights that apply only to directories on a path that
is not one, with EINVAL. The child could not install the ruleset, so any policy naming a file
failed its exec closed (exit 124, `SPAWN_EXIT_LANDLOCK`). That held on the process backend,
`sandbox_spawn` and persistent guests from 3.11.3, when a rule could first be named, through
3.13.0, and on the WASM backend once the entry above gave wasmtime a ruleset.

Measured before the change on kernel 7.2.6 (landlock ABI 10). `security_apply_landlock` with one
rule on `/etc/hostname` returned "landlock_add_rule failed", errno 22, for both access levels;
the same rule on `/etc` applied. Through `sandbox_exec`, a policy allowing `/usr`, `/bin`, `/lib`
and `/lib64` and one file, all read-only, ran `/bin/cat` of that file to exit 124 and no output;
with the rule on the file's directory, cat read it. `/bin/cp` into a file a read-write rule named
exited 124 too, and so did a WASM guest whose policy named a file.

- **A rule naming a file now allows that file alone, with the rights a file can hold.** Having
  opened the rule's path, `security_apply_landlock` fstats it. For anything but a directory (the
  open follows a symlink) it masks the rule's rights with `_landlock_file_rights()`: EXECUTE,
  READ_FILE, WRITE_FILE and TRUNCATE. `FS_READ_ONLY` on a file is read and execute;
  `FS_READ_WRITE` adds write and, from ABI v3, truncate. Creating, removing or renaming the file
  takes a rule on its directory. Directory rules are unchanged.
- **The set is the kernel's.** Checked one right at a time on 7.2.6: a file takes EXECUTE,
  WRITE_FILE, READ_FILE and TRUNCATE, and refuses READ_DIR, the `MAKE_*` and `REMOVE_*` rights and
  REFER. That is the kernel's `ACCESS_FILE`, less `IOCTL_DEV` (ABI v5). `IOCTL_DEV` is a file
  right too, but kavach does not handle it (`_landlock_handled_access` stops at ABI v3), and a
  rule may grant only handled rights: on kavach's ruleset the kernel refused it.
- After the change, through `sandbox_exec`: `cat` of a file a read-only rule names prints it
  (exit 0), and a file beside it stays shut. `cp` into a file a read-write rule names writes it.
  Under a read-only rule on that file cp fails, leaving it unchanged, and a read-write rule on a
  file does not let cp create one beside it.
- `policy_landlock_add`'s doc says what a file rule allows.
- **The WASM backend.** wasmtime's host ruleset names its binary and its module, each alone,
  instead of their directories, which it named only because a file rule could not be applied. A
  rule naming a file gets no preopen, so the guest cannot reach that file: `--dir` takes only a
  directory (wasmtime refuses a file with "Not a directory"), and preopening the file's directory
  would hand the guest its siblings. A path that does not exist is still passed on and fails
  closed. With the security fix alone, wasmtime's refusal of `--dir` would have failed the exec
  instead of the 124.
- ⚠ **A policy naming a file now runs its payload with that file allowed.** Through 3.13.0 it
  failed every exec with 124: narrower than the rule asked for, and nothing ran.
- `docs/architecture/overview.md`: a rule names a directory or a file.

### Fixed — the process backend ignored `config_stdin`, and its unconfined capture `config_env` and `config_workdir`

`process_exec` has two captures: a confined one, taken for a rootfs or a policy asking for
seccomp or landlock, and an unconfined one for everything else. Neither passed the config's
stdin, so a process payload never received `config_stdin`. It inherited kavach's own stdin
instead, which is the documented meaning of an *unset* `config_stdin`: the payload read, and
consumed, whatever the host process had on stdin. The unconfined capture was
`confine_capture`, which takes no environment and no working directory, so under a policy
asking for no confinement `config_env` and `config_workdir` were dropped as well. 3.12.0 and
3.12.2 say the process backend honours both, and 3.12.2 calls an unconfined capture ignoring the
workdir "the same defect in a new place". The capture-level tests call `confine_capture_*`
directly, so none of them saw what `process_exec` passed.

Measured through `sandbox_exec` before the change, with kavach's own stdin holding
`PARENT-STDIN`. Under `policy_minimal()`: `/bin/cat` with `config_stdin` holding `CONFIG-STDIN`
printed `PARENT-STDIN`; `/usr/bin/env` with a `config_env` entry printed nothing; `/bin/pwd` with
`config_workdir("/tmp")` printed kavach's working directory. Under `policy_basic()`, the confined
capture, `cat` printed `PARENT-STDIN` too, while the environment and the workdir arrived.

- Both captures now get the config's stdin, environment and working directory:
  `confine_capture_input_env_wd` on each, with the four values read once. Unset, each is what the
  captures passed before (kavach's stdin, an empty environment, kavach's working directory), so a
  config that sets none of them runs as it did. After the change, all six cases above print what
  the config holds, and an empty `config_stdin` (length 0) is an immediate EOF on both captures.
- `config_stdin`'s doc lists the backends that honour it: the process backend and WASM. The
  backends that shell out through `kv_exec_capture` (gVisor, OCI, SGX, SEV, TDX, Firecracker,
  SY-agnos) still do not take it.
- ⚠ **A payload given `config_stdin` no longer reads kavach's stdin.** A consumer that relied on
  the old behaviour, a payload reading the host's stdin while a config named other bytes, gets the
  config's bytes now. An unset `config_stdin` still inherits kavach's stdin, as 3.11.8 documented.

### Tests

Three tests, all of which fail against 3.13.0's merge (checked by restoring it: 18 assertions
fail across the three).

- `composite_merge_carries_landlock_rules`: the merged list holds both inputs' rules, each with
  its access, and the count is its length. The list is fresh: an add on the merge reaches neither
  input, and an add on an input does not reach the merge. A side with no rules adds none; with
  neither, there is no list. A count set below the list contributes only the rules it applies.
- `composite_merge_allows_either_sides_paths`: `/bin/cat` reads a path only the base allows and
  one only the overlay allows, under the merged policy through `sandbox_exec` and through
  `composite_exec`. Where landlock is present, a path neither allows stays shut, and the base
  alone cannot read the overlay's path.
- `composite_merge_deny_all_wins`: deny-all merged with rules (in either order), with a side that
  has no landlock, or with another deny-all gives an empty list and a count of one. So does a
  count above a list that holds rules, and a count with no list. The merge's list is not the
  deny-all input's, and an add on that input is refused. (Both changed with the deny-all fix:
  `policy_landlock_deny_all` no longer leaves rules in a list, and the add is refused.) Where
  landlock is present, a merge with deny-all reads nothing, directly and through
  `composite_exec`. The control, the same rules merged with a plain policy, reads the probe.

  Against 3.13.0 this test fails on its structural assertions and on the control. Its two denials
  pass there, because that merge denied every path whatever its inputs.

Five mutants of the fix, each failing the suite at the assertions written for it: reusing the
base's list (5 assertions), letting the other side's rules through a deny-all (7), ignoring the
count bound (1), dropping landlock from the merge (19), and recognising deny-all by effect, a
count over an empty list, rather than by the sentinel (1). These counts were taken before the
deny-all fix changed `composite_merge_deny_all_wins`.

Three tests for the deny-all fix, all of which fail against the code before it. They were built
against this tree's previous `src/`, with the new predicate stood in by the body of
`composite.cyr`'s old `_landlock_denies_all`: 17 assertions fail across the three, and 1 more in
`composite_merge_deny_all_wins` (the refused add).

- `landlock_deny_all_drops_the_rules`: rules then deny-all leaves an empty list and a count of
  one; it reads as deny-all, still takes the confined path, and leaves the list a caller held
  intact. An add after deny-all is refused, in either order, and the policy stays deny-all.
  Merged with a plain policy it is deny-all, as it is alone. The predicate answers 0 for a null
  policy, no landlock, rules, and a count below the list, and 1 for a count above the list (where
  an add is refused and the list left alone) and for a count with no list.
- `landlock_deny_all_denies_the_rules_paths`: the control, rules that let `/bin/cat` read the
  probe through `sandbox_exec` and as a persistent guest. Where landlock is present, the same rules
  with deny-all, in either order, read nothing on either path, and neither does their merge with a
  plain policy.
- `landlock_count_above_the_list_denies_all`: a count set above a list of rules through the raw
  accessor. Where landlock is present, neither `sandbox_exec` nor a persistent guest applies any
  of the list's rules; this runs before the add, which through 3.13.0 would have reset the count.
  Merged, the policy is deny-all; an add is refused and the list left as it was.

Seven mutants of the fix, each failing the suite at the assertions written for it: the child
walking a deny-all policy's list (2 assertions), `policy_landlock_deny_all` keeping the list (3),
`policy_landlock_add` not refusing (12), emptying the old list in place rather than replacing it
(2), the persistent guest or `confine_child` keeping its own inline walk (1 each), and the merge
recognising deny-all by effect, a count over an empty list. That one stops the suite in
`composite_merge_deny_all_wins`: the merge copies a count's worth of rules from a shorter list,
and `vec_get` aborts.

Three tests for the WASM fix, all of which fail against the backend before it: 24 assertions,
built against this tree's previous `backend_wasm.cyr`. The new `_wasm_host_policy` was stood in
there by a function returning the caller's policy, which is what the old code passed, with
wasmtime unconfined.

- `wasm_preopens_follow_the_policy`, which needs no wasmtime: with no landlock, the workdir, and
  nothing without one. A deny-all policy preopens nothing, not even the workdir. A policy with
  rules preopens exactly their paths, not the workdir. A count below the list preopens the rules
  it counts, and a count above it nothing. A path holding `::` is refused, as a rule or as the
  workdir.
- `wasm_host_policy_confines_wasmtime`, which needs no wasmtime: the ruleset holds the policy's
  rules with their access, wasmtime's binary, `/usr` and the module, and is not deny-all; the
  policy itself is left as it was. For a deny-all policy it keeps wasmtime's paths and names none
  of the policy's. A rule past the count is left out. As first written the test expected the
  binary's and the module's directories (`/` for a module under the root, the working directory
  for a bare name); the file-rule fix narrowed each to the file.
- `wasm_guest_sees_the_policys_paths`, with wasmtime: runs the probe in `tests/wasm_fs_probe.wat`,
  carried in the suite as 818 hand-assembled bytes. With no landlock the guest has its workdir and
  reads it. A deny-all guest runs with no directory. A guest under a read-only rule and a
  read-write rule has both directories and not its workdir, reads both, and writes in the
  read-write one; where landlock is present, it cannot write in the read-only one. A guest out of
  fuel still fails while confined, and a `::` rule is refused with the reason.

CI installs no wasmtime, so there the third test returns at once and the first two cover the
change.

Eight mutants of the fix, each failing the suite at the assertions written for it: deny-all
falling back to the workdir (3 assertions), rules also preopening the workdir (3), no `::` check
(4), wasmtime left unconfined (1: the read-only write, which needs wasmtime and landlock), the
host ruleset without the module's directory (11), no `-C cache=n` (7), the host ruleset taking
rules past the count (1), and a deny-all host ruleset (3). These counts were taken before the
file-rule fix changed `_wasm_host_policy` and these tests.

Two tests for the file-rule fix, and additions to the three WASM tests, all failing against the
code before it: 13 assertions, built against this tree's previous `src/` (nothing new to stand
in for).

- `landlock_rule_on_a_file_allows_reading_it`: where landlock is present, `/bin/cat` of a file a
  read-only rule names exits 0 and prints it, and a file beside it stays shut.
- `landlock_rw_rule_on_a_file_allows_writing_it`: where landlock is present, `/bin/cp` writes into
  a file a read-write rule names (its source named by a read-only file rule). Under a read-only
  rule on the destination cp fails and the file is unchanged. A read-write rule on a file cannot
  create one beside it, and a read-write rule on the directory can.
- The WASM tests: a rule naming a file is not preopened, while a missing path still is.
  wasmtime's ruleset holds its binary and the module, each alone and not its directory, for a
  module under the root (not `/`) and a bare name (not the working directory) alike. A guest
  whose policy names a file runs, has the directory rule's path, and cannot reach the file.

Seven mutants of the fix, each failing the suite at the assertions written for it: no file mask
(13 assertions), the mask on directory rules too (3), file rights without TRUNCATE (2) or
without WRITE_FILE (2), the WASM backend preopening a file rule (3), its host ruleset naming a
directory for the module (4), and its host ruleset without the binary (1). The mask on directory
rules was caught only by the WASM test until the read-write test gained its directory case.

One test for the stdin fix, `process_exec_honours_config_io`, through `sandbox_exec` as a
consumer calls it. It runs the unconfined capture (`policy_minimal()`), the confined capture
reached by landlock rules, and, where the host loads a filter, the confined capture reached by
seccomp (`policy_basic()`). Under qemu-user, which refuses a seccomp filter, the seccomp round is
skipped; landlock is a no-op there but still takes the confined capture. In each: `/bin/cat`
prints the config's stdin, `/usr/bin/env` shows the config's variable, `/bin/pwd` prints the
config's workdir, and an empty `config_stdin` ends `cat` at once with nothing read. Each run has a
5 s deadline, so a payload left reading a terminal fails instead of hanging. Against the code
before it, 5 of the 12 assertions fail, with kavach's stdin a file or `/dev/null`: the unconfined
stdin, environment and workdir, and the stdin on both confined rounds. Five mutants, each caught
at its assertions: the confined capture without stdin (2), the unconfined capture without stdin
(1), its environment (1) or its workdir (1), and the stdin length dropped (3).

### Verified

- **3.13.1 as released.** x86-64 (kernel 7.2.6, landlock ABI 10, wasmtime 49): the suite 971 →
  **1104**, with fmt `--check` showing no drift, lint 0 warnings, vet, `check-symbols.py`, the
  security scan, fuzz (500), the bench harness and the smoke build. `cyrius distlib --all`: every
  module section of both bundles matches its source, and `check-bundles.py` passes. aarch64:
  cross-built, and the suite 942 → **1046** under qemu-aarch64 11.1.1; the agnos build links.
  The `duplicate fn` set is unchanged (130 names, all in `lib/`). Per change, as each landed:

- x86-64: the suite, 971 → **1004**. fmt `--check` with no drift across the tree, lint with 0
  warnings, vet, `check-symbols.py`, the security scan, and fuzz (500). `cyrius distlib --all`
  changes only `dist/kavach.cyr` (`composite.cyr` is not in `[lib.confine]`), and its diff is the
  source's; `check-bundles.py` passes. The `duplicate fn` set is unchanged (130 names, all in
  `lib/`).
- aarch64: cross-built, and the suite 942 → **971** under qemu-aarch64 11.1.1. qemu-user reports
  landlock ABI 0, so the four assertions that need enforcement skip there, as the existing
  landlock tests' do. The agnos build links.
- With the deny-all fix, on x86-64 (kernel 7.2.6, landlock ABI 10): the suite, 1004 → **1037**;
  fmt `--check` with no drift across the tree, lint with 0 warnings, vet, `check-symbols.py`, the
  security scan, fuzz (500), the bench harness, and the smoke build. `cyrius distlib --all`
  changes both bundles this time, since `policy.cyr` and `confine.cyr` are in both profiles; every
  module section of each bundle matches its source, the `.deps` sidecars are unchanged, and
  `check-bundles.py` passes. The `duplicate fn` set is unchanged (the same 130 names).
- With the deny-all fix, on aarch64: cross-built, and the suite 971 → **997** under qemu-aarch64
  11.1.1. The seven new assertions that need landlock enforcement skip there. The agnos build
  links.
- With the WASM fix, on x86-64 (wasmtime 49): the suite, 1037 → **1074**; fmt `--check` with no
  drift, lint with 0 warnings, vet, `check-symbols.py`, the security scan, fuzz (500), the bench
  harness and the smoke build. `cyrius distlib --all` changes only `dist/kavach.cyr`, since
  `backend_wasm.cyr` is not in `[lib.confine]`; every module section of both bundles matches its
  source, and `check-bundles.py` passes. The `duplicate fn` set is unchanged (130 names).
- With the WASM fix, on aarch64: cross-built, and the suite 997 → **1033** under qemu-aarch64
  11.1.1. The WASM tests run there, since qemu execs the host's wasmtime, and the one assertion
  that needs landlock skips. The agnos build links.
- With the file-rule fix, on x86-64 (kernel 7.2.6, landlock ABI 10): the suite, 1074 →
  **1092**; fmt `--check` with no drift, lint with 0 warnings, vet, `check-symbols.py`, the
  security scan, fuzz (500), the bench harness and the smoke build. `cyrius distlib --all`
  changes both bundles, since `security.cyr` and `policy.cyr` are in both profiles; every module
  section of both bundles matches its source, and `check-bundles.py` passes, so the confine
  bundle compiles with the new `fstat`. The `duplicate fn` set is unchanged (130 names).
- With the file-rule fix, on aarch64: cross-built, and the suite 1033 → **1038** under
  qemu-aarch64 11.1.1. The process-backend file-rule assertions need landlock and skip there; the
  WASM additions run. The agnos build links.
- With the stdin fix: the suite 1092 → **1104** on x86-64 and 1038 → **1046** on aarch64 under
  qemu, where the seccomp round skips. `cyrius distlib --all` changes both bundles, since
  `backend_process.cyr` and `lifecycle.cyr` are in both profiles.

### Performance

`bench-history.csv` gains a **3.13.1** row, pinned, with two new benchmarks:
`merge_policies_plain` **209 ns** and `merge_policies_landlock` **347 ns**. The comparison is
3.13.0 against this release with `scripts/bench-ab.py`'s sampling: 6 interleaved rounds per build,
pinned to CPU 15. The 3.13.0 side was built from a scratch copy of the tag's `src/` and benches,
because the script's own worktree under `/tmp` cannot resolve the `../` path dependencies.

| bench | 3.13.0 | 3.13.1 | Δ |
|---|---|---|---|
| `process_exec_echo` | 2.708 ms | 2.711 ms | +0.1% (ranges overlap) |
| `process_exec_confined` | 2.693 ms | 2.692 ms | −0.1% (ranges overlap) |
| `process_exec_large_output` | 130.904 ms | 127.424 ms | −2.7% (ranges overlap) |
| `gate_clean_output` | 352.50 µs | 332.32 µs | −5.7% (separate) |
| `code_scan_large_ac` | 527.39 µs | 504.22 µs | −4.4% (separate) |
| `http_path_extract` | 100 ns | 86 ns | −14.5% (separate) |

- **21 of the 27 benchmarks both builds carry show no measured change**, the exec paths among
  them. The row against 3.13.0's row reads `process_exec_echo` −7.4% and `process_exec_confined`
  −4.7%; the interleaved runs do not reproduce that, as with the earlier bimodal rows.
- ⚠ **Six have separate ranges, all faster, on code this release does not touch**:
  `gate_clean_output`, `code_scan_large_ac`, the three secrets benchmarks (−4.0% to −5.2%) and
  `http_path_extract`, which moved the same way in 3.12.9's A/B with its function unchanged then
  too. Code placement is the likely cause; not a win to claim, and not isolated.
- The changes' own costs, measured where no benchmark reaches them: carrying the rules costs
  `merge_policies` about 150 ns; a rule naming a file costs the child one `fstat`, 455 ns; the
  process backend reads four config fields. A WASM exec under a policy with rules goes from
  5.4 ms to 13.1 ms, detailed below.

Per change, as each landed, against the commit before it, with `scripts/bench-ab.py`'s method
and 5 interleaved rounds per side, pinned:

- **The merge fix.** The two merge benchmarks were new, from one pinned run: `merge_policies_plain`
  (no landlock rules, the common case) **197 ns** (191–211) and `merge_policies_landlock` (four
  rules and one) **343 ns** (331–363). Of the other 27, 26 showed no measured change
  (`process_exec_confined` 2.704 → 2.703 ms); ⚠ `http_path_extract` had separate ranges, 101 →
  87 ns, on a function the fix does not touch.
- **The deny-all fix.** 26 of 29 showed no measured change, among them the exec paths, which now
  run `_spawn_apply_landlock` in the child (`process_exec_confined` 2.701 → 2.699 ms,
  `process_exec_echo` 2.707 → 2.694 ms), and both merges (201 → 199 ns, 347 → 342 ns).
  `policy_landlock_add`'s added check is not on a benchmarked path. ⚠ Three untouched functions
  had separate ranges: `state_valid_transition_check` 6 → 5 ns, `ct_streq_64` 198 → 206 ns and
  `gate_clean_output` 355.97 → 344.31 µs.
- **The WASM fix.** 26 of 29 showed no measured change (`process_exec_confined` 2.677 →
  2.682 ms); ⚠ `ct_streq_64` 205 → 198 ns, `http_allowlist_hit` 70 → 75 ns and
  `http_allowlist_miss` 79 → 81 ns had separate ranges, with `backend_wasm.cyr` the only source
  file changed. No benchmark covers the WASM exec path, so `wasm_exec` was timed directly: the
  median of 21 runs of the probe, three rounds interleaved between the two builds, pinned. **A
  policy without landlock is unchanged, 5.4 → 5.4 ms; a policy with rules goes from 5.4 ms
  (wasmtime unconfined and cached, the rules ignored) to 13.1 ms.**
  - Most of that is `-C cache=n`: wasmtime compiling the module instead of loading it from its
    cache. Run directly, with fuel and the memory ceiling as `wasm_exec` sets them, the probe
    takes 3.7 ms cached and 7.0 ms without the cache, and the cost grows with the module.
    `NO_NEW_PRIVS`, closing inherited descriptors and the landlock ruleset add about 0.1–0.3 ms
    (measured without the fuel and memory flags, where the run stays under the polling step).
  - The rest is the capture loop's polling, not work. It polls every 1 ms for its first 8 idle
    rounds and every 5 ms after, so a payload still running after about 8 ms is noticed at the
    next 5 ms poll. The confined run crosses that line; the cached, unconfined run ends well
    inside it.
  - Keeping the cache under confinement would take wasmtime's cache configuration and a writable
    cache directory in the ruleset. Not done.
- **The file-rule fix.** One `fstat` per rule in the child, before the ruleset is applied: 455 ns
  on an `O_PATH` descriptor (200,000 calls, three rounds, pinned), against an exec of about
  2.7 ms. No benchmark applies a landlock rule (`process_exec_confined` runs `policy_strict()`,
  which names none). 28 of 29 showed no measured change; ⚠ `http_allowlist_miss` 82 → 88 ns had
  separate ranges, on a function the fix does not reach.
- **The stdin fix** reads four config fields per exec and changes which capture function the
  unconfined path calls; `process_exec_echo` and `process_exec_confined` overlap in the release
  comparison above.

## [3.13.0] — 2026-09-25

TEE attestation I. kavach now verifies SGX and TDX quotes, and a `SandboxPolicy` can require
attestation: `sandbox_exec` then releases a guest's output only if its quote verifies to the
policy's root, carries the exec's nonce and names an allowed measurement. The cryptography is
sigil's; kavach adds the policy, the nonce, the debug check and the gate. kavach's own SGX and TDX
launchers cannot fetch a quote yet, so they refuse such a policy. The fetch stays open on the
roadmap: it needs hardware to be verified on. Also: a heap overflow in
`kavach_attestation_result_new`, a CI check that the dist bundles compile for a consumer (it
caught a confine-bundle break in this release before it shipped), and aarch64 recorded as
supported, apart from namespaces and rootfs entry. 879 → **971** assertions on x86-64; 850 →
**942** on aarch64 under qemu.

### Added — SGX and TDX quote verification (`src/attestation.cyr`)

`kavach_attest_quote(backend, quote, quote_len, policy, nonce, nonce_len, now)`, over
`kavach_attest_sgx_quote` and `kavach_attest_tdx_quote`, returns an `AttestationResult`. The first
check that fails makes it `KAVACH_TRUST_CONTRAINDICATED`, with the reason in `details`:

1. The policy names a root and a measurement, the nonce is 1 to 64 bytes, and `now` is not 0,
   which sigil reads as "skip the certificates' validity dates".
2. The quote parses: SGX DCAP v3 with a P-256 attestation key; TDX v4, P-256 or P-384.
3. It verifies to the policy's root through sigil 3.12.18's `*_quote_verify_full_into`: the PCK
   chain carried in the quote, walked to the root with each certificate's validity dates; the
   PCK's signature over the Quoting Enclave's report; that report's binding of the attestation
   key; and the attestation key's signature over the quote header and body.
4. The guest is not a debug guest, unless the policy allows one. SGX `ATTRIBUTES.DEBUG` is bit 1
   (Linux's `SGX_ATTR_DEBUG`), TDX `TD_ATTRIBUTES.DEBUG` bit 0 (`TDX_TD_ATTR_DEBUG`).
5. The report data starts with the nonce.
6. The measurement is allowed: MRENCLAVE for SGX, MRTD for TDX.

A pass is `KAVACH_TRUST_AFFIRMING`, or `KAVACH_TRUST_WARNING` for a debug guest the policy allowed.
`kavach_attest_passes(result, policy)` says whether a result lets output through;
`attestation_is_acceptable` cannot, because `NONE` (no attestation done) sits above `WARNING` in its
order. The measurement, MRSIGNER and ISVSVN are reported only once step 3 has passed. sigil's
verifier works in a 64 KiB arena that kavach resets for each quote, so repeated verification does
not grow the heap.

**Not evaluated**, and `details` says so on every pass: Intel's TCB level, QE identity and
revocation. They need collateral sigil does not evaluate, so a genuine platform with an
out-of-date or revoked TCB passes. For TDX, the RTMRs, which measure the kernel and its command
line, are not checked; the allowlist pins MRTD, the TD's firmware.

### Added — the measurement allowlist in `SandboxPolicy`, and the gate in `sandbox_exec`

- `policy_attest_allow(p, hex)` allows a measurement: 64 hex digits for MRENCLAVE, 96 for MRTD,
  upper case folded, -1 for anything else. One entry makes the policy require attestation
  (`policy_wants_attestation`).
- `policy_attest_root(p, der, len)` sets the root; the bytes are copied. kavach ships no root. In
  production it is Intel's SGX root CA, which TDX quotes chain to as well.
- `policy_attest_allow_debug(p, on)`, off by default.
- `SANDBOX_POLICY_SIZE` 104 → 136. The four fields are appended, so no existing offset moves.
  `policy_new` zeroes them.

Under a policy that requires attestation, `sandbox_exec`:

1. refuses a backend that cannot attest (anything but SGX and TDX), before anything runs;
2. draws a 32-byte nonce from `getrandom`, or takes the caller's: `sandbox_exec_set_attest_nonce`
   carries a relying party's challenge and is used once;
3. dispatches. The backend has its guest put `backend_attest_nonce()` at the start of the quote's
   report data, and hands the quote back with `backend_attach_quote(buf, len)`;
4. verifies the quote as of the wall clock (`sandbox_exec_set_attest_time` overrides it, for
   recorded evidence and fixtures), records the trust level in the audit chain, and returns 0,
   withholding the output, unless the result passes. `sandbox_exec_last_attestation()` keeps it.

The nonce and quote are cleared on every path out of the dispatch, so none is left for the next.
The paths that cannot check a quote refuse a policy that requires one: `sandbox_spawn`,
`persistent_spawn_confined[_ns]` and `composite_exec`. `merge_policies` keeps the requirement: if
either input requires attestation the merge does, the allowlists are intersected, and debug is
allowed only if both allow it. Two different roots, or allowlists with nothing in common, leave a
single entry that matches no measurement, so the merged policy still requires attestation and
admits no guest.

### Not done — fetching the quote from the running guest

The roadmap's other 3.13.x item. It needs SGX or TDX hardware to be verified on; the development
machine is AMD. kavach's side of the hand-off is in place, and both launchers refuse a policy that
requires attestation, with a diagnostic, before they run anything. What each lacks first (roadmap
3.13.x):

- **SGX**: `backend_sgx.cyr` writes a manifest template and never renders it (`gramine-manifest`)
  or signs it (`gramine-sgx-sign`), so `gramine-sgx` has no enclave to start.
- **TDX**: `backend_tdx.cyr` passes QEMU no TDVF firmware. It and `backend_is_available` decide
  TDX is present from `/dev/tdx_guest`; `modinfo tdx_guest` on the development host reads "TDX
  Guest Driver", `drivers/virt/coco/tdx-guest`, the device inside a TD. So a TDX host reports the
  backend unavailable. The check stays until the launch is shown to boot: fixing only the check
  would send execs to a launch not shown to work.

A consumer with a launcher that works can register it at the SGX or TDX slot and get the gate
([example 5](docs/examples/05-tee-attestation.md)).

### Fixed — `kavach_attestation_result_new` wrote past its allocation

`AttestationResult` has seven fields, 56 bytes; the constructor allocated 48. `details`, at offset
48, went over the first word of whatever was allocated next. At construction that word was
overwritten in turn, but a later `AttestationResult_set_details` corrupted the next object. Writing
the verifier found it: `details` is set after the measurement's hex string is allocated, and the
string lost its first eight bytes. `ATTESTATION_RESULT_SIZE` is 56;
`attestation_result_fits_its_allocation` plants a word after a result and checks that it survives.

### Added — `scripts/check-bundles.py`, a CI step and a `version-bump.sh` step

For each `dist/*.cyr` it builds a throwaway consumer that vendors only the stdlib leaves the
bundle's `.deps` sidecar lists, and fails on a failed build or on any `undefined function`,
reachable or not. The freshness gate proves the bundles match the source, not that they compile:
the confine bundle shipped 3.12.4 and 3.12.5 unable to (CHANGELOG 3.12.6). This release's first
`policy_attest_allow` called `is_digit_c`, which lives in `scanning_secrets.cyr` and is not in
`[lib.confine]`. The in-tree build and every test passed, and a consumer of
`dist/kavach-confine.cyr` failed to compile. The digit check is inline now; with `is_digit_c`
restored, the script names it and fails.

### Platforms — aarch64 recorded as supported

Apart from namespaces and rootfs entry, which stay refused until the stdlib names `unshare` and
`chroot` (ADR-007). The evidence the roadmap asked for: the `aarch64 (native)` CI job, blocking
since 3.12.9, reported `853 passed, 0 failed (853 total) — seccomp loaded` for the 3.12.9 commit
(its check-run annotation, re-read for this entry). `overview.md` has a Platforms table.

### CI

- The aarch64 notices' titles had a comma, and a workflow command's title ends at the first comma:
  the 3.12.9 annotations are titled `tests (aarch64`. They are `tests (aarch64 / qemu)` and
  `tests (aarch64 / native …)` now.
- "Dist bundles compile for a consumer", after the freshness check.

### Tests

The vectors are sigil's (`tests/attest_vectors.cyr`, copied from its `sgx_verify_full.tcyr` and
`tdx_verify_full.tcyr`): an SGX DCAP v3 quote and two TDX v4 quotes (P-256, P-384), each carrying a
PEM PCK chain up to sigil's test root, and an unrelated root. The TDX quotes are debug TDs
(`TD_ATTRIBUTES` 0x0101010101010101), which makes them the default policy's reject case and the
allowed-debug `WARNING` case. The tests verify as of a fixed time inside the certificates' window,
never the clock.

- **Accept:** the SGX quote, affirmed, with its MRENCLAVE, MRSIGNER and ISVSVN; with a 64-byte
  nonce; with an upper-case allowlist entry; through the dispatcher. The TDX quotes on both curves,
  at `WARNING` with debug allowed.
- **Reject:** an unrelated root; before and after the validity window; time 0; a changed MRENCLAVE
  or MRTD; the DEBUG bit set (which breaks the signature); a measurement off the allowlist;
  another exec's nonce; nonces of 0 and 65 bytes; no root; no allowlist; a truncated quote; each
  format given to the other's verifier; a backend with no quote format; a debug TD under the
  default policy.
- **The gate**, through a stand-in SGX backend: a fresh quote is released; the same quote on the
  next exec is refused, the caller's nonce having been used once; a guest with no quote; a
  measurement off the allowlist; a backend that cannot attest, refused before it runs; kavach's SGX
  and TDX launchers answering with their diagnostic; a diagnostic leaving no nonce behind; a
  policy without an allowlist running as before.
- The three refusing paths, `merge_policies`' rules, the policy helpers' validation, the root copy,
  and the result's allocation.

Twenty mutants, each disabling one check: the debug, nonce, allowlist and time checks; the SGX
DEBUG offset; a debug guest reported `AFFIRMING`; the gate; the pre-dispatch backend check; nonce
reuse; the post-dispatch reset; the SGX and TDX refusals; the three refusing paths; the merge and
its root rule; case folding; the root copy; the result size. Each fails the suite at the assertion
written for it.

### Verified

- x86-64: the suite, 971/971; the bench harness; fuzz (500); fmt `--check`; lint, 0 warnings;
  vet; `check-symbols.py`; the security scan; `check-bundles.py`. `cyrius distlib --all`
  regenerated both bundles.
- aarch64: cross-built, and the suite 942/942 under qemu-aarch64; the agnos build links.
- Both bundles, each consumed with only its sidecar's stdlib: the full bundle verified the SGX
  vector (`AFFIRMING`); the confine bundle refused `sandbox_spawn` under a policy that requires
  attestation.
- The DEBUG bits, against Linux's `arch/x86/include/asm/sgx.h` (`SGX_ATTR_DEBUG = BIT(1)`) and
  `arch/x86/include/asm/shared/tdx.h` (`TDX_TD_ATTR_DEBUG_BIT 0`).
- Example 5 built against `dist/kavach.cyr`; its output is copied from the run.

### Performance

`bench-history.csv` gains a **3.13.0** row, pinned, with two new benchmarks: `attest_sgx_quote`
**50.7 ms** and `attest_tdx_quote_p384` **47.8 ms**, the whole of `kavach_attest_*` on the
vectors. Almost all of it is sigil's ECDSA; a TEE launch takes far longer. The comparison is
`scripts/bench-ab.py 3.12.9 .`: 6 interleaved rounds per build, pinned.

| bench | 3.12.9 | 3.13.0 | Δ |
|---|---|---|---|
| `process_exec_echo` | 2.763 ms | 2.704 ms | −2.1% (ranges overlap) |
| `process_exec_confined` | 2.711 ms | 2.701 ms | −0.4% (ranges overlap) |
| `process_exec_large_output` | 126.844 ms | 128.085 ms | +1.0% (ranges overlap) |
| `policy_strict_create` | 38 ns | 45 ns | +18.4% (separate) |
| `config_builder_full` | 96 ns | 104 ns | +8.9% (separate) |
| `gate_clean_output` | 334.50 µs | 352.63 µs | +5.4% (separate) |
| `code_scan_large_ac` | 506.01 µs | 526.79 µs | +4.1% (separate) |

- **`sandbox_exec` shows no measured change.** The row-against-row +8.9% on `process_exec_echo`
  is gone in the interleaved runs.
- **`policy_strict_create` and `config_builder_full`** are the policy growing from 13 words to 17:
  `policy_new` zeroes four more, about 7 ns.
- ⚠ **`gate_clean_output` and `code_scan_large_ac` have separate ranges on a path this release does
  not touch.** Not the 16 KB of vectors in the bench program: built with and without them, it
  measured 351.31 and 350.99 µs. So the change is in `src/`, where no function they call changed,
  but functions and globals added ahead of the scanners move where theirs land. 3.12.9's A/B saw
  the same on `http_path_extract`, whose function had not changed either. Code placement is the
  likely cause; it was not isolated.


## [3.12.9] — 2026-09-25

The P(-1) closeout before 3.13 feature work. It fixes a credential-routing defect filed from
agnosai. It adds a CI gate for the class of bug behind it: a kavach name that another module in
the build silently takes over. It closes two ways around the seccomp deny list, makes a rootfs
always enter its own mount namespace, and fixes an agnos `mkdir` that took the mode as a path
length. It also makes the native aarch64 CI job blocking, pins the benchmarks, and audits the
docs. A security review of twelve modules found six more defects, all fixed here with tests: a
heap overflow in OCI spec generation, host fds leaking into persistent guests, netlink audit
controls reported as applied when the kernel refused them, two symlink-following quarantine
writes, and a stale flag that let `sandbox_exec` skip the externalization gate. 812 → **879**
assertions on x86-64; 791 → **850** on aarch64 under qemu.

### Breaking

No first-party consumer (aethersafha, agnosai, mehman, stiva) uses any of these names; each
migration is a mechanical rename.

- **Renamed:**
  - `InjectionMethod`'s `ENV_VAR` / `FILE` / `STDIN` → `KAVACH_INJECT_ENV_VAR` / `_FILE` /
    `_STDIN`;
  - `AttestationTrust`'s `CONTRAINDICATED` / `WARNING` / `NONE` / `AFFIRMING` → `KAVACH_TRUST_*`;
  - `syserr_new` / `_pack` / `_kind` / `_errno` / `_message` / `_print` → `kavach_syserr_*`,
    and `result_print_err` → `kavach_result_print_err`;
  - `attestation_result_new` → `kavach_attestation_result_new`;
  - `agnosys_json_emit_cstr_or_null` → `kavach_json_emit_cstr_or_null`;
  - `struct AuditEntry` → `KavachAuditEntry`, so its accessors are `KavachAuditEntry_*`.
- **Removed, unused in kavach and in every consumer:** `agnosys_is_hex_char`,
  `agnosys_is_name_char`, `agnosys_cstr_starts_with`, `agnosys_run_capture`,
  `agnosys_run_checked` (which exec'd by path), `agnosys_read_fd_to_str`, `is_syscall_err`,
  `wrap_syscall`, `file_restrict_mode`, and `observability.cyr`'s `SpawnedProcess` with
  `spawned_process_new`.
- **The exec-safe seccomp filter denies more.** `clone` with any `CLONE_NEW*` flag and the new
  mount API are now killed, and `clone3` returns `ENOSYS`. A payload that creates namespaces (a
  nested container runtime, a user-namespace sandbox) dies under the filter.
- **`confine_child` with a rootfs creates namespaces even when `want_ns` is 0**, and fails closed
  (exit 123) where the host has none. Only a direct caller of the exported function sees this;
  kavach's own paths always passed 1 with a rootfs.
- **Calls that failed quietly now return errors.** `audit_set_enabled`, `audit_add_rule`,
  `audit_delete_rule` and `audit_send_event` return the kernel's refusal; unprivileged, that is
  EPERM. `quarantine_update_status` returns `KAVACH_ERR_IO_ERROR` for a failed write, a symlinked
  entry, or an unknown id. `quarantine_storage_new` returns 0 for a `base_dir` that is a symlink
  or not ours.

### Fixed — a stdin secret could be returned as an env var (`InjectionMethod.STDIN`)

Filed from agnosai 2.0.5 on 2026-08-22, open since. cyrius hoists enum members to global names
under last-definition-wins and is silent when two constants share a name; the enum qualifier is
cosmetic. The stdlib's `lib/io.cyr` defines `var STDIN = 0`, and kavach's `InjectionMethod` had
`STDIN = 2` next to `ENV_VAR = 0`. agnosai measured the result in its own dependency set: where
`io.cyr` came last, `InjectionMethod.STDIN == InjectionMethod.ENV_VAR`. Then:

- `credential_proxy_env_vars` returned each stdin secret as an env pair with a null variable name;
- `credential_proxy_stdin_payload` picked up every env-var secret as well.

kavach's own unit orders `io.cyr` first, so its tests never saw it.

- **Fix.** The members are `KAVACH_INJECT_*` (ADR-006's crate prefix). `AttestationTrust`
  went the same way in the same pass: `attestation_is_acceptable` compares its members
  numerically, so a foreign `WARNING` resolving to 3 would have passed an `AFFIRMING` bar, and
  dhancha already defines `NONE = 0`.
- **Test.** `credential_methods_do_not_alias` pins the three values. It asserts that `STDIN` is
  the stdlib's 0 in kavach's unit, which a re-added bare `STDIN` member fails. It also routes a
  mixed list of env, stdin and file refs, each exactly once.
- The issue is archived with its resolution.

### Added — a CI gate for names another module can take over (`scripts/check-symbols.py`)

Fixing these one at a time leaves the next one live, so 3.12.9 gates the class.

- **What it checks.** The gate parses every top-level `fn`, `var`, enum member, and derived struct
  accessor in kavach's `[lib]` modules and in every `lib/` module (skipping macOS / Windows
  blocks, which kavach never builds). Enum members get cyrius's implicit numbering.
- **What fails.** A name kavach defines twice; a `fn` or accessor shared with `lib/`; or a
  constant shared with `lib/` at a different value.
- **What is only reported.** The 29 errno constants kavach shares with sigil and the stdlib at
  equal values. `--tree ..` also lists names shared with sibling first-party bundles, which no
  single repo's CI sees.
- **On 3.12.8 it reports exactly 20 violations**, all fixed here:
  - the internal `SpawnedProcess_pid` / `_set_pid` duplicate, from a dead second struct;
  - `STDIN = {0, 2}`;
  - seventeen functions shared with sigil: the `syserr_*` family, `result_print_err`, seven
    `agnosys_*` helpers, `is_syscall_err`, `wrap_syscall` and `attestation_result_new`.
- **On 3.12.9 it reports none.** `duplicate fn` warnings in a kavach build go from 149 to 130, and
  the remaining 130 are all `lib/`-internal (below).
- **Also renamed:** kavach's `AuditEntry`. stiva, a consumer, defines its own `AuditEntry`, where
  `timestamp` is field 0 rather than 3, and both generated `AuditEntry_timestamp`. In stiva's
  binary one accessor served both structs. stiva does not use kavach's audit chain, so it was
  latent there.
- Exceptions go in `scripts/symbol-allow.txt`, which is empty.

### Fixed — two ways around the exec-safe deny list

The filter denies `mount` and `unshare` because a payload must not re-namespace itself or mount,
but two other routes reached the same place.

- **The new mount API.** `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`,
  `mount_setattr` and `open_tree_attr` (428–433, 442, 467; the same on both architectures) are
  now denied. `fsopen` + `fsconfig` + `fsmount` + `move_mount` builds and attaches a filesystem
  without `mount(2)`.
- **`clone` and `clone3`.** `CLONE_NEWUSER | CLONE_NEWNS` in a clone makes a child that can mount
  in its own namespace. The filter now loads `clone`'s flags and kills on any of the seven
  `CLONE_NEW*` bits (`0x7E020000`). The exit-signal byte stays out of the mask, so a plain fork
  passes. `clone3` passes its flags in a struct seccomp cannot read, so it gets `ENOSYS`, not
  `KILL`: glibc then falls back to `clone`, which the filter tests.
- **Measured.** A multithreaded Python program (`pthread_create` tries `clone3` first) runs under
  the filter and exits 0.
- **Size.** The filter is 40 instructions on x86-64 (27 before) and 38 on aarch64.
- **Tests.** Four new probes in `seccomp_kills_what_it_denies`:
  - `clone(CLONE_NEWNS)` dies by SIGSYS, where unfiltered it returns;
  - `clone3` gets `ENOSYS`, where unfiltered the kernel refuses its empty struct with `EINVAL`;
  - `fsopen` dies by SIGSYS, where unfiltered it returns;
  - `clone(SIGCHLD)`, a plain fork, still runs under the filter.

  The shape test reads back every tail instruction. The x86-only i386-gate probe now skips on its
  own instead of returning early.

### Fixed — a rootfs is always entered inside a mount namespace of its own

`_spawn_enter_rootfs` makes `/` private and then chroots. `confine_child_wd` created namespaces
only when `want_ns` was set, so a caller passing 0 with a rootfs ran that `mount` in its own mount
namespace, which as root is the host's. kavach's callers always passed 1 with a rootfs, but the
function is exported (`dist/kavach-confine.cyr`). Now a rootfs implies its namespaces.

`rootfs_always_gets_a_mount_namespace` runs the sequence in a child with `want_ns = 0` and
compares `/proc/self/ns/mnt` with the parent's. It ends in a new namespace here, and accepts the
fail-closed 123/118 on a host without namespaces. Without the fix it exits 119.

### Fixed — agnos: `mkdir` took the mode as a path length

`sys_mkdir` is `(path, mode)` on Linux and `(path, pathlen)` on agnos. The compiler cannot catch
that: the arity is the same, only the meaning differs. kavach called the Linux form at seven sites
that compile for agnos. There every `sys_mkdir(dir, 448)` asked for a directory named by the first
448 bytes at `dir`, and the quarantine store is reachable on agnos. The sites now go through
`kv_mkdir`, a shim beside `kv_unlink` / `kv_rmdir`.

The sweep compared every `sys_*` call that compiles for agnos with the agnos peer's signature. The
other mismatches (`sys_unlink`, `sys_rmdir`, `sys_waitpid`) are already the agnos arms of those
shims.

### Fixed — defects from a security review of twelve modules

The P(-1) audit ran a review over `credential_http`, `quarantine`, `scanning_gate`,
`sandbox_exec`, `cgroup`, `persistent`, `spawn`, `backend_wasm`, `backend_firecracker`,
`oci_spec`, `mac` and `kernel_audit`. Each finding was reproduced before it was fixed. Each fix
has a test that fails without it (a mutant per fix). The HTTP proxy's parsing, allowlist and
loopback bind, `oci_json_escape`, and `mac.cyr`'s context validation came back clean.

- **Heap overflow in OCI spec generation.** With a rootfs, `oci_generate_spec` writes argv as
  `"tok",` per token, and the buffer counted the command once with no framing: past about 1000
  tokens it wrote past `buf`, and the review's 1500-token probe crashed. The token count is now
  part of the size. A final check refuses the spec if the writes ever reach the capacity: a bump
  allocator hides such a write, since the bytes land in memory already handed out and the spec
  still looks right, which is how this one survived. `oci_spec_argv_many_tokens` builds 3000.
- **Host fds leaked into persistent guests.** `sandbox_spawn` and the confined capture close
  inherited fds before exec; the persistent guest never did. The credential proxy's listener was
  also not close-on-exec, and the review found it at fd 3 inside a confined guest, where the guest
  could accept on it. The persistent child now runs the same sweep (keeping only the pinned exec
  fd). The listener is created with `SOCK_CLOEXEC` and connections accepted with
  `accept4(…, SOCK_CLOEXEC)`. `SOCK_CLOEXEC` moved to `util.cyr` so every build has it.
  `persistent_guest_closes_inherited_fds` plants fd 57 and lists the guest's fds;
  `credential_http_listener_is_cloexec` reads the flag back.
- **Netlink audit controls reported success the kernel had refused.** `audit_set_enabled`,
  `audit_add_rule` / `audit_delete_rule` and `audit_send_event` returned Ok as soon as the request
  was sent; none read the reply. The kernel answers a refusal with an NLMSG_ERROR regardless, so,
  unprivileged, enabling auditing or adding a watch failed with EPERM and the caller was told it
  was in place. They now ask for an ack and return the kernel's answer. Each request has its own
  sequence number; every request used to be seq 1, so a stale reply looked current.
  `audit_get_status` read the errno with a zero-extending load: -1 came back as 4294967295. The
  test suite had never included `kernel_audit.cyr`; `audit_control_reports_kernel_refusal`
  (unprivileged only: as root it would really change the host) checks all three calls. Under
  qemu-user the refusal is EINVAL (qemu's netlink translation), and the test accepts any errno.
- **`quarantine_update_status` followed symlinks and hid failures.** It wrote with
  `file_write_all`, which creates at 0644 and follows a link, and returned OK whatever happened.
  A `.meta` symlink truncated and overwrote its target, and a lost approve or reject was reported
  as recorded. It now opens the existing entry with `O_TRUNC | O_NOFOLLOW` (no `O_CREAT`) and
  returns `KAVACH_ERR_IO_ERROR` on any failure.
- **`quarantine_storage_new` chmod'ed through a symlinked `base_dir`.** `chmod` by path followed
  a pre-planted link to its target, and every entry after it was stored there. It now opens the
  directory `O_DIRECTORY | O_NOFOLLOW`, checks the owner, `fchmod`s the fd, and returns 0 for
  anything else.
- **A stale flag let `sandbox_exec` skip the gate.** The "this result is a diagnostic" flag is
  process-global. It was set by the diagnostic constructors and cleared only by
  `backend_capture_finish`, so a backend building its result another way (noop does; a consumer's
  registered backend may) inherited the previous exec's flag. The review's probe got an RSA private
  key through unscanned that way; the test reproduces the skip on the noop backend. The flag is now
  cleared before every dispatch (`backend_diagnostic_reset`).
- **The cgroup prelude exec'd a bare `sh`.** `execve` does no PATH search, so on a host where
  kavach creates cgroups every limited payload either ran `./sh` from its working directory or
  exited 127 without running. It is `/bin/sh` now, pinned like every other exec.
- **The credential proxy's memory grew with every request.** Each request allocated 8 KiB from an
  allocator that never frees (the review measured about 8.5 KB a request). One buffer per proxy is
  reused now, since
  connections are served one at a time. `credential_http_proxy_serves_over_loopback`, the proxy's
  first end-to-end test, serves two requests on it (200 with the secret, 403 off the allowlist).

### CI

- **`aarch64 (native)` is blocking.** It ran green on both 3.12.8 runs (CI and the release gate).
- **Every test job now emits a notice** with its pass count and, where it matters, whether
  seccomp loaded. Job logs need admin rights; the checks API serves notices without
  authentication, so a run can be read from outside. A green run had only said that nothing
  failed.
- **A symbol-collisions step** runs `scripts/check-symbols.py`.
- **Actions moved off Node 20**, which runners were forcing onto Node 24 with a deprecation
  warning: `checkout` v7, `upload-artifact` v7, `download-artifact` v8, and
  `softprops/action-gh-release` v3. Each major's release notes were checked; nothing here depends
  on what changed.

### Benchmark tooling

- `scripts/bench-history.sh` runs the benchmarks pinned to one CPU (`taskset`; the last CPU,
  or `KAVACH_BENCH_CPU`). Unpinned, the exec rows were bimodal, so 3.12.7 and 3.12.8 each needed
  a separate pinned comparison.
- `scripts/bench-ab.py <ref-a> <ref-b>` builds two refs, or one ref and the working tree (`.`), in
  temporary worktrees. It runs them interleaved on one CPU and prints medians, whether the ranges
  overlap, and the delta. It replaces the ad-hoc scripts used for 3.12.6 to 3.12.8.

### Docs

- **ADR-004** gets a status table checked against the source. Seven of its nine deferrals have
  shipped; async exec and full regex remain, and so does §2's quote verification (3.13–3.14).
- **ADR-006** gets an amendment: its §4 overlaps are closed, and gated.
- **The guides and examples** were checked against the current API. No removed or renamed call
  remained, but they used `Backend.X`. The enum has been `KavachBackend` since 3.11.15; the old
  qualifier compiled only because qualifiers are cosmetic.
- **`overview.md`** has the `KAVACH_INJECT_*` names. Its scoring rows now say when the process
  backend isolates the network, and that the three Landlock network and scope rows add score for
  controls nothing applies; the roadmap tracks either applying them or no longer scoring them.
- **`SECURITY.md`**'s Supported Versions table listed 2.1.x as the active Cyrius line; 1.x and 2.x
  were the Rust line. It now names 3.12.x, with fixes forward-only.
- **The roadmap** drops 3.12.9. Its ADR-004 references pointed at the wrong sections. Two
  decisions go to "Beyond 3.x": the generic public names still shared with sibling bundles, and
  the Landlock network rules. The aarch64-support record goes to 3.13.x.
- **CLAUDE.md** gains two DO-NOTs, one for names another module can own and one for `sys_*` calls
  whose agnos form differs.

### Verified

- fmt 0 drift; lint 0 in `src/` (the test file keeps its 7 pre-existing long lines); `vet` clean;
  `check --with-deps src/lib.cyr` clean; `scripts/check-symbols.py` ok (1064 names, 61 `lib/`
  modules).
- Builds: plain, `CYRIUS_DCE=1`, `--agnos` and `--aarch64`. All four have 0 undefined and no
  raw-syscall warning. `duplicate fn` names: 149 → **130**; every one kavach owned is gone.
  - 129 of the 130 are the stdlib's `bayan-json.cyr` against its `bayan.cyr`. samay and
    ai-hwaccel pull bayan 1.5.7's JSON profile beside the 6.6.6 snapshot's bayan 1.5.6, and one of
    the doubled functions (`bayan_f64_parse`) differs: 1.5.7's fix for parsing past 19
    significant digits.
  - The 1.5.7 copy is defined last and wins. kavach parses no JSON floats. It resolves when the
    cyrius snapshot carries bayan 1.5.7.
  - The last is `uname_release`, sigil against the stdlib's `sys.cyr`.
- Tests **879/879** (x86-64); **850/850** (aarch64) under Ubuntu 24.04's qemu 8.2.2, also with
  `CYRIUS_DCE=1`, and under 11.1.1. samay **12/12**; fuzz ok.
- Mutants: 14, each failing at least one assertion without its fix. Eight are for the review's
  findings (both halves of the fd leak count separately), and six for the filter tail, the mount
  API, the rootfs namespace, and a re-added bare `STDIN`.
- `distlib --all --check` fresh; `deps --verify` 75/0; the CI security scan, run under `bash -e`
  with GNU grep, is clean.
- Consumers on cyrius 6.6.6, both building clean and running:
  - a confine-only one, declaring exactly the 18 sidecar leaves: a 40-instruction exec filter, with
    seccomp available;
  - one with a real `[deps.kavach]` and the README's 33 leaves, which vendors the 3.12.9 bundle and
    runs `sandbox_exec`.

### Performance

`bench-history.csv` gains a **3.12.9** row, the first taken pinned to one CPU. The comparison is
`scripts/bench-ab.py 3.12.8 .`: 5 interleaved rounds per build, pinned.

| bench | 3.12.8 | 3.12.9 | Δ |
|---|---|---|---|
| `process_exec_echo` | 2.842 ms | 2.809 ms | −1.2% (ranges overlap) |
| `process_exec_confined` | 2.785 ms | 2.681 ms | −3.7% (ranges overlap) |
| `gate_clean_output` | 338.03 µs | 333.90 µs | −1.2% (ranges overlap) |
| `credential_env_vars_100` | 14.71 µs | 14.35 µs | −2.4% (ranges overlap) |
| `http_path_extract` | 97 ns | 101 ns | +4.1% (separate) |

- **No measured change from any code this release touched.** The exec filter is 13 instructions
  longer, and `process_exec_confined` does not show it.
- **`http_path_extract` is the one row with separate ranges**, and its function
  (`_http_extract_secret_name`) is unchanged. Other functions in the same file changed size, and
  this row has moved with code placement since 3.12.6 (marked † there).
- ⚠ **A first run of the same A/B read `gate_clean_output` +10.8% with separate ranges.** It ran
  while the security review was building and testing unpinned in the background. Re-run on a quiet
  host, it is −1.2% with overlapping ranges.
- ⚠ **Row against row, the CPU-only benchmarks read +2% to +9%** against 3.12.8, whose row was
  unpinned. The interleaved comparison shows none of that, so the difference is the pinned CPU. The
  exec rows, bimodal unpinned in 3.12.7 and 3.12.8, are within ±1.6% of the previous row.


## [3.12.8] — 2026-09-25

The ABI repairs pinned ahead of 3.13. The seccomp filter now checks the architecture. Every
syscall number kavach writes is correct for the architecture it runs on, or refuses to compile
there. CI builds and runs aarch64. This is the first release whose whole test suite passes on
aarch64 (under qemu-user, 791/791; 3.12.7 failed 19 assertions and then segfaulted).

Two behaviour changes, both fail-closed; see **Breaking**. A 32-bit or x32 syscall under a kavach
seccomp filter now kills the process. On aarch64, namespaces and rootfs entry are refused until
the stdlib names `unshare` and `chroot`. ADR-007 records the decisions.

### Breaking

- **A 32-bit payload dies under a kavach seccomp filter.** Every filter now kills any
  `seccomp_data.arch` other than the build's own, and on x86-64 any x32 call. An i386 binary on
  x86-64, or an AArch32 binary on aarch64, is killed at its first syscall after exec. To run one,
  use a policy with `seccomp_enabled = 0`.
- **Removed from `src/sys_security_syscalls.cyr`, and so from both bundles:** `SYS_SOCKET_NR`,
  `SYS_BIND_NR`, `SYS_SENDTO_NR`, `SYS_RECVFROM_NR`, `SYS_PIVOT_ROOT_NR`, and that file's second
  copy of `SYS_AGNOS_AUDIT_LOG` (`kernel_audit.cyr` keeps its own). They were raw x86-64 numbers,
  and no first-party repo references them. Migrate to the stdlib's `sys_socket`, `sys_bind`,
  `sys_sendto` and `sys_recvfrom`, or its `SYS_*` names. `SYS_UNSHARE` and `SYS_CHROOT_NR`
  remain, but are now declared only when building for x86-64.

### Fixed — the seccomp filter checks the architecture

Both filters loaded only `seccomp_data.nr` and compared it with x86-64 numbers. seccomp(2) warns
that this is not enough: each ABI numbers syscalls differently, and one process can use more than
one.

- **On x86-64, a denied call could be made through the i386 gate.** Measured against the 3.12.7
  exec filter, built from the tag, on a kernel with IA32 emulation and x32 enabled:
  - a native `umount2` was killed;
  - the same `umount2` through `int 0x80` (i386 number 52, which x86-64 reads as `getpeername`)
    ran, and returned `ENOENT`;
  - an x32 `getpid` ran, and so did an i386 `getpid`.
- **On aarch64, the filter denied the wrong calls.** x86-64 `ptrace` (101) is aarch64
  `nanosleep`, so the filter killed `nanosleep`, and the real `ptrace` (117), `mount` (40) and
  `unshare` (97) went through. This is read from the tables, not run: qemu-user refuses to load
  filters, and it has not been on hardware.
- **Fix.** Every filter starts with an architecture check. It loads `arch`, kills anything but the
  build's `AUDIT_ARCH_*`, then loads `nr`. On x86-64 it also kills any `nr` with bit 30 set (x32).
  The deny and allow tables are per-architecture, one column each, with native numbers from
  `asm/unistd_64.h` and `asm-generic/unistd.h`. They are deliberately not the stdlib's `SYS_*`
  names, which on aarch64 include x86 numbers renumbered only at a `syscall()` site.
- **One builder.** Both filters come from `_seccomp_build`, and the basic filter's 23 hand-written
  instructions are gone. Each filter is 27 instructions on x86-64 (was 23) and 25 on aarch64,
  which has no `sysfs` or `arch_prctl`.
- **New API:** `security_seccomp_native_arch()`, plus the constants `AUDIT_ARCH_X86_64`,
  `AUDIT_ARCH_AARCH64`, `BPF_JMP_JGE_K`, `SECCOMP_DATA_NR`, `SECCOMP_DATA_ARCH` and
  `X32_SYSCALL_BIT`.

**Tests.**

- `exec_seccomp_filter_shape` and the new `basic_seccomp_filter_shape` read back every prologue
  byte. They check the per-architecture counts (20 or 19), that each JEQ lands on its target, and
  that the x32 branch lands on the KILL. They also check `mount`, `ptrace` and `unshare` in the
  right numbering, and that `nanosleep` is not denied. The expected pairs are written out in the
  test, not read from the tables.
- `seccomp_kills_what_it_denies` forks a child per way into the kernel: a denied native call, an
  x32 call, and `int 0x80`. Each is expected to die by SIGSYS under the filter and to return
  without it. The two x86-only ways run on x86-64 only.
- The same probes, built against the 3.12.7 tree, reproduce the gap: the native call is killed,
  and the x32 call, the i386 `getpid` and the i386 `umount2` all run.

Five mutants each fail:

- no x32 check: 3 failures, including the SIGSYS probe;
- the x32 jump off by one: 16. The kernel rejects that filter, and every seccomp test now says so;
- the arch JEQ inverted: 12;
- `nr` loaded where `arch` should be: 10;
- the x86-64 column swapped for aarch64's: 20.

### Fixed — `security_syscall_name_to_nr` answers in the build's numbering

It returned the x86-64 number on every architecture. The map is now two-column like the filter
tables. A name the build's architecture lacks maps to -1, rather than to another call's number.
On aarch64 that is `open`, `stat`, `access`, `pipe`, `dup2`, `fork`, `mkdir`, `rmdir`, `unlink`
and `chmod`, whose libc uses the `*at` forms, `pipe2`, `dup3` and `clone`.

### Fixed — aarch64 refuses `unshare` and `chroot` instead of running other calls

The stdlib names neither call, and kavach issued the x86-64 numbers. Measured under
`qemu-aarch64 -strace` on cyrius 6.6.6 codegen:

- raw 272 runs `kcmp`;
- raw 161 runs `sethostname`, with the rootfs path as the name and whatever `x1` held as the length;
- native 51 is renumbered to 204, `getsockname`;
- native 97 does reach `unshare`.

What that meant through 3.12.7:

- Namespace creation on aarch64 failed, closed: `kcmp`, handed the clone flags as a pid, answers
  `ESRCH`. So no aarch64 sandbox got a namespace.
- Rootfs entry was never reached on kavach's own paths, because the namespace step before it
  failed first. Reached as root, with a stray length of 64 or less, it would have renamed the
  host's UTS namespace and returned 0. The payload would have run in the host's filesystem,
  reported as confined.

**Why not the native numbers.** 51 cannot be reached through `syscall()` at all. 97 works today
only because nothing claims it. The cyrius guide's rule 3 is to never write an aarch64-native
number under an aarch64 `#ifdef`, because the translation rows match numbers, not intent. That is
already live in the first-party tree: takumi's native `ppoll` (73) runs as `flock` since cyrius
6.6.4 added a `73→32` row (measured; takumi pins 6.6.2, so it is not hit yet).

**Fix.**

- `security_create_namespace` returns not-supported on aarch64, and `spawn_namespaces_available`
  answers 0.
- `_spawn_enter_rootfs` returns -1 before its private mount.
- `SYS_UNSHARE` and `SYS_CHROOT_NR` are declared only under `#ifdef CYRIUS_ARCH_X86`, so an
  aarch64 use is a compile error.
- A confined child that needs either call exits 123, the code it already exited with.
- Requested upstream: `cyrius/docs/development/issues/2026-09-25-kavach-unshare-chroot-unnamed-aarch64-chroot-unreachable.md`.
  The refusals lift when the stdlib declares `SYS_UNSHARE` and `SYS_CHROOT`.

### Fixed — the OCI state-root check reads `struct stat` at the right offsets

`_oci_dir_is_ours` read `st_mode` and `st_uid` at x86-64 offsets (+24, +28) on every
architecture. aarch64 keeps them at +16 and +24, so there it compared the owner's low bits as the
mode and the group as the owner, and refused every state root. Every OCI run on aarch64 failed.
That was 8 of the 9 failing test groups under qemu at 3.12.7 (17 of 19 assertions). It was also
the segfault: `oci_err_path_is_uid_scoped` handed the refused (null) path to `strstr`.

- **Fix.** It reads through the stdlib's `STAT_MODE` and `STAT_UID`. agnos returns before
  reading, because agnos's `stat` has no owner field.
- **Tests.** `oci_state_root_rejects_a_hostile_dir` now covers the owner branch with `/proc/1/fd`,
  a root-owned directory at mode 0500 on any Linux host. It passes the type and permission checks,
  so only the owner check can refuse it.
- **Mutants.** Without the owner check, exactly this assertion fails. Reading the uid at the mode
  offset fails 18. Seventeen are the same assertions in the same eight OCI groups that failed on
  aarch64 at 3.12.7, which confirms what those were. The eighteenth is the scratch-path check
  where aarch64 segfaulted.
- **The segfault.** `oci_err_path_is_uid_scoped` now stops on a null path instead of crashing the
  suite.

### Changed — stdlib names in place of raw numbers

- `kernel_audit.cyr` opens its netlink socket through `sys_socket`, `sys_bind`, `sys_sendto` and
  `sys_recvfrom`. They were raw 41, 49, 44 and 45, right on aarch64 only because cyrius renumbers
  those four.
- `kv_sleep_ms` uses `sys_nanosleep`, where it passed a raw 35. This was planned for 3.12.9 and
  pulled forward.
- `src/` now contains no `syscall(<number>)` at all.
- `dist/kavach-confine.deps` drops `net`. It was kept only because comments in the trimmed
  `sys_security_syscalls.cyr` named `sock_recv`, a `net.cyr` symbol. A consumer declaring exactly
  the new 18 leaves builds and runs on x86-64 and aarch64.

### CI

- **`aarch64` (blocking).** Cross-builds `src/main.cyr` for aarch64 and agnos, smoke-runs the
  aarch64 binary, and runs the test suite under qemu-aarch64. Locally that is 791/791 under
  Ubuntu 24.04's qemu 8.2.2 (also with `CYRIUS_DCE=1`, as CI builds) and under 11.1.1.
- **`aarch64-native` (informational).** Runs the same test binary on an `ubuntu-24.04-arm`
  runner, where seccomp filters actually load. The aarch64 tables have not met a real kernel yet,
  so this job reports without blocking until its first green run. Then drop `continue-on-error`,
  and aarch64 exec support can be claimed.
- **The security scan's `syscall 59` gate never fired.** The scan ran plain `grep`, where `\(`
  opens a group, so that pattern did not compile. GNU grep printed "Unmatched ( or \(", the scan
  discarded that stderr, and every tree passed the gate, including one with a planted
  `syscall(59, …)`. (The `/etc` pattern has no `\(` and did work.)
  - It now uses `grep -E`, and a pattern that does not compile fails the job.
  - Two new gates: any `syscall(<number>)` in `src/`, and any `SYS_*` number declared outside
    `sys_security_syscalls.cyr` and `kernel_audit.cyr`.
  - The script, extracted from the workflow and run under `bash -e` with GNU grep, passes this
    tree and flags 3.12.7's raw 35. It also flags a planted `syscall(59, …)` (under both syscall
    gates) and a planted `SYS_FOO = 12`.

### Tests

- x86-64: 753 → **812** assertions.
- aarch64 under qemu-user: 3.12.7 failed 19 assertions in 9 groups and then segfaulted; 3.12.8
  passes **791/791**.
- **Seccomp-dependent tests fail closed.** `process_real_exec` and the persistent default path
  assumed seccomp loads. On a host that refuses it (qemu-user answers `PR_SET_SECCOMP` with
  `EINVAL`, seen in `-strace`), they now assert the fail-closed 125, as
  `sandbox_spawn_applies_seccomp` already did.
- **"This host has no seccomp" is now asked with a one-instruction filter**
  (`_t_host_loads_seccomp`), not with kavach's own. `spawn_seccomp_available` probes with the exec
  filter, so a filter the kernel rejected used to read as "no seccomp here", and every test
  allowing for that host accepted the bug. `seccomp_filter_actually_loads` now fails when the host
  loads the trivial filter and not kavach's.
- **Two tests no longer crash the suite on a regression; each now reports a failed assertion.**
  - `sandbox_spawn_applies_seccomp` handed `spawn_exit_name`'s 0 (not a confinement code) to
    `strstr`, which crashed the run under the arch mutants.
  - `oci_err_path_is_uid_scoped` handed a null path to `strstr`, which is the segfault aarch64
    hit at 3.12.7.
- The prlimit helper is generalized to `_t_set_rlimit`. The SIGSYS probes zero `RLIMIT_CORE`, so
  an expected kill does not store a core dump.

### Docs

- ADR-007: native-ABI-only filters, per-architecture tables, and refusal over native numbers.
- The roadmap drops 3.12.8 as shipped. 3.12.9 gains three items found here:
  - a deny list that `mount` alone does not cover (the new mount API, and `clone`/`clone3` with
    namespace flags);
  - `confine_child` entering a rootfs with no mount namespace when a caller passes `want_ns = 0`;
  - flipping the native aarch64 job to blocking.

  "Blocked — awaiting upstream" gains the aarch64 refusals, which lift with the cyrius filing.
- `SECURITY.md` lists the architecture check as resolved.
- The CLAUDE.md syscall rule now covers native numbers.

### Verified

- fmt 0 drift; lint 0 in `src/` (the test file keeps its 7 pre-existing long lines); `vet` clean;
  `check --with-deps src/lib.cyr` clean.
- Builds: plain, `CYRIUS_DCE=1`, `--agnos` and `--aarch64`. All four have 0 undefined, no
  raw-syscall warning, and the same 149 `duplicate fn` names as 3.12.7.
- Tests **812/812** (x86-64) and **791/791** (aarch64, qemu 8.2.2 and 11.1.1). samay **12/12**;
  fuzz ok.
- `distlib --all --check` fresh; `deps --verify` 75/0.
- Consumers on cyrius 6.6.6, both building clean and running:
  - a confine-only one, declaring exactly the 18 sidecar leaves: 27 filter instructions on
    x86-64, 25 on aarch64 under qemu;
  - one with a real `[deps.kavach]`, which vendors the 3.12.8 bundle and runs `sandbox_exec`.

### Performance

`bench-history.csv` gains a **3.12.8** row. The comparison below is medians of 5 interleaved
runs against a build of the 3.12.7 tag, pinned to one CPU.

| bench | 3.12.7 | 3.12.8 | Δ |
|---|---|---|---|
| `process_exec_echo` | 2.672 ms | 2.714 ms | +1.6% (ranges overlap) |
| `process_exec_confined` | 2.773 ms | 2.666 ms | −3.9% (ranges overlap) |
| `audit_chain_record_to_tmpfs` | 12.05 µs | 12.56 µs | +4.2% (ranges overlap) |
| `cgroup_wrap_argv` | 350 ns | 364 ns | +4.0% (ranges overlap) |

- **The architecture check costs nothing measurable.** It adds four BPF instructions to each
  syscall of a confined child on x86-64 (three on aarch64), against a fork and exec of about
  2.7 ms.
- **No row moved with separate ranges.** Every other row is within ±2.6%, and neither the `audit`
  nor the `cgroup` code changed.
- ⚠ **The release row is a single unpinned run**, and it reads +3% to +8% on CPU-only benchmarks
  whose code did not change, and −19.9% on `process_exec_confined`. None of that survives the
  pinned comparison. It is the frequency-scaling behaviour recorded at 3.12.7; the fix for the
  tooling is on the 3.12.9 list.

## [3.12.7] — 2026-09-24

Closes the last open ADR-005 residual, H4, and keeps the audit log readable after a torn record.
No API change; `kv_exec_pin`, `kv_exec_child` and `kv_exec_capture` are new.

### Fixed — H4: a child execs the binary kavach pinned, not whatever is at the path (ADR-005 §H4)

A binary chosen by path was exec'd by that path in the forked child. So a local attacker who could
write to a directory on that path could swap the file between kavach committing to it and the
exec. That applied to the runtimes found with `kavach_path_exists` (runc/crun, runsc, firecracker,
qemu for SEV and TDX, gramine-sgx, wasmtime) and to the absolute program a command names. ADR-005
recorded it as the one open residual, waiting on `execveat`. The stdlib now has `sys_execveat`, so
it is closed here.

- **Pinning.** `kv_exec_pin` (`src/util.cyr`) opens the binary in the parent, before fork, as an
  `O_PATH|O_CLOEXEC` fd, and checks that it is a regular file with an execute bit. The child execs
  that fd with `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` through `kv_exec_child`.
- **Refused, not downgraded.** An absolute path that cannot be pinned (missing, not a regular
  file, no execute bit) is not exec'd at all, and the child exits 127 as a failed exec always did.
  Falling back to the path would reopen the window.
- **By path, deliberately**, in three cases:
  - a relative path, which the child's working directory decides;
  - a child that enters a rootfs, where the path must resolve inside it;
  - agnos, which has no `execveat`.
- **Scripts.** A `#!` file exec'd from a close-on-exec fd fails with `ENOENT`: the kernel hands
  the interpreter `/dev/fd/N`, and the exec has already closed it. The child retries once through
  a `dup` of the fd, which has close-on-exec clear, so the interpreter reads the pinned file.
- **Coverage.**
  - kavach's own four exec sites: the confined capture, `sandbox_spawn`, persistent guests, and
    the OCI runtime run;
  - the nine runtime launches that went through the stdlib's `exec_capture`. They now use
    `kv_exec_capture`, a copy of the stdlib function (cyrius 6.6.6) that keeps its parent-death
    guard, read deadline and reaping, and changes only the exec.
- **The fd sweep.** The confinement sweep that closes inherited fds before exec spares the pinned
  fd. That fd is close-on-exec, points at a file, and only exists when there is no rootfs, so it is
  never the directory-outside-the-root that makes a chroot escapable.
- **No `O_NOFOLLOW`**, unlike the fix ADR-005 sketched. Many system binaries are symlinks
  (`/bin/sh` → `dash`), and the fd pins the final file either way.

**Tests:**

- `exec_pin_survives_a_binary_swap` pins a copy of `/bin/true`, renames a copy of `/bin/false`
  over its path, and execs. The pinned exec exits 0. A control exec by path exits 1, which proves
  the swap happened.
- `exec_pin_survives_a_script_swap` does the same for a `#!` script (3 vs 4), and covers the dup
  retry.
- `exec_pin_classifies_paths` and `exec_capture_pinned_captures_stdout` cover the rest.

Four mutants each fail:

- exec by path in the pinned branch: both swap tests;
- no script retry: 13 failures, including every OCI test with a script runtime;
- a failed pin downgraded to by-path: the classification test;
- a sweep that closes the pin: 14 failures.

735 → **753** assertions.

**Checked on aarch64** by cross-building with `cyrius build --aarch64` and running under
`qemu-aarch64 -strace`. The trace shows the parent's `openat(…, O_RDONLY|O_CLOEXEC|O_PATH)`, the
child's `execveat(3, "", …, AT_EMPTY_PATH)`, the `dup(3) = 4` retry for a script, and
`execveat(4, …)`. The pinned script exits 3, while exec by path after the swap exits 4. `--agnos`
builds clean.

### Fixed — a torn fragment no longer swallows the next audit record

`_audit_append` (3.12.6) cuts a short write back under the lock. Three cases still leave the partial
record at the tail:

- a writer killed inside its `write`;
- agnos, where `sys_ftruncate` is `-ENOSYS`;
- a log marked append-only (`chattr +a`), where `ftruncate` is `EPERM`.

The next record was then appended straight onto the fragment, and the merged line parsed as
neither.

Under the lock, the append now reads the log's last byte. When it is not `\n`, the record goes out
with one in front of it, in the same single write, so the existing cut-back removes both together.
The fragment keeps a line of its own, as evidence, and every record after it is whole. Only a byte
actually read decides, so a failed read adds nothing. The file offset is first put back at the end,
because agnos writes at it. The log is now opened `O_RDWR` for the read.

- **On aarch64**, under `qemu-aarch64 -strace`: a log planted with a 30-byte fragment gets
  `lseek(3,29,SEEK_SET)`, a 1-byte `read`, then one 187-byte `write` (`\n` plus the 186-byte
  genesis). The next append reads a `\n` and adds nothing. Both real records verify against the
  chain HMAC; the fragment is the one line that does not.
- **Cost:** two syscalls per append (`lseek` and a 1-byte `read`; the stdlib has no `pread`).
  `audit_chain_record_to_tmpfs` went from 11.80 to 12.39 µs (+5.0%), medians of 5 interleaved,
  CPU-pinned runs, with ranges just overlapping. No other row moved, and the binary size is
  unchanged.
- **Test:** `test_audit_append_starts_a_fresh_line_after_a_torn_tail` plants a fragment. It checks
  that the fragment keeps its line byte for byte and that every record after it is whole, and it
  fails with the guard removed. Prepending unconditionally fails three existing tests on the blank
  lines it adds. 730 → **735** assertions.
- `--agnos` builds clean. The agnos read path is compile-checked only.

### Docs — the roadmap is a sequence of pinned releases

The roadmap was checked item by item against `src/`, the 6.6.6 stdlib and sigil 3.12.18, then
reorganized into pinned releases from 3.12.8 through 3.20.x.

- **Removed as shipped** (their record is in this file): `sandbox_spawn` (3.9.0); seccomp (3.9.0)
  and Landlock (3.11.1) in the exec child; OCI spec resource limits (3.3.1); the `[lib]` bundle
  (3.6.0); and H4, in this release.
- **3.12.8 — ABI repairs**, found while doing H4, all from reading the code against the cyrius
  6.6.6 syscall tables:
  - the seccomp filter never checks `seccomp_data.arch`, and its deny list is x86-64 numbers;
  - rootfs entry calls x86-64 `chroot` (161) and namespace creation x86-64 `unshare` (272), with
    no translation row for either on aarch64;
  - `_oci_dir_is_ours` reads x86-64 `struct stat` offsets.
- **3.12.9** is the P(-1) closeout.
- **3.13–3.15** take the security items that were blocked on upstream until now: SGX / TDX
  attestation, then SEV-SNP and SGX sealing, then the Firecracker jailer.
- **3.16–3.18** are the three phases of the agent-injection-defense L4 gate.
- **3.19** is the VM backend foundation, and **3.20** the scanner performance work.

The stale v3.4.0 deferred-features table in `docs/architecture/overview.md` and the known-items
list in `SECURITY.md` now match the source. ADR-005 records H4 as resolved.

### Verified

- fmt 0 drift; lint 0; `vet` clean; `check --with-deps src/lib.cyr` clean.
- Builds: plain, `CYRIUS_DCE=1`, `--agnos` and `--aarch64`. All four have 0 undefined and the same
  149 `duplicate fn` names; the aarch64 build has no raw-syscall warning. The DCE binary went from
  3,199,392 to 3,203,520 B.
- Tests **753/753**, samay **12/12**, fuzz ok.
- `distlib --all --check` fresh; `deps --verify` 75/0.
- Both bundles rebuilt into consumer projects on cyrius 6.6.6: a confine-only one, and one that
  uses a real `[deps.kavach]`. Both build clean and run.

### Performance

`bench-history.csv` gains a **3.12.7** row. The comparison below is medians of 5 interleaved runs
against a build of the 3.12.6 tag, pinned to one CPU.

| bench | 3.12.6 | 3.12.7 | Δ |
|---|---|---|---|
| `process_exec_echo` | 2.86 ms | 2.85 ms | −0.4% (noise) |
| `process_exec_confined` | 2.76 ms | 2.78 ms | +0.5% (noise) |
| `audit_chain_record_to_tmpfs` | 11.67 µs | 12.42 µs | +6.4% (ranges overlap) |

- **H4 costs nothing measurable.** It adds one `open` and one `fstat` per exec, against a fork
  and exec of about 2.8 ms.
- **The fresh-line guard** adds two syscalls per append: +6.4% pinned. Unpinned, it is +13.7%
  with separate ranges (11.84 → 13.47 µs).
- ⚠ **Unpinned, exec timings are bimodal for both builds** on this machine's CPU, where frequency
  scaling is active. `process_exec_confined` spans 2.74–3.82 ms for 3.12.6 and 2.77–3.91 ms for
  3.12.7, so an unpinned median moves with whichever mode the runs land in. The release row is a
  single unpinned run, which is why its exec rows read +7% to +24% against the 3.12.6 row. The
  pinned comparison above shows no change.
- **Rows that moved with separate ranges, on paths this release does not touch:**
  - the placement-sensitive rows 3.12.6 described: `ct_streq_64` +15.2%, `http_allowlist_hit`
    −17.1%, `http_allowlist_miss` −19.6%, `http_path_extract` −3.1%;
  - `code_scan_large_naive` −3.6% and `process_exec_large_output` −0.8%;
  - `credential_env_vars_100` +4.3%, which has not been investigated.

## [3.12.6] — 2026-09-24

Toolchain and dependency refresh; an audit-log append that is all or nothing; fixes for raw x86
syscall values that aarch64 ran as other calls, and for opens that used the Linux argument order on
agnos; a `[lib.confine]` bundle that had not compiled since 3.12.4; and a lean manifest. No API
change.

### Changed — cyrius pin 6.6.2 → **6.6.6**

The reason to take it: **the HMAC audit chain could log a torn record as written.** Before 6.6.6,
`file_append_locked` made one `write(2)` and returned its count, so a short write appended a prefix
of the record and returned a positive number; `audit_chain_record`'s `< 0` test read that as success
and advanced the chain head over a line that does not parse. 6.6.6 loops until the record lands and
returns a negative errno on a short write. Measured A/B, 2 KB records under `ulimit -f 4` with
SIGXFSZ ignored:

| | 3.12.5 on 6.6.2 | 3.12.6 on 6.6.6 |
|---|---|---|
| records accepted / refused | 2 / 6 | **1 / 7** |
| `audit_chain_len` | 3 | **2** |
| complete records in the log | 2 | 2 |

The old chain claimed three records while the log held two complete ones plus a 1,685-byte torn tail.
The new chain matches the log. The bytes that did land were still left at the tail; `_audit_append`
(below) removes them too.

No kavach source needed migrating: the `duplicate fn` set is the same 149 names before and after,
0 undefined, and nothing trips 6.6.6's new refusals. The binary grew 3,187,480 → 3,199,336 B.

### Changed — dependency pins

| dep | from | to |
|---|---|---|
| `sigil` | 3.12.16 | **3.12.18** |
| `ai-hwaccel` | 2.3.22 | **2.4.0** |
| `samay` | 1.1.2 | **1.1.5** |
| `bayan` (transitive, via samay) | 1.5.5 | **1.5.7** |

⚠ **sigil is 3.12.18, not the latest tag (3.13.1), because kavach cannot consume 3.13.1 on this
toolchain.** kavach declares `tls`; the stdlib's `tls_native.cyr` includes `lib/sigil.cyr`, so
`cyrius deps` vendors sigil from the toolchain snapshot. Since cyrius 6.5.39 it will not let a
`[deps.sigil]` artifact overwrite a stdlib leaf it has already copied (`warning: refusing to
overwrite stdlib leaf 'sigil'`). The 6.6.6 snapshot carries 3.12.18, so a 3.13.1 pin would name a
version the build never sees. Pinned to 3.12.18 so the manifest matches the build (`lib/sigil.cyr`
is byte-identical to sigil's 3.12.18 `dist/sigil.cyr`). The same override was active under 6.6.2
but went unnoticed because that snapshot carried exactly the pinned 3.12.16. sigil 3.13.x arrives
with the cyrius release whose snapshot carries it. None of its breaking changes (ed25519/ECDSA
verify strictness, quote parsers, keyring chains, `hash_file`) touch a kavach call site.

sigil 3.12.18's `.deps` sidecar adds `sys` (for `sys_uname` / `uname_release`). `cyrius deps` now
vendors `lib/sys.cyr` from it, so kavach's own `[deps].stdlib` is unchanged. The lock goes from 73
to 75 hashed files (`sys.cyr`, plus 6.6.5's `alloc_cx.cyr` peer) and now records `cyrius 6.6.6`.

samay and ai-hwaccel both pin cyrius 6.6.6 and their stdlib sidecars are unchanged. kavach reaches
them only through `src/samay_bridge.cyr`, which is not in `[lib]`. The samay integration suite is
12/12.

### Fixed — a refused audit record no longer leaves its torn bytes in the log

The pin move alone stops the chain head from advancing over a short write (above), but the bytes
that did land stayed at the tail of the log. The next record was appended onto that partial line,
so the merged line parsed as neither record: a refused record took the next good one down with it.

`audit_chain_record` now appends through `_audit_append` (`src/audit.cyr`) instead of the stdlib's
`file_append_locked`:

- **Whole or not at all.** Under `LOCK_EX` it reads the pre-append length (`lseek(SEEK_END)`),
  writes the record, and on a short write `ftruncate`s back to that length before unlocking. A
  refused record leaves the log byte-for-byte as it was.
- **One `write`, not a full-write loop.** A regular file writes short only at a size limit, a full
  disk or quota, or a fatal signal, and a retry completes the record in none of them. Under
  `RLIMIT_FSIZE` a retry is harmful: it starts at the limit, the kernel answers that write with
  SIGXFSZ, and the default action kills the process before any rollback runs. That is what happens
  with the pin move alone when SIGXFSZ is not ignored, and to this fix if built with a loop.
- **0600 from the start.** The `open(2)` creates the log at 0600, so the create-at-0644-then-`chmod`
  window is gone. A log that already exists is still tightened to 0600, now by `fchmod` on the open
  fd rather than `chmod` on the path. This supersedes the audit-log clause of ADR-005 §C4, which
  now carries a note.
- **No lock, no append.** The rollback is only safe under the lock, so a failed `flock` refuses the
  record rather than writing it unlocked. EINTR is retried.
- Every call is a stdlib wrapper (`file_open`, `sys_fchmod`, `file_lock`, `xlseek`, `file_write`,
  `sys_ftruncate`) with named `O_*` flags, so nothing is a raw x86 number. `sys_fchmod` is compiled
  out on agnos, which has none.

Measured with the repro above (eight 2 KB records on x86_64), then a second run with no
limit appending to the same log. Every log was checked with an out-of-tree HMAC-chain verifier:

| | pin move alone | with `_audit_append` |
|---|---|---|
| `ulimit -f 4`, SIGXFSZ ignored: accepted / refused, `chain_len` | 1 / 7, 2 | 1 / 7, 2 |
| the log after that run | 4,096 B: 2 lines + a 1,685-byte torn tail | **2,411 B: 2 lines, no tail** |
| after the second run, lines that verify | 9 of 11 (its genesis is inside the torn line, which breaks the next record's link) | **11 of 11** |
| `ulimit -f 4`, SIGXFSZ at its default action | killed (exit 153), torn tail left | **exit 0**, 1 / 7, log intact |
| full disk (12 KiB tmpfs, ENOSPC) | 12,288 B with a 977-byte torn tail | **11,311 B, no tail**, 6 of 6 verify |

The same repro on aarch64, under `qemu-aarch64 -strace`, issues these calls: `openat(…,
O_WRONLY|O_APPEND|O_CREAT,0600)`, `fchmod(3,0600)`, `flock`, `lseek(3,0,SEEK_END)`, and, for each
of the 7 refusals, a 1,685-byte short `write` followed by `ftruncate(3,2411) = 0`. It exits 0 with
the log intact.

**Not covered.** Three cases still leave the partial record at the tail: a process killed during
the `write` itself; agnos, where `sys_ftruncate` is `-ENOSYS`; and a log marked append-only
(`chattr +a`), where `ftruncate` is `EPERM`. The last two print "a torn record could not be removed
from the log". The roadmap tracks the fix for all three, which is to start the next record on a
fresh line.

`file_restrict_mode` (`src/util.cyr`) no longer has a caller in kavach or in any consumer checked
out alongside it. It stays exported, so the bundle surface does not change.

**Tests:**

- `test_audit_refused_append_leaves_no_torn_tail`. A forked child caps its own `RLIMIT_FSIZE` at
  4 KiB and records 2 KB payloads past it, with SIGXFSZ at its default action. The stdlib has no
  rlimit wrapper, so the child calls `prlimit64` by the kernel's own number per arch: x86_64 302,
  aarch64 261. Neither is an ESYSXLAT row. The parent then checks three things: the child
  survived, every record in the log is a whole line of its own, and a new chain appended afterwards
  stays whole. The test fails against the pin-move-only `audit.cyr`, against this fix built with a
  full-write loop, and against this fix with the truncate removed.
- `test_audit_log_mode_0600`. A fresh log is 0600, and a log widened to 0644 is tightened back on
  the next append. The test fails with the `fchmod` removed.

### Fixed — raw x86 syscall values misbehaved on aarch64

kavach hardcoded two x86_64-only values, and aarch64 Linux executed them as something else. Each
fix was checked by cross-building with `cyrius build --aarch64` and running under
`qemu-aarch64 -strace`:

| call site | 3.12.5 on 6.6.2 | 3.12.6 on 6.6.6 |
|---|---|---|
| `file_write_secure_modal`: fchmod as raw `syscall(91)` | `capset`; asked 0644, file stays 0600 | `fchmod(3,0644) = 0`; file is 0644 |
| open flag `131072` (x86 `O_NOFOLLOW`), four sites | `O_LARGEFILE`; `O_NOFOLLOW` lost | `O_NOFOLLOW` |
| `_oci_take_file` on a planted symlink | follows it, reads the target | `ELOOP`; reads nothing |
| `kv_sleep_ms`: raw `syscall(35)` | `unlinkat`; no sleep | `nanosleep`; sleeps |

- **fchmod.** `sys_fchmod(fd, mode)` replaces `syscall(91, …)`. Its result is now checked, so a
  failed chmod fails the write instead of being ignored. The 6.6.6 aarch64 build had flagged the old
  line: "raw syscall 91 is x86_64 `fchmod`; on ELF-aarch64 that number is `capset`". agnos has no
  fchmod (91 there is `gpu_blit_bb`) and no POSIX modes, so no chmod is issued on that target.
- **O_NOFOLLOW.** The literal was at four sites: both secure writes in `src/util.cyr`, and both
  OCI scratch-file opens in `src/backend_oci.cyr`. The filed issue named only one. All four now
  use the stdlib's `O_*` names: `O_NOFOLLOW` is `0x20000` on x86_64 and `0x8000` on aarch64.
  `_oci_take_file` has no `O_EXCL`, so this flag is its only defence against a planted symlink.
- **nanosleep** needed no kavach change: cyrius 6.6.5 translates raw x86 `35`.
- **Tests.** `credential_inject_files` claimed to check the mode but only checked the content; it
  now asserts 0644. A new `oci_take_file_refuses_a_symlink` plants a link, with a regular-file
  control. Each fails against a mutant of its fix ("got 384, expected 420"; "got 15, expected 0").
- Resolves `docs/development/issues/archived/2026-09-12-raw-x86-syscall-numbers-on-aarch64.md`.

The whole suite, cross-built and run under qemu-user, fails the same 19 assertions in the same
9 fork/exec groups (`process_real_exec`, `oci_run_*`) on both 3.12.5 and 3.12.6, and both runs
crash at the same point. That is pre-existing, and it is not yet known whether qemu-user or kavach's
aarch64 exec path is at fault (roadmap). The groups this fix touches pass there.

### Fixed — agnos: opens used the Linux `sys_open` argument order

On agnos `sys_open` takes `(name, namelen, AO_flags)`, not `(path, O_flags, mode)`, so a raw
Linux-shaped call passes its flags as the name length. Nine such calls were compiled for agnos
outside any agnos guard:

- credential file injection (`file_write_secure_modal`);
- the MAC file helpers `mac_read_file` and `mac_write_file`;
- `audit_read_proc_events`;
- the three opens in `_spawn_redirect_stdio`;
- the two OCI scratch-file opens. `_oci_take_file` still runs on agnos after `_oci_run` refuses.

All nine now go through the stdlib's `file_open`, as `file_write_secure_r` and `_audit_append`
already did. On Linux `file_open` is plain `sys_open`; on agnos it supplies the name length and
maps `O_*` to `AO_*`. The two raw `sys_open` calls left (`persistent.cyr`, `security.cyr`) sit
inside `#ifndef CYRIUS_TARGET_AGNOS` blocks. The open flags are the stdlib's `O_*` names at every
site: per arch on Linux, and from `lib/io.cyr` on agnos, whose values `file_open` translates.

Checked by the `--agnos` build (0 undefined, 0 errors). On Linux the call is unchanged, and the
x86_64 and aarch64 results above are the same after this change. It has not been run on agnos,
because no agnos runtime was available.

### Fixed — `dist/kavach-confine.cyr` did not compile on the toolchain it shipped for

The `[lib.confine]` bundle was last folded at 3.12.3. 3.12.4's value-form migration changed five
of its modules (`util`, `sys_error`, `spawn`, `confine`, `backend_process`), but only
`dist/kavach.cyr` was regenerated. `scripts/version-bump.sh` and the CI freshness gate both ran
plain `cyrius distlib`, which folds `[lib]` only. So 3.12.4 and 3.12.5 shipped a confine bundle
that still had the 1-argument `result_print_err(res)` over the deleted `payload()`.

A consumer project that vendors only the confine sidecar's stdlib and includes the bundle (thoth's
shape) fails with **10 compile errors** on cyrius 6.6.6 against the 3.12.5 bundle
(`'result_unwrap' expects 2 arguments, got 1`, …). Against the 3.12.6 bundle it builds and runs.

- Both bundles regenerated. The confine sidecar drops `tagged`, which value-form Results no longer
  need; the full bundle's sidecar gains `sys`, by way of sigil.
- `scripts/version-bump.sh` runs `cyrius distlib --all`, which folds the base and every `[lib.X]`
  profile.
- CI "Verify dist bundles fresh" runs `cyrius distlib --all` and fails on any change under `dist/`.
  It checks `git status`, not `git diff`, so a new profile's never-committed bundle fails too.

### Fixed — the README's consumer stdlib set no longer built

The "Consume kavach as a library" section tells consumers which `[deps].stdlib` to declare
(kavach's own list minus the test-only `args` / `assert` / `bench`). The copy it printed had fallen
behind that list: it was missing `atomic`, `math` and `sakshi`. Checked on cyrius 6.6.6 with a
consumer running the full M1 flow (`kavach_init` → … → `sandbox_destroy`):

- With the documented set, cyrius refuses to emit a binary (`sakshi_span_*` undefined).
- With the corrected set, through a real `[deps.kavach]` dependency, it builds with 0 undefined
  and exits 0.

The section also said a consumer's sigil resolves from kavach's `[deps.sigil]`. It comes from the
consumer's own toolchain snapshot.

### Changed — `cyrius.cyml` is configuration only

12,819 → 3,135 bytes; 143 comment lines → 0. Everything the comments said already lives elsewhere:

- `[lib]` and the `src/main.cyr` / `src/lib.cyr` exclusions: ADR-006 §1–2.
- The `[lib.confine]` rationale: this file at 3.12.3, and an ADR-006 addendum.
- The opt-in stdlib modules and the sigil `err_*` history: CLAUDE.md pin-move hazards, and this
  file at 3.4.1, 3.4.2 and 3.11.13.
- The `scheduler` feature gating of samay / ai-hwaccel: `docs/architecture/overview.md` external
  dependencies, and this file at 3.8.3.
- The agnosys drop: overview, and this file at 3.5.0.
- The chrono include and the 4095-byte window: this file at 3.11.14, and CLAUDE.md.

### Removed — the CI "4095-byte `_auto_deps` window" gate

Both manifest hazards that shaped the old file were **fixed upstream in cyrius 6.5.28**, and both
were filed from kavach 3.11.14.

- **The 4095-byte window.** `_auto_deps` now reads 65,535 bytes and fails loudly if a manifest is
  longer (`cbt/deps.cyr` at 6.6.6). The gate was enforcing a limit the pinned toolchain no longer
  has, so all it could still do was fail a valid manifest.
- **A declared stdlib module losing its `include` when first reached transitively.** Verified: with
  the explicit `include "lib/chrono.cyr"` removed from `src/util.cyr`, the 6.6.6 build resolves
  with 0 undefined. The three explicit includes stay, as harmless redundancy.

### Verified

Local build, and a copy of the tree resolved from git tags as CI does:

- `deps --verify` 75/0; fmt 0 drift; lint 0. The fmt and lint gates were checked against
  deliberately bad files to prove they still fire.
- `vet` clean; plain, `CYRIUS_DCE=1`, `--agnos` and `--aarch64` builds clean, with 0 undefined,
  the same 149 `duplicate fn` names, and no raw-syscall warning in the aarch64 build;
  `check --with-deps src/lib.cyr` clean; `distlib --all --check` fresh, and both `.deps` sidecars
  unchanged by the fixes. Binary 3,199,392 B (`CYRIUS_DCE=1`).
- Tests **730/730** (713 before this release), samay **12/12**, fuzz ok.
- Both bundles rebuilt into consumer projects on cyrius 6.6.6: a confine-only one (thoth's shape),
  and one using a real `[deps.kavach]` that runs `kavach_init` → … → `sandbox_destroy`.

In the tag-resolved copy, `test_confine_capture_workdir`'s control assertion ("not /tmp") fails
because that copy lives under `/tmp`. Run from a directory outside `/tmp`, it passes 730/730.

### Performance

`bench-history.csv` gains a **3.12.5** row, recorded retroactively on 2026-09-24 at the unchanged
3.12.5 tree on cyrius 6.6.2 (3.11.15 through 3.12.5 shipped without rows), and a **3.12.6** row
recorded on the final code. CSV rows are single runs. Every comparison below uses medians of 5
interleaved, CPU-pinned runs of each binary.

**Toolchain: 3.12.5 on 6.6.2 vs the pin move on 6.6.6.** Listed rows have non-overlapping ranges.
Of the other 16, `cgroup_policy_has_limits` moved by one 1 ns step and the rest are within noise.
Rows marked † move with code placement (see the next table), so their deltas here cannot be
attributed to the compiler's code.

| bench | 3.12.5 (6.6.2) | pin move (6.6.6) | Δ |
|---|---|---|---|
| `secrets_scan_clean_text` | 15.05 µs | 16.67 µs | +10.8% |
| `secrets_scan_with_secrets` | 7.49 µs | 8.07 µs | +7.7% |
| `secrets_redact` | 6.46 µs | 7.22 µs | +11.7% |
| `process_exec_large_output` | 122.06 ms | 128.60 ms | +5.4% |
| `code_scan_large_naive` | 6.00 ms | 5.64 ms | −5.9% |
| `http_path_extract` † | 110 ns | 118 ns | +7.3% |
| `http_allowlist_hit` † | 68 ns | 73 ns | +7.4% |
| `http_allowlist_miss` † | 77 ns | 86 ns | +11.7% |
| `ct_streq_64` † | 195 ns | 172 ns | −11.8% |

⚠ **The `secrets_*` and `process_exec_large_output` regressions are toolchain-side.** None of this
release's source changes touch those paths, and those rows do not move with placement. Building the
same kavach tree on 6.6.4, 6.6.5 and 6.6.6 shows:

- the `secrets_*` rows rise at each step (`secrets_redact` 6.43 → 6.69 → 7.07 µs);
- `process_exec_large_output` steps up at 6.6.5.

6.6.5 pads every call made inside an expression to 16-byte stack alignment. That is an ABI
correctness fix, and a plausible cost for call-dense scan loops; it is not root-caused further here.

**Placement.** Four rows move when code that never runs is added. All three builds are on 6.6.6:
the pin move alone; the same plus an unexecuted copy of `_audit_append`, reached only from a branch
that is never taken, so the old append still runs; and the final code.

| bench | pin move | + unexecuted copy | final |
|---|---|---|---|
| `ct_streq_64` | 168 ns | 185 ns (+10.1%) | 188 ns (+11.9%) |
| `http_path_extract` | 114 ns | 96 ns (−15.8%) | 96 ns (−15.8%) |
| `http_allowlist_miss` | 84 ns | 78 ns (−7.1%) | 79 ns (−6.0%) |
| `http_allowlist_hit` | 71 ns | 69 ns (−2.8%) | 69 ns (−2.8%) |

The unexecuted copy moves these rows as far as the fix does, so the shifts come from where code
lands, not from what runs. The other 21 rows, the `secrets_*` rows among them, stayed within noise.
Read the † rows' history with this in mind: the toolchain move shifts placement far more than one
function does.

**The all-or-nothing append costs the same as the call it replaces.** It adds one `lseek`, and
`fchmod(fd)` replaces `chmod(path)`, which also drops a path walk. In the same runs,
`audit_chain_record_to_tmpfs` went from 11.80 µs to 11.35 µs (−3.8%), with overlapping ranges.

## [3.12.5] — 2026-09-10

### Fixed — `audit_entry_new` mis-bound against agnostik

kavach and agnostik both exported `audit_entry_new`, at different arities for different types:
kavach's a zero-argument constructor for a 48-byte entry, agnostik's
`audit_entry_new(id, agent_id, action, severity)` over its own 112-byte record. Any consumer
vendoring both — **aethersafha** — got "last definition wins", so every call to the loser read
garbage. cyrius 6.6.2 makes a same-name different-arity duplicate a hard error, which is the only
reason it surfaced.

kavach's side moved to `kavach_audit_entry_new`: one caller here against agnostik's five.
Second instance of this class after `health_check_new` (agnostik ↔ argonaut, fixed in agnostik
1.6.1).

## [3.12.4] — 2026-09-10


**Migrated to the cyrius 6.6.x value form.** All four trees green — main, tcyr, bcyr, fuzz.

### Changed — cyrius pin 6.5.35 → **6.6.2**

cyrius 6.6.0 flipped `Result` / `Option` / `Either` declared `: stack` to a **value form**: a
payload variant returns a `(tag, payload)` REGISTER PAIR and allocates nothing. `payload()` is
deleted permanently.

**43 sites migrated** across 11 files. The compiler enumerated every one.

⚠ **13 were the propagation trap.** `if (is_err_result(res) == 1) { return res; }` migrated
naively returns the **payload alone**, so `Err(77)` reaches the caller as `tag=77`,
`is_err_result == 0` — an error that reads as SUCCESS. In `kernel_audit` (×7), `mac` (×4) and
`util` (×2) that would have turned a refused audit-rule load or a failed MAC transition into a
silent success. All re-wrapped as `return Err(res_v);`.

### ⚠ BREAKING — `result_print_err` takes both halves

```
- fn result_print_err(res)
+ fn result_print_err(res_tag, res)
```

A `Result` passed as a *parameter* is now two registers. Call it as
`var t, v = f(); result_print_err(t, v);`.

⭐ **This also removes a hard build error, not just a stale signature.** kavach's 1-arity
definition and sigil's 2-arity one were both in scope, and cyrius 6.6.2 makes a same-name
different-arity duplicate a **hard error** (it was a silent "last definition wins" before, meaning
every call to the loser mis-bound). Signature now matches sigil and agnodrm, which made this move
first — kavach was the last of the three still on the boxed form.

### Changed — dependency pins

| dep | from | to |
|---|---|---|
| `sigil` | 3.12.9 | **3.12.16** |
| `ai-hwaccel` | 2.3.19 → **2.3.22** | |
| `samay` | 1.0.1 | **1.1.2** |

⚠ The `samay` bump was **required, not hygiene**. samay ≤1.1.1 was pinned to cyrius 6.5.36 and
carried unmigrated value-form code in its shipped bundle, plus a stale `bayan` 1.5.2 pin whose
`dist/bayan-json.cyr` still reads payloads the boxed way (`load64(fd_r + 8)`). Both reached kavach
through vendoring and neither was kavach's to patch. samay 1.1.2 fixes both upstream.

### Fixed — a doc comment that taught the trap

`src/sys_error.cyr`'s "Propagate error" block documented the pre-flip idiom verbatim, ending
`if (is_err_result(res) == 1) { return res; }` — the exact silent-failure shape, in the file that
defines error handling. Rewritten to the value form with the failure mode spelled out.

## [3.12.3] — 2026-08-24 — a lean confined-exec profile for consumers that cannot take the whole engine

### Added

- **`[lib.confine]` — a lean confined-exec distlib profile.** `cyrius distlib confine` →
  `dist/kavach-confine.cyr`, **4,796 lines** against the full fold's 11,524: the confinement path
  (namespaces, seccomp, Landlock, cgroups, the runtime guard, the process backend) without the exotic
  backends (firecracker / gVisor / SEV / SGX / TDX / WASM / OCI), the externalization scanners, the
  credential proxy, attestation, or the audit chain.

  Requested by **thoth**, whose `shell` and `edit` tools run unconfined and whose own source says so
  plainly ("a COARSE convenience pre-filter, NOT a sandbox"). thoth cannot take the full fold for two
  measured reasons: at 11,524 lines it pushes thoth's **expanded source past the cyrius preprocessor's
  8 MB ceiling** (a hard error, not a warning — `preprocess_out` is a fixed arena slot), and most of what
  it carries duplicates seams thoth already consumes (kavach's audit chain vs thoth's vendored libro, the
  scanners vs t-ron). Same arrangement sit's `[lib.read]` and sankoch's `[lib.zlib]` already give their
  consumers.

### Changed

- **`cstr_contains` and `str_to_lower_into` moved `src/scanning_code.cyr` → `src/util.cyr`.** Both are
  generic string helpers with no scanner content, and **`src/scanning_runtime.cyr` also calls them** — so
  the confine profile could not close without dragging the entire code scanner and its 25 pattern groups
  into a bundle whose whole point is to carry only the confinement path. Cyrius has ONE flat namespace
  regardless of file, so **every existing caller is unaffected** and the full `dist/kavach.cyr` is
  equivalent apart from the moved definitions.

### Changed — toolchain and dependency refresh

- **Cyrius pin `6.5.32` → `6.5.35`** and **ai-hwaccel `2.3.16` → `2.3.18`**. sigil (`3.12.9`) and samay
  (`1.0.1`) re-checked against their upstream `VERSION` and already latest, so no move.

  Validated with the full pin-move sequence CLAUDE.md prescribes — `deps → build → lint → vet → test` —
  and checked against all five documented pin-move hazards rather than just the pass/fail:
  **(3)** the `duplicate fn` set is unchanged at 17 names, all the known sigil↔kavach `sys_error.cyr`
  and `agnosys_*` overlaps; neither symbol moved in this release appears in it.
  **(4)** no new `undefined function` on a stdlib symbol.
  **(5)** the `[deps]` marker sits at byte **3796** — see below.

  ⚠ **`lib/patra.cyr` was stale at 1.13.9 after `cyrius deps`** (the snapshot carries 1.13.10). `deps`
  only overlays declared `[deps.NAME]` modules; it does not refresh a stdlib leaf that is already
  present. Fixed with `cyrius lib sync --full` followed by a file-by-file `cmp` sweep against
  `~/.cyrius/versions/6.5.35/lib` — 0 differing after. `lib/` is gitignored, so this affects local and CI
  builds rather than the tree, but a stale floor is exactly the kind of thing that reproduces as "works
  on my machine".

  Pre-existing and **not** introduced here, recorded so it is not re-diagnosed: `json_v_parse_str` is
  referenced by `samay`, `yantra` and `ai-hwaccel` and defined by none of them — stale after bayan 1.3.0
  renamed `_parse_str` → `_parse_buf`. ai-hwaccel **2.3.16 referenced it too**, so the bump did not cause
  it. It is a warning on an unreachable path; the build is clean.

- **CLAUDE.md's pin reference corrected** — it read `6.5.27` while the manifest was already on `6.5.32`.

### Fixed — the `[lib.confine]` block was filed above `[deps]` and broke the build

- ⛔ **The first cut of this release put `[lib.confine]` and its commentary ABOVE the `[deps]` array**,
  pushing the `[deps]` marker from byte 3796 to **5352** — past the **4095-byte `_auto_deps` window**.
  That is hazard (5) in CLAUDE.md, the one this project already hit for real at v3.11.14 and built a CI
  gate for, walked into again by the next person adding a documented section. The gate did its job and
  failed loud with the byte offset.

  The block now sits at the END of the manifest, below every `[deps.*]` section, which is where
  CLAUDE.md says long commentary belongs. Offset back to **3796** (headroom 299).

  ⭐ The lesson the gate's own comment already states, restated because it was still not enough: the
  natural place to document a section is directly above it, and for `[deps]` that is the one place it
  must never go. A profile block is not a dep block, but anything added above `[deps]` costs the window
  regardless of what it is.

### Note for consumers

`sys_error.cyr` is in the confine profile, so a consumer that also links **sigil** will see benign
`duplicate fn 'syserr_*'` warnings: kavach and sigil both inherit the same `sys_error.cyr` from agnosys,
so the definitions are **identical** and last-def-wins is a no-op. Documented rather than silenced —
a duplicate-symbol warning that turns out to be harmless still deserves to be explained, because the next
one might not be.

## [3.12.2] — 2026-08-21 — `config_workdir` was decorative; the payload now lands in it

### Fixed — a sandbox's configured working directory was never applied

`config_workdir` has existed since before 3.12.0 and **its only reader was the WASM backend's
`--dir` preopen** (`_wasm_append_preopens`). Every process- and OCI-backend caller set a
workdir and got cwd `/`: `_spawn_enter_rootfs` `chdir("/")`s after chroot and nothing refined
it, and `oci_generate_spec` hardcoded `"cwd":"/"`. Exactly the `SandboxConfig.externalization`
shape — a setter that stores and is never consulted.

Reported by stiva, where `stiva run -w /app` was accepted, stored, threaded onto its
`RuntimeSpec` and silently ignored.

- `_spawn_enter_workdir(workdir)` — `chdir` into the configured directory, **after**
  `_spawn_enter_rootfs`, so the path resolves *inside* the container rather than against the
  host. `workdir == 0` is not a request and is a no-op.
- `confine_child_wd(…, workdir)` and `confine_capture_input_env_wd(…, workdir)`; the existing
  `confine_child` / `confine_capture_input_env` forward `0`, so **every 3.12.0/3.12.1 caller is
  unchanged**.
- `sandbox_spawn` and the process backend read `SandboxConfig_workdir` and pass it down.
- `oci_generate_spec` emits `process.cwd` from the config (JSON-escaped), replacing the
  hardcoded `"/"` — so the runc path honours it too.

⚠ **It FAILS CLOSED.** A workdir that cannot be entered `_exit`s the child with the new
`SPAWN_EXIT_WORKDIR` (117) rather than running the payload from the wrong directory. runc
behaves the same way. A silently-wrong cwd is a worse outcome than a refused spawn.

⚠ **Applied whether or not the child is confined.** A working directory is process setup, not
a confinement primitive — the same reasoning that makes `envp` unconditional. The capture path
therefore applies it *after* the `do_confine` block and passes `0` down to `confine_child_wd`,
so it lands exactly once. An earlier draft applied it only under confinement, and an
unconfined capture silently ignored the caller's workdir — the same defect in a new place,
caught by the test asserting on the payload's `$PWD` rather than on the setter.

⚠ **The parameter list has reached 14 by strict append-and-wrap.** That has kept every release
source-compatible and is at the end of its useful life; the next capability here should take a
config struct rather than a 15th positional.

701 → **713 assertions**, 0 failed — `test_confine_capture_workdir` (the payload's actual
`$PWD`, plus the fail-closed path) and `test_oci_spec_cwd_from_config` (the runc half, which the
process-backend test does not touch, including escaping of a caller-supplied path).

⚠ **Both halves needed their own test, and the second was nearly missed.** An end-to-end probe
through stiva was inconclusive — a container with no `/bin/sh` fails at exec *before* runc ever
chdirs, so a missing `cwd` and a present one produce the identical error. Asserting on the
generated spec settled it directly. When a runtime error could have two causes, assert on the
artifact, not on the symptom.

## [3.12.1] — 2026-08-21 — the command blocklist made kavach unusable as a container runtime

### Fixed — a rootfs'd sandbox could not run a shell, so most images could not start

`check_command`'s interpreter blocklist (`sh`, `bash`, `zsh`, `dash`, `python`,
`python3`, `perl`, `ruby`, `php`, `lua`, `node`, `deno`, `bun`, `gcc`, `cc`, …) was
enforced on **every** backend, unconditionally, via `runtime_guard_config_default()` —
`backend_process`, `spawn`, `backend_oci`, `backend_gvisor`, `backend_firecracker` and six
more. A sandbox carrying its own `rootfs` got it too.

That made the `rootfs` field added at 3.9.1 — which exists so kavach can back a container
runtime — largely useless. Reproduced end-to-end in stiva:

```
$ stiva run <image>          # no CMD, so stiva defaults the command to /bin/sh
[INFO] executing one-shot container via kavach: /bin/sh
[INFO] container execution complete, exit_code=126
blocked command: sh
```

The same refusal hit any image whose entrypoint is a shell or an interpreter — which is
most of them. No such container could ever start, on any backend.

**The blocklist's premise does not hold once there is a rootfs.** It exists to stop an agent
sandbox shelling out to an interpreter **on the host**, where `sh` resolves to the host's
`/bin/sh` and running it is an escape. With a rootfs the name resolves *inside the
container's filesystem*, to a binary the caller supplied, reached only after
`_spawn_enter_rootfs` has chrooted and the namespaces are up. The isolation there is the
rootfs, the namespaces, seccomp and the cgroup — not the payload's filename.

New `runtime_guard_config_for_rootfs(rootfs)` returns the default config with **only** the
command blocklist cleared, and only when `rootfs != 0`. The five container-capable backends
call it instead of `runtime_guard_config_default()`.

⚠ **Nothing changes for a rootfs-less sandbox.** `rootfs == 0` returns the unchanged
default, so every agent-sandbox consumer keeps the blocklist exactly as before. The
narrowing is conditional on a field only a container runtime sets, and
`test_runtime_guard_rootfs_narrowing` asserts **both** halves — the negative one is the
load-bearing one, because if the rootfs-less path ever stopped enforcing the blocklist,
nothing else in the suite would notice.

⚠ **Only the blocklist is dropped.** Sensitive-path detection (`cat /etc/shadow`) and
shell-metacharacter detection (`curl … | sh`, `echo hi; bash -c …`) stay on inside a
container, and the test asserts that too — otherwise this would be a hole rather than a fix.

*(Note for the next test author: `_check_shell_meta` matches chaining/piping **into a
shell** — `| sh`, `; bash` — not arbitrary metacharacters. `echo hi; rm -rf /` is not
flagged by it. Asserting on that shape fails against correct code.)*

692 → **701 assertions**, 0 failed.

## [3.12.0] — 2026-08-21 — a sandbox can be given an environment

### Added — `config_env`: an explicit, caller-supplied payload environment

Every kavach exec path built `envp` as a hardcoded empty array — `src/spawn.cyr:136`,
`src/confine.cyr:419`, `src/persistent.cyr:135`, `src/backend_oci.cyr:171` — and the OCI
spec emitted a fixed `"env":["PATH=…","TERM=xterm"]` (`src/oci_spec.cyr:191`). There was no
way for a caller to hand a payload a variable, and `SandboxConfig` had no field to carry one.

**This does not reverse the standing position that the caller's environment is never leaked
into a sandbox** (`src/backend_oci.cyr:24-30`). The two are opposites. Inheritance is
implicit and carries whatever the host happened to export; `config_env` takes a list the
caller wrote down. Nothing is inherited — a variable reaches the payload only because
someone put it in the vec. The default is `0`, which is the empty envp every path used
before, so **every existing consumer is byte-identical**.

New surface:

- `config_env(c, v)` — attach a vec of `"KEY=VALUE"` cstrs to a `SandboxConfig`.
- `kv_envp_from_vec(v)` — build a NULL-terminated `envp`; `v == 0` yields the empty one.
- `confine_capture_input_env(…, env)` — the capture path with an explicit environment.
  `confine_capture_input` forwards `env = 0`, so no existing caller changed — the same
  wrapper discipline `confine_capture` follows for `input`.

Honoured by the **process backend** (`src/backend_process.cyr`), **`sandbox_spawn`**, and the
**OCI backend's `process.env`**. On the OCI path an explicit list **replaces** the default
PATH/TERM pair rather than appending to it: an OCI image declares its own `PATH`, and
silently prepending kavach's would shadow it. A caller wanting the defaults includes them.

Not honoured by **persistent sandboxes** (`_persistent_spawn_inner`), which have no config in
scope; noted at the call site rather than left to be discovered.

`SandboxConfig` goes **112 → 120 bytes**, `env` appended so no existing field offset moves —
the discipline `fuel` followed at 112, `stdin`/`stdin_len` at 104 and `require_ns` at 88. The
layout guard in `tests/kavach.tcyr` is updated and still asserts every prior field reads back
at its old offset.

### Why this was reported — and the testing lesson attached to it

Filed by **stiva**, whose containers silently lost the OCI image's declared `process.env`. It
parsed the image config, persisted the variables to `state.json`, and built them into its
`RuntimeSpec` — then had no setter to hand them to kavach, so `build_sandbox` dropped them.
Every container ran without the environment its image declared. The Rust runtime stiva was
ported from applied them via `Command::env`, making it a parity regression with no fix
expressible on the consumer side.

⚠ **It survived a 2175-test suite because the test asserted the wrong half.** stiva checked
that its spec *carried* the env — which it did — and never that a payload could *read* it.
`test_confine_capture_env` is written to that lesson: it runs `/bin/sh -c 'printf %s "$VAR"'`
and asserts on what the payload observed, plus the negative case that an unset config still
yields an empty environment.

⚠ A note for whoever writes the next such test: **do not probe with `PATH`.** `/bin/sh`
synthesises a default when the variable is absent, so `$PATH` is non-empty even under
`execve` with a genuinely empty `envp` — measured, `env -i /bin/sh -c 'printf %s "$PATH"'`
prints 39 characters. Asserting on `PATH` tests the shell, not the environment, and fails
against correct code. The test probes `HOME`, which is not synthesised.

684 → **692 assertions**, 0 failed.

## [3.11.15] — 2026-08-19 — definitive names for three symbols ai-hwaccel also defined

### Security — `_backend_fp`'s bounds check was disabled wherever ai-hwaccel was co-resident

`var BACKEND_COUNT = 10;` collided with ai-hwaccel's `var BACKEND_COUNT = 18;`. Cyrius has one flat
symbol table with last-definition-wins and is **silent** on a duplicate `var`, so in any binary
linking both, kavach's guard read **18**:

```cyrius
# an out-of-range id would otherwise index _backend_table[320] out of bounds
# and load a wild function pointer.
if (backend_id >= BACKEND_COUNT) { return 0; }
```

`_backend_table` is 320 bytes at `BACKEND_SLOT_SIZE = 32` — **10 slots**. With the guard admitting
0–17, `_backend_slot(17)` reads **224 bytes past the table**, and `backend_dispatch_exec` then
`fncall2`s the result. The `fp == 0` check does not help: non-zero `.bss` gets called.

Measured, not inferred — a probe returning `BACKEND_COUNT` as its exit code printed **18** at
cyrius 6.5.32 in a project linking both libraries through agnosai.

Nothing caught it: the compiler is silent for `var`, and `scripts/check-symbols.sh` here and in every
sibling scans `src/` only, so a `lib/`↔`lib/` collision between two dependencies is invisible.

⚠ This is the **second** instance of the same class in this file. The comment above
`kavach_backend_name` already records renaming `backend_name` at 3.8.2 for exactly this reason —
ai-hwaccel, pulled transitively via `[deps.samay]`, defining its own over a different enum. That fix
addressed the instance; this one addresses the remaining names.

### Changed — three symbols renamed

| was | now | why |
|---|---|---|
| `var BACKEND_COUNT` | `var KAVACH_BACKEND_COUNT` | the collision above |
| `enum Backend` | `enum KavachBackend` | type name, also defined by ai-hwaccel |
| `fn path_exists` | `fn kavach_path_exists` | also defined by ai-hwaccel |

**Not breaking for the enum rename** — and the reason is worth recording, because it also bounds
what that rename achieved. In Cyrius an enum **qualifier is cosmetic**: `Backend.WASM` and
`KavachBackend.WASM` both resolve to the member `WASM`, and the type name plays no part in
resolution. Verified in agnosai, which calls `Backend.WASM` / `Backend.NOOP` / `Backend.PROCESS` /
`Backend.OCI` at 8 sites and builds unchanged against this release, with every value correct.

So of the three renames only two closed a real collision:

- `BACKEND_COUNT` — **the memory-safety fix.** A `var`, silently resolved, wrong value.
- `path_exists` — a real `fn` collision; last-definition-wins picked one implementation for both
  libraries. This one at least warned at build time.
- `enum Backend` — **defensive, not load-bearing.** It removes a duplicate symbol-table entry, but
  since the qualifier is never resolved through, the collision was inert.

⚠ The corollary matters more than the rename: because only member names resolve, renaming the enum
**type** does not protect the members. `PROCESS`, `WASM`, `OCI`, `NOOP` and the rest are still
generic, still unprefixed, and still the real exposure. They collide with nothing in the current
fold — verified across all of `lib/` — but that is luck, not design.

Left alone here to keep this release to the live defect.

### Fixed — the Format check gate could never pass, and said so about every file

The step diffed `cyrius fmt`'s **stdout** against the committed file. `cyrius fmt` rewrites the file
**in place** and prints nothing (`cyrius fmt` usage: *"(no flag) rewrite the file in place"*), so the
comparison was always against an empty stream: every file reported drift, including ones
`cyrfmt --check` calls correctly formatted.

The step's own comment had the premise exactly backwards — it claimed fmt "writes formatted source
to stdout" and that `--check` "only sets the exit code without emitting output, so diffing its
stdout always reports spurious drift". `--check` emitting no stdout is the *correct* behaviour and
the flag built for this job; the diff-the-stdout form is what produced the spurious drift.

Because the step was `(informational)` and never `exit 1`, this was invisible: CI stayed green while
the output was pure noise, and the roadmap v3.2 item to "flip this step to `exit 1` once src/ and
tests/ are clean" could never be judged done — the gate would have failed on a perfectly clean tree.

Now uses `cyrius fmt "$f" --check`, and is **blocking**.

### Fixed — 21 files carrying fmt drift

`src/{credential,composite,confine,security,persistent,backend_process,scanning_gate,scanning_code,scanning_secrets,scanning_data,audit,scanning_runtime,backend_oci,credential_http,backend_sy_agnos,backend_wasm,quarantine,mac}.cyr`
and `tests/{kavach.tcyr,kavach.bcyr,samay_integration.tcyr}`.

**Pre-existing** — verified: all 21 were already unformatted at tag 3.11.14, so the rename in this
release added none of it. This is the v3.2 backlog item, cleared here so the gate above could be made
blocking rather than left as noise. Build clean and **698 assertions green, 0 failed** — identical
to the pre-change baseline.

### Changed — Cyrius pin 6.5.27 → 6.5.32

Also clears real drift: the installed toolchain was 6.5.32 while the manifest pinned 6.5.27, which
means `lib sync --full` and `deps` were provisioning from a version the manifest did not name.

**698 assertions green, 0 failed** — identical to the pre-rename baseline. Build clean.
`dist/kavach.cyr` regenerated (11,280 lines) and verified to carry the new names and none of the old.
Cross-checked against `dist/ai-hwaccel.cyr` 2.3.18: **0 remaining collisions** between the two.


## [3.11.14] — 2026-08-17 — a declared stdlib module that arrives transitively is never included

### Changed

- **Cyrius toolchain pin `6.5.21` → `6.5.27`.** Validated with the full
  `deps → build → lint → vet → test → bench` chain on the new toolchain:
  **684 assertions green** (unchanged from v3.11.13), plus the 12-assertion
  `samay_integration` suite, lint **0**, `vet` 44 deps / 0 untrusted / 0
  missing, `deny` 0 violations, fuzz clean, `fmt` **0 drift**.

- **Dependency pins re-verified against upstream, all already latest** — sigil
  `3.12.9`, samay `1.0.1`, ai-hwaccel `2.3.16`. No dep moved this release; the
  toolchain did.

- **`lib/` re-vendored from an empty tree.** The working copy had drifted to
  **104 modules** against **70 declared** — 34 files (`mabda`, `niyama`,
  `ganita`, `patra`, `regex`, `unicode/`, …) left over from a whole-snapshot
  sync rather than `cyrius deps`. `rm -rf lib && cyrius deps` restores the
  declared set as the source of truth; `cyrius.lock` goes 110 → 70 entries.

- **`duplicate fn` warnings hold at 20** — the post-v3.11.13 baseline, with no
  new collisions from the pin move. Still the documented `syserr_*` (9),
  `agnosys_*` (7), `path_exists`, `attestation_result_new`, and the
  intra-kavach `SpawnedProcess_pid` / `_set_pid` pair.

### Fixed

- **⛔ `chrono` was declared, vendored, and silently never included — the whole
  tree stopped building.** Under cc **6.5.26+**, `[deps].stdlib`'s `chrono`
  entry resolves to a **no-op**, so every `clock_epoch_secs` (audit,
  quarantine, oci_spec, observability, attestation, scanning_threat,
  scanning_runtime), `clock_now_ns` (lifecycle) and `sleep_ms` (spawn) call
  became an undefined function and `cycc` refused to emit a binary.

  ⚠ **The manifest was correct, and that is what made it expensive.**
  `lib/chrono.cyr` is copied into `lib/`, `cyrius deps` reports success, and
  `cyrius.lock` records it — but no `include` is ever prepended, and no
  diagnostic names `chrono`. The error names a *symbol*, several steps later.

  The cause is an **ordering** bug in the resolver, upstream, not in kavach.
  `_dep_copy_stdlib_recursive` (cyrius `cbt/deps.cyr:521`) tests its seen-set
  on its **first** line and returns before the `is_top == 1` push at
  `cbt/deps.cyr:582`. A module first reached **transitively** (`is_top=0`) is
  marked seen, so its own later top-level declaration can never be upgraded.
  cc 6.5.26 added `lib/async_macos.cyr`, which carries
  `include "lib/chrono.cyr"`, and `lib/async.cyr` includes *that* — so from
  6.5.26 on, chrono arrives through `async`, and any manifest listing `async`
  before `chrono` loses chrono's prepend. Ours did, alphabetically.

  **Bisected** with a three-line program and one manifest: clean on
  6.5.21–6.5.25, broken on 6.5.26 and 6.5.27, flipping on nothing but the
  order of two entries in one array. Filed upstream with a self-verifying
  repro — cyrius
  `docs/development/issues/2026-08-17-stdlib-transitive-pull-drops-top-level-include.md`.

  **Fixed here with an explicit `include "lib/chrono.cyr"`** in
  [`src/util.cyr`](src/util.cyr) — kavach's first `[lib].modules` entry — plus
  one each in [`tests/kavach.fcyr`](tests/kavach.fcyr) and
  [`tests/samay_integration.tcyr`](tests/samay_integration.tcyr), which include
  no `src/` module and so cannot inherit it.

  ⚠ **Deliberately NOT fixed by reordering `[deps].stdlib`.** Moving `chrono`
  above `async` also works and is a smaller diff, but it encodes an assumption
  about *upstream's* include chains into our manifest and silently un-fixes
  itself the next time a stdlib module grows an `include`. The explicit include
  is order-independent. Cyrius include resolution is include-once, so it is a
  no-op wherever the auto-prepend works — including on 6.5.21–6.5.25.

- **⭐ Consumers are covered by the same one-line fix.** `cyrius distlib`
  preserves `include "lib/..."` lines into the bundle and emits
  `dist/kavach.deps` in bundle order, so `chrono` moved to the **top** of the
  sidecar, ahead of `async`. The sidecar is consumed by `_dep_pull_leaves`,
  which calls the *same* buggy resolver at `is_top=1` — so without this, every
  downstream consumer (SY, stiva, kiran, AgnosAI, hoosh, bote, aethersafta,
  mehman's M1 host) would have hit the identical undefined-`clock_*` failure on
  a machine where nobody changed anything. Two independent protections, one
  line.

- **⛔ A second silent resolver cliff, found by documenting the first one: `[deps]`
  must start within the first 4095 bytes of `cyrius.cyml`.** Writing the
  explanation above the `[deps]` array pushed the section marker from byte
  **3676 → 5288**, and the tree stopped building again — this time with *nothing
  at all* prepended.

  ⚠ **The manifest was never re-read, so the symptom pointed nowhere near it.**
  `cyrius build` reaches the resolver through `_auto_deps` (cyrius
  `cbt/deps.cyr:1983`), which does `alloc(4096)` + `file_read_all(manifest, buf,
  4095)` and scans **only that prefix** for `[deps]` / `[deps.`. Past 4095 the
  marker is invisible, `_auto_deps` returns 0, `cmd_deps()` never runs, and no
  `include` is emitted for anything. The build died on
  `undefined variable 'IoNotFound'` in `src/util.cyr` — a file whose only change
  was four kilobytes away, in a different file.

  ⛔ **A populated `lib/` does not save you, which is what made it stick.**
  `cmd_deps` reads **32767** bytes, so an explicit `cyrius deps` sees the section
  fine and vendors all 70 modules. They sit on disk, complete and correct, while
  the build behaves as if nothing were declared. Running `cyrius deps` — the
  obvious thing to try — changes nothing and argues for the wrong hypothesis.
  Two readers of one file, disagreeing by 8×.

  Boundary measured exactly, by padding the manifest: clean at byte **4095**,
  broken at **4100**. **Not a regression** — reproduced on 6.0.43, 6.2.11,
  6.3.40, 6.4.62, 6.5.21 and 6.5.27, i.e. the entire 6.x line. kavach had been
  sitting at **3676 / 4095** with no idea the ceiling existed. Filed upstream
  with its own repro — cyrius
  `docs/development/issues/2026-08-17-auto-deps-4095-byte-manifest-window.md`.

  **Fixed structurally, not by deleting the documentation**: `cyrius.cyml` now
  carries a 4-line pointer above `[deps]` and the full **MANIFEST HAZARDS** block
  *below* the array, where its length is free. Headroom back to **299 bytes**.

- **New CI gate: "Manifest [deps] within the 4095-byte auto_deps window".** A
  comment edit is an easy way back into the above and the symptom does not point
  at the manifest, so [`ci.yml`](.github/workflows/ci.yml) now fails the build
  when the marker crosses 4095 — naming the byte offset — and warns under 300
  bytes of headroom.

- **The demo banner had printed `kavach v3.2.0` for nine releases.**
  `src/main.cyr` carried a hardcoded literal that was never bumped after
  v3.2.0, while `VERSION` read `3.11.13`. Nothing caught it: CI's smoke test
  greps only for `kavach v`, and `src/main.cyr` is excluded from
  `[lib].modules`, so the wrong number never reached `dist/` or a consumer.
  ⚠ `scripts/version-bump.sh` **asserted in a comment that no such literal
  existed** — the reason nobody looked. The literal is corrected, the script
  now owns it as a bump step, and the false comment is replaced with the
  history.

- **`tests/samay_integration.tcyr` fmt drift closed.** One wrapped-call
  continuation indent, drifting under both 6.5.21 and 6.5.27 (so **not**
  introduced by this pin move). The tree is now `fmt`-clean end to end. Safe to
  fix here because the pin matches the installed `cycc`.

### Performance

Recorded as `3.11.14` in [`benches/bench-history.csv`](benches/bench-history.csv)
(25 benches), on a settled box (load **0.18**), against the v3.11.13 row.

**Broad improvement across the CPU-bound set, −4 % to −10 %:** `cgroup_wrap_argv`
398 → **359 ns** (−9.8 %), `http_path_extract` 119 → **108 ns** (−9.2 %),
`policy_strict_create` 65 → **60 ns** (−7.7 %), `credential_env_vars_100` 14.7 →
**13.6 µs** (−7.5 %), `gate_clean_output` 335.8 → **312.1 µs** (−7.1 %),
`score_all_backends_strict` 342 → **318 ns** (−7.0 %), `secrets_scan_with_secrets`
7.6 → **7.1 µs** (−6.9 %), `code_scan_large_ac` 505.4 → **474.5 µs** (−6.1 %).
No source change explains these; they track the 6.5.22–6.5.27 codegen.

⚠ **Two fork/exec benches moved the other way, and the first published number
for one of them was wrong.** `process_exec_echo` 2.73 → **2.93 ms** (+7.8 %) is
reproducible — four consecutive runs at 2.930–2.953 ms. `process_exec_confined`
2.77 → **3.24 ms** (+14.3 %) is **not** a tight measurement: 50 iterations with
min 2.60 ms and max 4.17 ms, a 60 % spread, so the mean is tail-driven. Nothing
in this release touches the exec path, and the sibling `process_exec_large_output`
(same fork+exec, dominated by I/O volume) *improved* 120.7 → **116.5 ms**
(−3.5 %), as did `sandbox_full_lifecycle` (−3.6 %) — so a systematic fork
regression is not supported by the data. Recorded as-is rather than explained
away; re-check at the next release before treating it as signal.

⛔ **The first `3.11.14` row taken was CONTENDED and was discarded, not
published.** Measured at load 1.09, it read `cgroup_wrap_argv` **505 ns
(+26.9 %)** — a regression that does not exist. Three settled re-runs gave
368/377/379 ns and the re-recorded row reads 359 ns, i.e. a −9.8 % *improvement*.
The CSV carries only the settled row. Waiting for load to fall below 0.40 was
the whole difference between publishing a fabricated 27 % regression and a real
10 % win.

## [3.11.13] — 2026-08-14 — kavach and sigil were sharing 14 error-constructor names

### Breaking

- **The bare `err_*` error constructors are now `kavach_err_*`.** kavach and
  sigil both inherit `sys_error.cyr` from agnosys, so both minted the *same
  fourteen* bare constructor names. cyrius auto-prepends every `[deps.*]`
  module into the compilation unit, so the two sets landed in one namespace and
  the compiler resolved them under **last-def-wins** — emitting a
  `duplicate fn` warning per name and picking whichever copy came later in
  source order.

  ⚠ **No behaviour changed, and that is the point.** The two copies were
  checked against each other rather than assumed to differ: kind values
  (1–8), `syserr_pack`/`syserr_new` layout, the `0x100000` packed-vs-heap
  threshold, and every `syserr_print` arm are **byte-identical** — down to a
  shared off-by-one that writes `"kernel module not loaded: "` as 25 bytes for
  a 26-byte string. Both are still near-verbatim forks of the same agnosys
  file, which is exactly why fourteen silent last-def-wins collisions survived
  the entire 3.x line unnoticed.

  The hazard is **structural, not present-tense**. Nothing in the build stops
  either side from diverging: a consumer's error classification would change
  with no error, no test failure, and no signal beyond one `duplicate fn`
  warning buried among 34. And the files *have* started to drift — sigil's
  enum members are `SIGIL_ERR_*` plus `SYSE_UNKNOWN`/`SYSE_IO`, kavach's are
  `KAVACH_ERR_*`. The values still coincide, so behaviour still coincides;
  the first edit on either side that moves one would not. This is the same
  shape as the `ERR_UNKNOWN` collision
  [ADR-006](docs/adr/006-library-surface-and-bundle-generation.md) closed for
  the *enum* half at v3.6.0 — fixed there by verifying the latent hazard
  rather than waiting for a consumer to hit it, and closed here on the same
  reasoning.

  sigil closed its side at **3.12.8** (`err_*` → `sigil_err_*`). kavach closes
  its own here. Migration is a mechanical prefix — the arities, argument order,
  and return values are unchanged:

  | v3.11.12 and earlier | v3.11.13 |
  |---|---|
  | `err_syscall_failed(errno, msg)` | `kavach_err_syscall_failed(errno, msg)` |
  | `err_syscall_failed_nr(errno)` | `kavach_err_syscall_failed_nr(errno)` |
  | `err_invalid_argument(msg)` | `kavach_err_invalid_argument(msg)` |
  | `err_invalid_argument_nr()` | `kavach_err_invalid_argument_nr()` |
  | `err_permission_denied(op)` | `kavach_err_permission_denied(op)` |
  | `err_permission_denied_nr(errno)` | `kavach_err_permission_denied_nr(errno)` |
  | `err_not_supported(feature)` | `kavach_err_not_supported(feature)` |
  | `err_not_supported_nr()` | `kavach_err_not_supported_nr()` |
  | `err_module_not_loaded(module)` | `kavach_err_module_not_loaded(module)` |
  | `err_would_block()` | `kavach_err_would_block()` |
  | `err_unknown(msg)` | `kavach_err_unknown(msg)` |
  | `err_io(errno, msg)` | `kavach_err_io(errno, msg)` |
  | `err_from_errno(errno)` | `kavach_err_from_errno(errno)` |
  | `err_from_syscall_ret(ret)` | `kavach_err_from_syscall_ret(ret)` |

  **Unchanged, deliberately:** the `syserr_*` accessors (`syserr_kind`,
  `syserr_errno`, `syserr_message`), the `KAVACH_ERR_*` enum members (already
  namespaced at v3.6.0), and the stdlib-owned `err_code_of` / `err_code`, which
  kavach does not define and must not shadow.

  The prefix is the **crate name**, per the convention ADR-006 set for
  `KAVACH_ERR_*` — repo names are globally unique across the first-party tree,
  so `<crate>_err_*` generalizes without the prefixes themselves colliding.
  sigil arrived at the same convention independently.

### Changed

- **Cyrius toolchain pin `6.5.20` → `6.5.21`.** Clean
  `deps → build → lint → vet → test → bench` on the new pin. No stdlib symbol
  migration was required; the `[deps]` stdlib list is unchanged, and the five
  opt-in modules whose absence SIGILLs at runtime (`ct`, `keccak`, `thread`,
  `thread_local`, `async`) are all still declared and vendored.
- **sigil `3.12.7` → `3.12.9`** — latest. 3.12.8 carries the `sigil_err_*`
  namespacing this release pairs with; 3.12.9 delocalises the RSA sign and
  bignum workspaces off `cbank()` lanes (−9.53 MiB of `.bss`). kavach uses
  sigil for HMAC-SHA256 of the audit chain (`src/audit.cyr`) and constant-time
  comparison (`src/util.cyr`) — neither touches the asymmetric stack, so the
  3.12.9 work is a pure inheritance.
- **ai-hwaccel stays `2.3.16` and samay stays `1.0.1`** — both already latest.
- **`lib/` re-vendored from scratch** (`rm -f lib/*.cyr cyrius.lock`,
  `cyrius deps`): 76 deps locked across 69 modules, `cyrius deps --verify`
  green. This is the curated `[deps]` set CI reproduces on a fresh checkout,
  not a `cyrius lib sync` full snapshot.
- `duplicate fn` warnings on a fresh checkout: **34 → 20**, measured rather
  than counted by hand — v3.11.12's tree was rebuilt against a staged sigil
  3.12.7 to get the 34, and the 14 that went are exactly the `err_*` set.
  (Note `cyrius build` re-runs `cyrius deps` first, so reproducing the old
  state needs the sigil bundle staged behind `[deps.sigil].path`, not swapped
  into `lib/`.) The remaining 20 (`syserr_*` and the seven
  `agnosys_*` helpers vs sigil, `path_exists` vs ai-hwaccel,
  `attestation_result_new` vs sigil, and `SpawnedProcess_pid`/`_set_pid`
  internal to `src/`) are pre-existing and untouched here.

### Docs

- `CLAUDE.md` corrected: the pin bullet and the DO-NOT rule still read `6.4.62`
  / "the tree is on cc 6.4 now" and the identity bullet still read `v3.7.1`.
  Added symbol collision with sigil as a third named pin-move hazard alongside
  the opt-in-stdlib and stdlib-consolidation ones.
- `README.md` — three fixes. The §Status block led with **v3.7.1**, six
  releases stale, advertising cc `6.4.62` / sigil `3.11.1` / 422 assertions /
  22 benches as current; §Build handed the reader those same versions as
  prerequisites. The "constructor/accessor API … is unchanged" note is now
  correct for the constructor half, and the "Benign symbol overlaps" caveat no
  longer lists `err_*` (nor calls the survivors benign). §Build also stopped
  recommending `cyrius audit` as a project gate — that is the **toolchain's own
  self-host audit**; `fmt`/`lint`/`vet` are now named individually.
- `docs/guides/getting-started.md` — missed by the v3.8–v3.11 releases
  entirely; its build prerequisites still instructed cc `6.4.62` / sigil
  `3.11.1`.
- `docs/adr/006-library-surface-and-bundle-generation.md` — two edits. A
  superseding note on the v3.6.0 enum decision (a note, not a rewrite — the
  record stands), and §4 "Symbol-overlap posture", which classified the
  `err_*` clash as **"Benign"** and told consumers the warnings were expected
  and safe. That is the exact claim this release refutes, and README §Known
  integration caveats points readers *at* it.
- `docs/doc-health.md` — header plus every per-doc row for a doc this change
  set touched; the rows still certified `README.md`, `CLAUDE.md`,
  `overview.md`, `roadmap.md`, `getting-started.md`, and `cyrius.cyml` as
  "Fresh" against v3.7.1 facts.
- `cyrius.cyml` — the `[deps.sigil]` comment block said "Pinned at 3.11.1 —
  latest" and "validated … under cc 6.4.62"; both corrected, and the collision
  history recorded at the pin so a future bump does not reintroduce a bare
  `err_*`.

### Performance

**Neutral — this release changes no semantics.** The rename is a pure
identifier substitution and the pin/dep moves do not touch the measured paths.
Verified rather than assumed: v3.11.12 was re-measured on the same machine from
a detached worktree at `a9d4bd4`, and every benchmark lands inside run-to-run
variance.

| benchmark | 3.11.12 (re-measured) | 3.11.13 (recorded row) | 3.11.13 steady state |
|---|---|---|---|
| `http_path_extract` | 107 ns | 119 ns | 114 ns (3 further runs) |
| `http_allowlist_hit` | 76 ns | 80 ns | 76–77 ns |
| `http_allowlist_miss` | 80 ns | 84 ns | 81 ns |
| `backend_parse` | 153 ns | 161 ns | — |
| `gate_clean_output` | 326.2 µs | 335.8 µs | — (min 306.8 µs, max 491.6 µs) |
| `code_scan_large_ac` | 481.9 µs | 505.4 µs | — (min 465.2 µs, max 653.6 µs) |

The recorded row is a single cold run and sits at the high end; three further
runs put the three `http_*` figures back on top of the 3.11.12 numbers. The
CSV keeps the cold run rather than a hand-picked best, so the row is
reproducible from `./scripts/bench-history.sh 3.11.13`.

⚠ **`benches/bench-history.csv` has no rows for 3.11.8 through 3.11.12** —
five releases cut without the baseline CLAUDE.md requires. The 3.11.13 row is
therefore recorded against **3.11.7** as its nearest predecessor, and the
deltas below are *cumulative over six releases*, not attributable to this one:

- Wins: `process_exec_confined` 5,059 µs → 2,768 µs (**−45.3%**),
  `process_exec_echo` 4,878 µs → 2,731 µs (**−44.0%**), `policy_strict_create`
  93 ns → 65 ns (**−30.1%**), `config_builder_full` 178 ns → 134 ns
  (**−24.7%**), `health_check_noop` 4,879 ns → 3,742 ns (**−23.3%**),
  `cgroup_wrap_argv` 475 ns → 398 ns (**−16.2%**), `sandbox_full_lifecycle`
  7,505 ns → 6,372 ns (**−15.1%**), `secrets_redact` 7,575 ns → 6,473 ns
  (**−14.5%**).
- Drift: `http_allowlist_hit` 63 ns → 77 ns, `http_path_extract` 103 ns →
  114 ns, `http_allowlist_miss` 74 ns → 81 ns. The worktree measurement puts
  all three at their current values *already at 3.11.12*, so they accrued
  somewhere in 3.11.8–3.11.12 and are a follow-up, not a regression here.

25 benchmarks recorded for 3.11.13. Tests: **684 passed / 0 failed**, plus 12
(samay integration) and 2 — unchanged from 3.11.12, as a pure rename should be.

### Known issues

- **`warning: undefined function 'json_v_parse_str'` comes from samay 1.0.1**,
  not kavach. bayan 1.3.0 (cyrius 6.5.0) renamed it `bayan_json_v_parse_str`;
  ai-hwaccel took that migration at 2.3.16, samay has not. samay is optional
  behind the default-on `scheduler` feature and kavach never calls the symbol
  — `dist/kavach.cyr` contains zero samay references — so the warning is inert
  here. Fix belongs upstream in samay.

## [3.11.12] — 2026-08-13 — the WASM backend defaulted to an UNBOUNDED guest

### Fixed

- **A default policy meant no memory ceiling at all.** `config_new()` installs
  `policy_basic()`, which sets seccomp and leaves `memory_limit_mb` at **0**, and
  `_wasm_append_limits` emitted `-W max-memory-size` only when that was `> 0`.
  So every caller on the default ran its guest with **no bound whatsoever** —
  and a wasm32 guest can claim up to **4 GiB**.

  ⚠ **Verified against wasmtime 47 rather than argued**: a hand-built module
  declaring a **128 MiB** memory instantiates fine bare and is refused under a
  64 MiB ceiling. The backend now always emits a ceiling, falling back to
  `WASM_DEFAULT_MEMORY_LIMIT_MB` when the policy names none.

  **64 MiB is not invented** — it is what Rust's own `WasmSandbox` defaults to
  (`DEFAULT_MAX_MEMORY_BYTES`), so kavach now matches the embedding host it is
  standing in for. An explicit `SandboxPolicy_set_memory_limit_mb` still wins,
  and `policy_strict()` keeps its 512.

  ⚠ **This is a behaviour change for any caller that relied on the absence of a
  ceiling.** A sandbox defaulting to unbounded is the wrong default; a caller
  wanting a larger guest now has to say so.

  Reported by agnosai, whose ADR 019 had carried the memory half of this as an
  open residual after the fuel half was closed in 3.11.11.

### Added

- `WASM_DEFAULT_MEMORY_LIMIT_MB` and `_wasm_effective_memory_mb(policy)`.
- `test_wasm_default_memory_ceiling` — **684 assertions** (was 676). It asserts
  the fallback, that an explicit limit still wins, that `policy_strict` keeps
  512, and end to end that a 128 MiB guest is refused on the default policy
  while a small one still runs. Mutation-verified: restoring the `mem > 0` guard
  fails the end-to-end arm.

## [3.11.11] — 2026-08-13 — an explicit WASM fuel budget

### Added

- **`config_fuel(c, fuel)`** — a WASM instruction budget in wasmtime `--fuel`
  units, set directly instead of inferred.

  ⚠ **Until now the only fuel was `timeout_ms * 1_000_000`**, so a caller
  wanting Rust's `Store::set_fuel(1_000_000_000)` had no way to ask for it
  without also shortening its timeout to one second. That derivation turns a
  **wall-clock** bound into a **CPU** bound, and the two are not
  interchangeable: at the default 30 s timeout the guest ran with **3e10 fuel,
  30x** what an embedding wasmtime host would set.

  Reported by agnosai 2026-08-13, whose `WasmSandbox` advertises the oracle's
  1e9 through `agnosai_wasm_sandbox_fuel` while the guest actually ran with
  thirty times that — an accessor reporting a limit that never reached the
  runtime.

  **`0` keeps the old behaviour** and is the default, so nothing that does not
  call `config_fuel` changes: `_wasm_effective_fuel` falls back to the
  timeout-derived value.

### Changed

- `SandboxConfig` grows **104 -> 112 bytes**. `fuel` is **appended**, so no
  existing field offset moves — the same discipline `require_ns` followed at 88
  and `stdin`/`stdin_len` at 104. The read-backs in `test_config_stdin` are what
  say the append was clean.
- Toolchain pinned to **cyrius 6.5.20** (was 6.5.18).

### Added — tests

- `test_wasm_exec_explicit_fuel`, **676 assertions** (was 674). A budget of `1`
  is the discriminator: it exhausts, so the guest does not exit 0, where the
  5 s timeout would otherwise derive 5e9 and run it fine. Mutation-verified —
  ignoring the field fails both the end-to-end run and the fallback assertion.

## [3.11.10] — 2026-08-11 — the WASM backend's wasmtime flags were never valid

### Fixed — `wasmtime run` rejected our argv outright, and no test could see it

`_wasm_append_limits` emitted `--max-memory-size <bytes>` and `--fuel <N>` as
top-level `wasmtime run` flags. wasmtime answers:

```
error: unexpected argument '--max-memory-size' found
```

and runs nothing. Both options live in wasmtime's `-W` group and are spelled
`-W max-memory-size=N` and `-W fuel=N`. `--dir` was and remains correct.

⚠ **This is not a wasmtime-47 regression — the spelling was never right.** The
`-W` option group has existed since wasmtime 14 (2023). Verified against the
installed **wasmtime 47.0.3**: the old argv errors, the new argv runs a module
and exits 0.

⚠ **Nothing in this repo had ever run a real module.** `test_wasm_exec_without_wasmtime`
and `test_wasm_exec_missing_file` both fail *before* argv is assembled, so a wrong
flag was structurally invisible. The backend was also unreachable through the
public API until 3.11.8, so it had never been exercised end to end by a consumer
either.

### Added — `test_wasm_exec_real_module`, the test that would have caught it

Runs a real module through `wasm_exec` and asserts the guest exited 0, plus that
wasmtime did not emit `unexpected argument`. Verified to **fail** on the old
spellings.

The module is 36 bytes, hand-assembled in the test rather than checked in: magic
+ version, a `() -> ()` type, one function, an exported `_start`, and a body of a
single END opcode. Building it from `.wat` would need `wat2wasm`, and pulling in
a Rust wasm target to test a shell-out would be a heavier dependency than the
thing under test.

⚠ **The test sets a memory limit AND a timeout, and that is load-bearing.**
`policy_new()` zeroes the struct and `_wasm_append_limits` emits each flag only
when its value is > 0 — so under a default config the argv is a bare
`wasmtime run -- <path>`, which is valid under every spelling. The first version
of this test did exactly that and passed with the broken flags restored. A
memory limit makes `-W max-memory-size=` reachable; a timeout makes `-W fuel=`
reachable through `_wasm_fuel_from_timeout`.

### Changed — lint is clean across `src/` and `tests/`, was 8 warnings

All pre-existing and all in `tests/kavach.tcyr`: six over-long lines, two
double-blank-line runs. Three of the six were long string fixtures — an OCI stub
script, a runc diagnostic, and a both-streams shell script — now assembled with
`str_builder`, with **byte-equality asserted for each** before the edit was
written.

⚠ **Cyrius has no adjacent-literal concatenation** (`"abc" "def"` is
`expected ';', got string`), and a `\`-continued literal is unsafe because
`cyrius fmt` reindents inside multi-line strings and the spaces land *in* the
string. `str_builder` is the only safe split for a fixture whose exact bytes
matter — and for a shell script, they do.

**Gate:** 2 suites, **669 + 12 assertions, 0 failures**, on wasmtime 47.0.3.
`cyrius lint` clean across `src/` and `tests/`; `fmt` clean; `vet` 44 deps /
0 untrusted; `deny` 0 violations; `dist/kavach.cyr` regenerated at 3.11.10,
idempotent, self-check current, and the fix verified present in the bundle.

## [3.11.9] — 2026-08-10 — toolchain + deps; 3.11.8's sakshi residual is cleared

Maintenance only: **no `src/` file changed** and `dist/kavach.cyr` regenerates
**byte-identical**.

### Changed

- **Toolchain pin 6.5.17 → 6.5.18; `[deps.sigil]` 3.12.6 → 3.12.7.**
  `[deps.ai-hwaccel]` 2.3.16 and `[deps.samay]` 1.0.1 were already latest —
  checked, not assumed.

  ⚠ **This clears 3.11.8's "known residual".** That release recorded
  `lib/sakshi.cyr` resolving to 2.4.8 instead of the snapshot's 2.4.10, traced to
  sigil declaring `[deps.sakshi] tag = "2.4.8"` in its own manifest and `cyrius
  deps` overlaying that on top of the toolchain snapshot. sigil 3.12.7 drops the
  git dep entirely — sakshi is now folded into the stdlib — so the overlay is
  gone and **`lib/sakshi.cyr` holds at 2.4.10 through a build, with no shadow
  warning.** Nothing was changed on this side; the fix was upstream, where the
  residual said it belonged.

  Verified: `distlib` exits 0, `dist/kavach.cyr` regenerates **byte-identical**,
  and `tests/kavach.tcyr` is 665 assertions / 0 failures.

## [3.11.8] — 2026-08-09 — the WASM backend was unreachable, deaf and blind

From a consumer report filed by agnosai while porting `rust-old/src/sandbox/wasm.rs` +
`tools/wasm_tool.rs` onto this backend —
`docs/development/issues/2026-08-09-wasm-backend-unreachable-no-stdin-no-exit-code.md`.

**The through-line: the process backend fixed this whole class of bug for itself in
3.11.4/3.11.5, and the WASM backend was left behind on the old `exec_capture` call.**
Its doc comment already said `exec_capture` "discards the wait status and has no seam
for a deadline"; `wasm_exec` was still calling it.

### Fixed

- **`backend_is_available(Backend.WASM)` was a hardcoded `0`** (`src/backend.cyr`), while
  `wasm_health` right beside it did the correct probe and every sibling backend probed
  properly. `sandbox_create` refuses a backend that reports unavailable, so **the entire
  WASM path was dead through the public API even with `wasmtime` installed** — a consumer
  could register the backend, configure it, and never reach `wasm_exec`. It now probes
  with `_wasm_binary_path`, which moved from `backend_wasm.cyr` into `backend.cyr` so the
  single-pass include order allows the call.

- **The guest's exit code was discarded.** `backend_capture_finish` stamps `0` on any
  successful capture and `wasm_exec` never overrode it, so **a module that TRAPPED
  reported success** with whatever partial stdout it managed. A consumer branching on
  `exit_code != 0` — the entire failure taxonomy of a tool protocol — saw every failure as
  a success. `wasm_exec` now routes through `confine_capture_input` and reports
  `confine_last_exit()`, exactly as the process backend has since 3.11.4.

- **The guest's stderr was hard-redirected to `/dev/null`**, so `ExecResult.stderr` always
  read `""` — a different and false claim from "the guest wrote nothing". Now
  `confine_last_stderr()`.

- **`SandboxConfig.timeout_ms` and `policy` were ignored on this path.** `exec_capture` has
  no seam for either; the confined capture enforces both.

### Added

- **`confine_capture_input(...)` — a stdin channel.** A third pipe, created only when
  there is input to send. Before this the child inherited the parent's fd 0, so a backend
  could run a program but **could not pass it arguments**, which is the whole contract of
  every WASM/CLI tool protocol. As agnosai put it: *a WASM tool that cannot receive
  parameters is not a port of this file.*

  ⚠ `input == 0` keeps the **inherit** behaviour rather than handing the child an empty
  stdin — every pre-3.11.8 caller reaches here through `confine_capture` with `0`, and an
  immediate EOF would change what an interactive payload sees.

  ⚠ The pipe is **closed after the write**. Without that a guest reading to EOF blocks and
  hits the deadline, so a protocol mistake would present as a timeout. Pinned by a test.

  ⚠ A short write is **not** retried. Pipe capacity is 64 KiB and the child is not reading
  yet, so a larger payload would block before `execve` — a deadlock, not a slow write.
  Callers with a large payload should pass it by file; stated rather than papered over
  with a partial write nobody checks.

- **`SandboxConfig.stdin` / `.stdin_len`, with `config_stdin(c, ptr, len)`.** The struct
  goes 88 → 104 bytes, appended so **no existing field offset moves** — the discipline
  `require_ns` followed at 88, and asserted by a test that re-reads three older fields.
  The buffer is not copied and must outlive the `sandbox_exec` that consumes it.

### Changed

- **Toolchain pin 6.5.10 → 6.5.16**, with `lib/` re-synced.

### Verified

- `tests/kavach.tcyr` — **665 assertions, 0 failures** (638 → 665).
- The new assertions are behavioural, not structural: `/bin/cat` proves stdin actually
  reaches the guest and comes back byte for byte; `/bin/false` proves exit 1 is reported
  where `exec_capture` reported 0; `/bin/sh -c 'echo oops 1>&2; exit 3'` proves stderr and
  an explicit code both survive; and the availability test asserts
  `backend_is_available == wasm_health` rather than a fixed value, so it is honest on a
  box with wasmtime and on one without.
- fmt / lint clean on every file this release touched.

### Changed — toolchain and dependencies

- **`[deps.sigil]` 3.12.2 → 3.12.6.** It was four patch releases behind.
- `[deps.ai-hwaccel]` 2.3.16 and `[deps.samay]` 1.0.1 were already current — checked, not
  assumed.
- **Pin 6.5.16 → 6.5.17.** ⚠ **This is what makes this release's CI green.** Under 6.5.16
  `cyrius distlib` exited 1 on this bundle: its self-check compiled the generated bundle
  *without* the stdlib leaves it had just written to `dist/kavach.deps`, and
  `src/util.cyr`'s bounds-checked `sl[i]` reads lower to `_slice_idx_get_W` helpers that
  the undefined-**fn** downgrade cannot reach. The bundle was correct throughout — it
  compiled cleanly against its own sidecar — and the failure was **not** caused by any
  source change here. Filed as
  `cyrius/docs/development/issues/2026-08-10-distlib-self-check-fails-on-slice-subscript.md`
  and fixed in 6.5.17.

  ⚠ The consumer-side workaround would have been to drop the bounds-checked slice in
  `is_safe_text` / `is_safe_argument` — the two functions that validate untrusted input,
  where trap-on-out-of-range is the entire point. That was not taken.

  Verified at the new pin: `distlib` exits 0, `dist/kavach.cyr` regenerates
  **byte-identical**, a clean-room consumer builds from the bundle plus its sidecar, and
  `tests/kavach.tcyr` is 665 assertions / 0 failures.

### Known residual

- ⚠ **`lib/sakshi.cyr` resolves to 2.4.8, not the 6.5.17 snapshot's 2.4.10.** `cyrius deps`
  overlays each git dep's own `[deps.sakshi]` resolution on top of the snapshot, and
  **sigil 3.12.2 declares `tag = "2.4.8"`** — so a `cyrius lib sync --full` is undone by
  the next build's implicit resolve. The only signal is an unnamed "1 bundled lib(s)
  differ" shadow warning, and `deps --verify` cannot catch it because the lock is written
  *from disk* and records the downgraded file's hash. Nothing kavach calls needs 2.4.9+,
  so this is staleness, not breakage.

  ⚠ **agnosai's fix for this does not transfer, and trying it breaks consumers.** agnosai
  and majra add a defensive `[deps.sakshi]` to their own manifests, which wins the
  overlay. Doing that here was tried and reverted: declaring sakshi as a git dep makes
  `distlib` reclassify it out of the **stdlib leaves**, so `dist/kavach.deps` loses its
  `sakshi` line and a clean-room consumer then fails with five undefined `sakshi_*`
  functions. The defensive pin is safe for a *binary* and unsafe for a library that
  publishes a bundle.

  ⚠ **Bumping `[deps.sigil]` to 3.12.6 does not clear it**: sigil 3.12.6 still declares
  `[deps.sakshi] tag = "2.4.8"` itself. The fix is one line in sigil, and it would clear
  this for every sigil consumer at once — it is not kavach's to make.

## [3.11.7] — 2026-08-05

### Security

- **The externalization gate measured artifacts with `strlen`, so a secret after
  an embedded NUL was released as PASS.** `strlen` is not a length — it is a
  distance to the first NUL — and every measurement in the scan path used it:
  the size cap at `gate_apply`, `_concat_with_nl`'s two `memcpy` bounds, and
  each scanner's own `n`. An artifact whose stdout contained a NUL was therefore
  scanned only up to it.

  Measured, on identical 23-byte payloads differing in one separator byte:

  | stdout | verdict |
  |---|---|
  | `"ok" NUL "AKIAIOSFODNN7EXAMPLE"` | **PASS** — a live credential released |
  | `"ok" SP  "AKIAIOSFODNN7EXAMPLE"` | BLOCK |

  The reverse also bit, for the same reason: a caller passing a **borrowed
  slice** — a Cyrius `Str` from `str_new`/`str_substr`, which shares its
  source's buffer and adds no terminator — had `strlen` run off the end into
  whatever followed in the arena. Ten clean bytes BLOCKed on a credential that
  was not part of the artifact at all. So the verdict could depend on unrelated
  allocator contents.

  Three changes, and **none of the three scanners was touched**:

  - **`ExecResult` carries `stdout_len` / `stderr_len`**, with
    `exec_result_set_stdout_n` / `_set_stderr_n` to supply them and
    `exec_result_stdout_len` / `_stderr_len` to read them. `-1` means unset and
    falls back to `strlen`, so **every existing caller behaves exactly as
    before**. The sentinel is `-1` rather than `0` because `0` cannot be told
    from a genuinely empty artifact — with a `0` default the gate would have
    concluded every result was empty and scanned nothing.
  - **The scan buffer is guaranteed NUL-free.** `_concat_scan_buf` copies both
    streams over their true lengths and rewrites every *interior* NUL to a
    newline. That makes `strlen` **correct** for the scanners rather than
    working around it — they see the whole artifact and needed no change. A
    newline specifically because `_concat_with_nl` already separates stdout from
    stderr with one: it is a boundary the scanners handle and no secrets, code
    or data pattern contains it, so the substitution neither hides a match nor
    invents one. Dropping the bytes instead would splice unrelated spans
    together and could fabricate a pattern that was never in the artifact.
  - **Redaction covers the whole artifact.** `secrets_redact_n(text, n, out_len)`
    redacts over a length and reports the length it produced. Both halves
    matter: its output copies non-matching spans verbatim, so it carries any NUL
    the input had, and re-measuring that output with `strlen` would truncate the
    very artifact the caller is about to release. `secrets_redact` keeps its
    signature for cstring callers.

  **The artifact itself is never rewritten** — the NUL-free buffer is a scanning
  copy. What a caller releases is still its own bytes.

  **Measured, because the rewrite replaces two `memcpy`s with byte loops** and
  that is a fair thing to worry about on the gate's hot path. It is not a
  regression — the scan dominates the copy by orders of magnitude:

  | benchmark | byte loop (3.11.7) | `memcpy` baseline |
  |---|---|---|
  | `gate_clean_output` | **311.0 µs** | 314.4 µs |
  | `secrets_scan_clean_text` | **15.08 µs** | 15.23 µs |
  | `secrets_redact` | **7.56 µs** | 7.61 µs |

  Same binary, same box, baseline produced by reverting only the two loops. The
  differences are inside run-to-run noise in both directions.

  Filed by agnosai as
  `2026-08-05-gate-apply-measures-with-strlen-so-it-cannot-scan-a-length-carrying-string.md`.
  Four regression tests, each mutation-verified — reverting the NUL rewrite, the
  size-cap length, the `-1` sentinel, or the redaction length fails 1, 1, 11 and
  2 assertions respectively. **The size-cap test was vacuous on its first
  attempt** (its artifact carried a secret, so it blocked either way) and is now
  built on clean content with a PASS sanity check ahead of it.

### Fixed

- **`--agnos` still failed to build, at two sites the 3.11.x line added itself.**
  `2026-08-01-linux-only-backends-break-every-agnos-consumer.md` named five
  `sys_unlink`/`sys_rmdir` arity mismatches, and the `kv_*` shims closed those —
  but the issue's actual claim, *every `--agnos` consumer fails to compile*,
  remained true. `cyrius build --agnos src/main.cyr` was verified failing on
  3.11.6.

  Two references to Linux-only syscall constants sat in function bodies that
  were never excluded from the agnos build:

  - `confine.cyr` — `SYS_FCNTL`, from the non-blocking round-robin drain added
    in **3.11.5**.
  - `persistent.cyr` — `SYS_PRCTL`, from the namespace work added in **3.11.6**.

  Both functions already returned early on agnos, but **a preprocessor arm is
  not a compiler arm**: an `#ifdef` early return does not stop the lines below
  it from being compiled, and an undefined symbol is a hard error whether or not
  it can execute. Because `cyrius build` auto-prepends every `[deps.*]` module,
  that failed *any* `--agnos` consumer declaring `[deps.kavach]`, including one
  that never touches either backend. Both bodies are now wrapped in
  `#ifndef CYRIUS_TARGET_AGNOS`, matching the pattern the rest of `confine.cyr`,
  `security.cyr` and `util.cyr` already use.

  Verified by the issue's own repro: `--agnos` builds, and the native build is
  unchanged.

  **Not part of this fix, recorded so it is not mistaken for one:**
  `util.cyr:329` issues a raw `syscall(91, fd, mode, 0)` for `fchmod`. It
  compiles everywhere because 91 is a literal, but 91 is the *Linux* number —
  on agnos it names something else. That is a latent correctness bug on agnos,
  not a build failure, and it is left alone here rather than folded into a
  release about compilation.

- **`2026-07-26-oci-backend-never-reports-the-container-exit-code.md` was fixed
  in 3.9.2 and never archived.** No code change here — verified against live
  code during this cut (`src/backend_oci.cyr:357` stores `_oci_last_exit`) and
  the file is moved to `archived/` with a status line saying so. Recorded
  because an open-looking issue that is actually closed costs the next reader
  the same time twice.

### Performance

- **Every process exec paid ~7 ms of dead sleep, and nothing could have seen
  it.** `confine_capture`'s drain loop (3.11.5) slept a flat `CONFINE_POLL_MS`
  = 5 ms on every idle iteration — including the ones before the payload has
  written its first byte, which for a short payload is the *whole* run. It now
  spends its first `CONFINE_POLL_RAMP` = 8 idle iterations at 1 ms before
  falling back to 5 ms, so a fast payload is noticed in about a millisecond and
  a slow one still converges to the old interval. The CPU argument the sleep was
  added for is unchanged for exactly the case it was made about.

  | benchmark | 3.11.6 (flat 5 ms) | 3.11.7 (ramp) | |
  |---|---|---|---|
  | `process_exec_echo` | 11.96 ms | **4.88 ms** | −59% |
  | `process_exec_confined` | 12.41 ms | **5.06 ms** | −59% |
  | `process_exec_large_output` | 140.88 ms | **115.88 ms** | −18% |

  Attribution is direct, not inferred: the same binary with only
  `CONFINE_POLL_MS` changed from 5 to 1 measures 4.78 ms on `process_exec_echo`,
  so the interval was the cost and the ramp recovers it. Set
  `CONFINE_POLL_RAMP = 0` to restore the flat interval.

- **Three benchmarks added, because the entire exec path had none.**
  `process_exec_echo`, `process_exec_large_output` (228,894 bytes of stdout,
  past the 64 KiB pipe buffer, which is what the round-robin drain exists for)
  and `process_exec_confined`. Before them, every benchmark in the suite was
  in-process — `sandbox_full_lifecycle` uses `Backend.NOOP` and execs nothing —
  so `confine_capture`, the drain loop, the deadline, `process_exec` and
  `oci_exec` were unmeasured. **That is why the regression above shipped through
  four releases**: 3.11.3 to 3.11.6 rewrote that code and none of them recorded
  a benchmark row, and a row would not have caught it anyway.

  `large_output` was wrong on its first attempt and reported 20 µs — faster than
  `echo`, because `_split_command` splits on whitespace only, so
  `sh -c "a | b"` became the tokens `"a`, `|`, `b` and nothing ran. A benchmark
  that runs nothing looks like a fast benchmark. It uses `seq` now, verified at
  228,894 bytes through this API.

### Note on the benchmark history

`benches/bench-history.csv` has **no row for 3.11.6, and none for 3.8.0 through
3.11.6** — the labels jump 3.7.1 → 3.11.7. CLAUDE.md requires a row per release,
so the prior-release comparison it asks for could not be made here. The 3.11.7
row is recorded (22 benchmarks); the gate figures above are a direct
before/after on this change instead, which is the comparison that was actually
available. Backfilling the gap is not attempted — those releases are already
cut and re-running them now would label today's machine with their versions.

## [3.11.6] — 2026-08-04

### Added

- **`persistent_spawn_confined_ns(command, policy, require_ns)` — namespaces on
  the persistent path.** It applied landlock and seccomp and **nothing else**:
  it takes a `SandboxPolicy`, which carries `network_enabled`, and acted on none
  of it. `config_require_namespaces` (3.11.5) is a `SandboxConfig` field and
  never reached here.

  That mattered because the persistent path is the only kavach API with a stdin
  channel, so it is what a consumer needing one must use — agnosai's cx tool
  sandbox among them, where a `.cyx` guest could open a socket despite a policy
  saying otherwise.

  Opt-in and fail-closed, the same shape 3.11.5 gave `process_exec`: the guest
  runs inside the policy's namespaces or exits `SPAWN_EXIT_NS` (123) /
  `SPAWN_EXIT_IDMAP` (118), never with a network its policy denied.
  `persistent_spawn_confined` keeps its signature and behaviour.

  Namespaces are created **after** the pipes are wired and **before** landlock,
  seccomp and `execve` — the pipes first because none of the three affect
  already-open descriptors, which is what lets a confined guest still read its
  stdin.

## [3.11.5] — 2026-08-04

### Added

- **`config_require_namespaces(config, on)` — opt-in, fail-closed namespace
  isolation without a rootfs.** 3.11.3 routed confinement on the policy, which
  made `confine_child` reachable with no rootfs; namespaces were then tied to
  the rootfs path because applying them unconditionally broke payloads on hosts
  that restrict unprivileged user namespaces (Ubuntu 24.04 does). That left a
  rootfs-less sandbox with **no network isolation**, silently.

  It is now sayable. With the flag set, the rootfs-less path requests the
  policy's namespaces and **fails closed** if the host refuses — the payload
  exits `SPAWN_EXIT_NS` (123) or `SPAWN_EXIT_IDMAP` (118) rather than running
  with a network the policy said it would not have. Off by default, so no
  existing caller changes behaviour.

- **`confine_last_stderr()` / `confine_last_stderr_len()`.**

### Fixed

- **The payload's stderr is its own stream.** Both child fds went to one pipe
  and `backend_capture_finish` then hardcoded `ExecResult.stderr` to `""` — so
  a caller was told the payload wrote nothing to stderr, which is a different
  and false claim from "kavach did not keep it". A diagnostic like
  `ls: cannot access ...` vanished entirely.

  Two pipes now, both non-blocking and **drained round-robin**: draining one to
  EOF and then the other deadlocks the moment the undrained pipe fills (64 KiB),
  because the payload blocks writing to it and so never closes the first. The
  regression test is shaped for exactly that — a small stdout and a stderr past
  the buffer — since flooding stdout instead proves nothing, the capture having
  its own cap.

### Changed

- `SandboxConfig` gains `require_ns` (size 80 → 88, appended, no existing field
  offset moves).
- `process_exec` sets `ExecResult.stderr` from the capture on both paths.

## [3.11.4] — 2026-08-04

### Security

- **`SandboxConfig.timeout_ms` is enforced on the process backend.** It was
  accepted, stored, scored, and read by `wasm_exec` alone — 14 of 15 registered
  backends dropped it. Measured on 3.11.2: a config with `timeout_ms = 1000`
  running `/bin/sleep 8` took **8001 ms** and reported `timed_out = 0`. A
  sandboxed payload that never exits hung its caller forever, and the flag said
  otherwise.

  `confine_capture` takes a deadline: the capture pipe goes non-blocking, the
  drain loop checks the clock between reads and sleeps 5 ms when idle, and on
  expiry the payload is SIGKILLed — kill first, so its pipe end closes and the
  loop is not left waiting on an EOF that is never coming — then reaped.
  `confine_last_timed_out()` reports it and `process_exec` sets
  `ExecResult.timed_out` from it.

  The idle sleep is not a nicety: polling a non-blocking pipe without one burns
  a full core for as long as the payload runs.

### Fixed

- **The process backend reports the payload's real exit code on every path.**
  The unconfined path used the stdlib's `exec_capture`, which waits on the child
  and discards the status, and `backend_capture_finish` hardcodes 0 — so
  `/bin/false` (real exit 1) and `/bin/ls` on a missing path (real exit 2) both
  came back **0**, and a failing payload was indistinguishable from a successful
  one. 3.11.3 fixed it only for policies that request confinement.

  Both paths now go through `confine_capture`, which already decoded the status
  correctly; the unconfined one passes `do_confine = 0` for a plain
  fork/exec/capture. One capture, so the two cannot drift apart again — and the
  deadline above applies to both for the same reason.

### Added

- `confine_last_timed_out()` — whether the most recent `confine_capture` killed
  its payload on the deadline.
- `kv_sleep_ms(ms)` — the drain loop's idle wait.

### Changed

- `confine_capture` takes `timeout_ms` and `do_confine`. Both are new trailing
  parameters; `process_exec` is the only in-tree caller.

## [3.11.3] — 2026-08-04

### Security

- **Neither exec path applied seccomp or landlock without a rootfs.**
  `process_exec` reached the confined capture only under `rootfs != 0`, so a
  policy carrying `seccomp_enabled = 1` ran its payload through a plain
  fork/exec with the caller's full ambient authority. The flag was stored,
  scored by `score_backend`, and never applied — a `policy_strict()` sandbox
  with no rootfs read an arbitrary host file and reported success.

  Found and measured by agnosai while porting its cx tool sandbox, whose
  [ADR-006](https://github.com/MacCracken/agnosai) makes kavach's seccomp +
  landlock the *entire* security boundary for untrusted bytecode: a `.cyx`
  calling `open("/etc/passwd")` succeeded through `persistent_spawn`.

  Routing is now on the **policy** (`policy_wants_confinement`) rather than on
  the rootfs. `_spawn_enter_rootfs(0)` already returned 0 and `_spawn_ns_flags`
  already accounted for a null rootfs, so the confined path needed no rootfs to
  work — only to be reached. A policy that asks for seccomp and cannot get a
  filter now **fails closed** instead of falling through to an unconfined exec.

- **Landlock rules could not be expressed, so landlock was applied by nothing.**
  `SandboxPolicy.landlock_rules_len` was a bare counter with no list behind it,
  and `confine_child` called `security_apply_landlock(0, 0)` — a null list with
  a zero count, which returns `Ok(0)` immediately. Both shipped presets carried
  a count of 0. The machinery underneath was complete and has handled all
  thirteen ABI v1 rights since 3.11.1; only the path from a policy to it was
  missing.

  New: `policy_landlock_add(policy, path, access)` accumulating a real rule
  list, `policy_landlock_deny_all(policy)` for a ruleset that permits nothing,
  and `policy_landlock_rules(policy)` to read it back. `confine_child` passes
  the policy's actual rules.

- **`persistent_spawn` applied no confinement and took no policy.** It is the
  only kavach API offering a stdin channel, so it is what a consumer needing one
  reaches for — and it forked and `execve`d with nothing applied.
  `persistent_spawn_confined(command, policy)` installs landlock and seccomp in
  the child, after the pipes are wired and before `execve`: landlock does not
  affect already-open descriptors, which is what lets a confined guest still
  read its stdin. `persistent_spawn` keeps its signature and behaviour for
  callers who genuinely want an unconfined child, and now says so.

### Fixed

- **Namespaces are applied on the rootfs path, and only there.** Routing
  confinement on the policy meant `confine_child` was suddenly reached without
  a rootfs — and `config_new` defaults to `policy_basic()`, whose
  `network_enabled = 0` makes `_spawn_ns_flags` request a network namespace,
  which unprivileged requires a **user** namespace to obtain. Ubuntu 24.04
  restricts unprivileged user namespaces, so on a stock CI runner the child
  died at `SPAWN_EXIT_NS` and a payload that previously ran unconfined stopped
  running at all. Caught by CI, not locally, because the developer host permits
  them.

  `confine_child` and `confine_capture` take a **`want_ns`** parameter. It is 1
  for every caller that predates 3.11.3, so their behaviour is untouched — in
  particular `sandbox_spawn`, which has a fail-closed namespace contract with a
  test asserting a payload exits 123/118 rather than running less isolated than
  its policy promised. It is 0 for exactly one caller: the rootfs-less capture
  3.11.3 added. That path previously applied **nothing**, so seccomp + landlock
  is a strict gain, and it claims no network isolation it did not get — a caller
  wanting that guarantee uses a rootfs-bearing sandbox or `sandbox_spawn`.

  A first attempt gated namespaces inside `confine_child` for every caller. That
  silently broke `sandbox_spawn`'s fail-closed contract, and the resulting
  assertion failure surfaced as a **SIGSEGV** rather than a message, because
  `spawn_exit_name` returns 0 for a non-confinement code and the test handed
  that straight to `streq`. The test now null-checks first, so an unexpected
  code fails with a sentence instead of a signal.

- `security_apply_landlock` walked `count` entries of `rules` without bounding
  by the list, so a deny-all request (a non-zero count over an empty list) would
  have indexed past the end. The walk is now bounded by both; `count == 0` still
  means "no landlock at all", which is a different request.

### Added

- `policy_wants_confinement(policy)` — whether a policy requires the child-side
  seam. The routing predicate for `process_exec`, and the answer to "will this
  sandbox actually confine anything".

## [3.11.2] — 2026-08-03

### Added — `SandboxConfig.externalization`: a sandbox can carry its own gate policy

**Reported by agnosai**, porting `sandbox/kavach_bridge`. The Rust kavach lets a
caller attach an `ExternalizationPolicy` to a config, and agnosai's Rust builds
every config with `.externalization(ExternalizationPolicy::default())`
unconditionally. The Cyrius `struct SandboxConfig` had nine fields and no such
slot, so that line had **no counterpart to port** — and the consumer's
`build_config_enables_externalization` test had nothing to assert against.

`config_externalization(c, p)` now sets it, alongside the existing
`config_rootfs` / `config_agent_id` / `config_network`.

⚠ **The default is 0, not `ext_policy_default()`, and that is deliberate for a
patch release.** Defaulting to an active policy would start scanning output for
every existing consumer that never asked for it — a behaviour change dressed as
a new capability. A fresh config behaves exactly as it did in 3.11.1.

⭐ **Carrying the policy is all this does; nothing applies it for you.** The
lifecycle does not run the gate, so a caller still passes the policy to
`gate_apply` where it wants output scanned. What the field buys is that two
sandboxes running under different trust levels stop looking identical to
anything reading their configs — which is exactly agnosai's case, where
`policy_for_trust` maps a crew's trust level to one of three policies.

`SANDBOX_CONFIG_SIZE` grows **72 → 80**. ABI-safe on the same reasoning bote
used when `dispatcher_new` grew 72 → 88 at 3.3.0: `config_new` is the only
constructor, the size is not documented to callers, and every field is read at a
fixed offset.

### Verified

**590 assertions pass, 0 fail** (was 575 at 3.11.1). Both halves
mutation-verified, and the first mutation is the one worth stating: **growing
the struct while forgetting to bump `SANDBOX_CONFIG_SIZE`** puts the new field
outside the allocation, and `test_config_externalization_defaults_off` catches
it reading garbage (`got 1, expected 0`) rather than letting it corrupt the next
heap object silently. Defaulting the field ON is caught by the same assertion.
`test_config_struct_growth_is_abi_safe` round-trips all nine pre-existing fields
after the tenth was appended.

## [3.11.1] — 2026-08-03

### Security — Landlock handled only 3 of 13 filesystem rights, so a confined process could delete any file on the host

⛔ **`security_apply_landlock` named three rights in `handled_access_fs` —
`READ_FILE`, `WRITE_FILE`, `READ_DIR` — and Landlock permits every right it is
not told to handle.** A process confined by this library, including through
`confine_child` (the path every sandboxed spawn takes), could therefore still
`unlink` any file on the system, `rmdir` any directory, `mkdir` anywhere, and
`execve` any binary. Only reading and writing *contents* were confined.

⚠ **The failure mode is the reason this sat undetected.** The obvious smoke test
— and the exact escape test a downstream ADR specifies — is "a confined process
cannot read `/etc/passwd`". That **passed**, because reading was one of the
three rights that *were* handled. The sandbox looked correct while deletion was
wide open.

**Reported by agnosai**, with a runnable probe, while planning its M7 sandbox
milestone against an ADR that makes kavach's seccomp + Landlock the *entire*
security boundary for untrusted tool code. Measured before the fix, on
kavach 3.11.0 / cyrius 6.5.6 / Linux 7.1.5 — a process confined read-only to one
scratch directory:

```
  open(/etc/passwd, O_RDONLY)   REFUSED   [READ_FILE handled]
  open(victim, O_WRONLY)        REFUSED   [WRITE_FILE handled]
  mkdir(/tmp/agnosai_ll_newdir) ALLOWED   [MAKE_DIR NOT handled]
  unlink(victim.txt)            ALLOWED   [REMOVE_FILE NOT handled]
  rmdir(victimdir)              ALLOWED   [REMOVE_DIR NOT handled]
```

…and afterwards the victim file and directory were **gone from disk**.

**The fix.** All thirteen ABI v1 rights are now declared and named in
`handled_access_fs`, plus `REFER` (ABI v2) and `TRUNCATE` (ABI v3) where the
running kernel knows them.

⭐ **The ABI query is not optional and is the subtle part.**
`landlock_create_ruleset` fails **EINVAL** if `handled_access_fs` names a right
the running ABI does not know, so naming `REFER` or `TRUNCATE` unconditionally
would convert a working sandbox into a hard error on any kernel older than 6.2.
New `security_landlock_abi_version()` queries the version
(`landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`) and
`_landlock_handled_access(abi)` masks **down** to it. An unknown newer ABI is
clamped to the known set rather than trusted.

⚠ **`EXECUTE` is granted inside read-only paths, deliberately, and this is the
one place the fix is less strict than it could be.** Before 3.11.1 exec was
permitted *everywhere* because the right was unhandled; a sandbox that
read-only-mounts `/usr` in order to run `/usr/bin/python3` is the ordinary case.
Withholding it would have turned a security fix into a breaking change for every
such consumer. Granting it only within allowed paths is strictly tighter than
3.11.0 while keeping that case working.

`FS_READ_WRITE` grants the full mutation set — create, delete, truncate, and on
ABI v2+ rename across two of the caller's own allowed directories — so a
sandboxed process keeps full control of its writable area. **Outside those paths
all of it is now denied, which is the actual fix.**

**One correction to the original report, because the narrower version is the
true one:** `O_CREAT` of a *regular file* was never a way in — it requires
`WRITE_FILE`, which was already handled, so file creation was refused even in
3.11.0. The real holes were directory creation, and deletion of both files and
directories.

### Verified

Host build green. **575 assertions pass, 0 fail** (was 540 + 12 at 3.11.0;
+33 mask assertions and a fork-based end-to-end test).

⭐ **The end-to-end test is the one that regresses**, and it is
mutation-verified against the real bug: reverting `handled_access` to the
3.11.0 three-right mask makes `test_landlock_denies_mutation_outside_allowed_path`
fail with `got 1, expected 0` (the child's unlink succeeded) **and** `the victim
file survived the confined child — got 0, expected 1`. The pure-arithmetic mask
tests cannot catch a mask that is correct but never reaches the kernel, which is
why the fork-and-confine test exists alongside them.

On a kernel without Landlock the test reports "inconclusive" rather than
passing vacuously.

## [3.11.0] — 2026-08-02

### Added — `kv_getgid` / `kv_lstat` / `kv_fork` / `kv_dup2` / `kv_execve` / `kv_setsid`

⛔ **3.10.0 DID NOT ACTUALLY UNBLOCK ITS OWN HEADLINE CONSUMER.** That release guarded the
Linux-only confinement primitives to fail closed on agnos and reported the aethersafha compositor
fixed. It was not: `cyrius build --agnos` still stopped with *"refusing to emit binary with 3
reachable undefined function(s)"* — `sys_getgid`, `sys_execve`, `sys_lstat`.

⛔ **The reason is the one thing 3.10.0 got structurally wrong, and it is worth stating plainly: an
`#ifdef` early-return does not remove the rest of the function from the build.**
`spawn_namespaces_available` opens with `#ifdef CYRIUS_TARGET_AGNOS return 0; #endif` and then
referenced `sys_getgid` twenty lines further down. The guard is a *runtime* branch — every statement
after it is still compiled, and every symbol it names must still resolve at link time. So the six
guarded functions changed what happens when the code *runs* on agnos and changed nothing about
whether it *builds* there. Only a shim, whose two arms are selected at compile time, keeps an
undefined name out of the object. 3.10.0 already knew this — it is exactly why `kv_unlink` /
`kv_rmdir` / `kv_waitpid` exist — and then guarded the remaining call sites the other way.

**The six new shims, and what each answers on agnos:**

- **`kv_getgid()` → -1, never 0.** agnos defines `sys_getuid` and has no `sys_getgid` at all: there
  is no group model in the kernel, so there is no honest number. ⚠ It answers **-1 = unknown**
  because every consumer here (the `uid_map`/`gid_map` writer, the OCI `gidMappings` field) treats
  the value as a real credential, and **0 is the id of root**. A shim that quietly reports root on a
  platform with no groups is the kind of lie that reads as a working sandbox.
- **`kv_lstat(path, statbuf)` → -1.** ⛔ Deliberately **not** emulated with agnos's `sys_stat`, even
  though one exists. The single call site (`_oci_dir_is_ours`) uses lstat precisely to refuse a path
  whose last component is a symlink — an attacker aiming the OCI state root at a directory they
  control is the case it exists to catch — and agnos's `sys_stat` **follows** links, so the
  substitution would convert a security check into its own bypass while the caller still read
  `0 = verified ours`. ⚠ It would also hand back the wrong struct: agnos's stat buffer carries no
  `st_uid`, and the caller reads the owner from `+24 >> 32`.
- **`kv_fork` / `kv_dup2` / `kv_execve` / `kv_setsid` → -1.** agnos has no fork/exec model: all four
  syscalls are absent, and process creation is the **fused** `sys_spawn_path(path, len)` #43 — load
  an ELF and run it, with no separately-addressable child in between at which stdio could be
  redirected or an image replaced. ⚠ `kv_dup2` is **not** emulated with agnos's `sys_dup`: dup picks
  the lowest free descriptor while dup2 forces a *specific* one, and every call here targets fd
  0/1/2, so a `sys_dup`-based shim would report success while the child's output went somewhere the
  parent never reads.

⭐ **The refusal is the error path that was already written, not a new one.** Every fork site in this
repo reads `var pid = kv_fork(); if (pid < 0) { ...cleanup...; return -1; }`, so -1 walks straight
into the handling the Linux path uses when `fork` itself fails. No caller needs a target check, no
sandbox reports success it did not deliver, and the `if (pid == 0)` child block becomes unreachable
by construction rather than by guard.

⚠ **`fork` / `dup2` / `setsid` were shimmed even though only `execve` was tripping the build.** The
compiler errors on undefined symbols it can prove reachable and merely *warns* on the rest; those
three sit in the same child blocks, are equally undefined, and would have errored the moment
reachability analysis, an inliner, or one new caller shifted. Leaving three of a family of four
un-shimmed leaves a build break armed for whoever touches this next — which is precisely how the
2026-08-01 compositor stop happened.

### Verified

Host **and `--agnos`** builds green. Test suites **540 + 12 pass, 0 fail**. Downstream:
**aethersafha `--agnos` now builds for the first time since 2026-07-25** (15,499,624 B, static
x86-64 ELF64 — the shape `agnos/scripts/burn/stage-tools.sh` requires), with its own 20 suites green
on the host.

## [3.10.0] - 2026-08-02

### Added — `kv_unlink` / `kv_rmdir` / `kv_waitpid`: portable shims for the syscalls whose SHAPE differs by target

⛔ **kavach did not build `--agnos` at all, and that broke every consumer, not just the backends.**
`cyrius build` auto-prepends every `[deps.*]` module into the compilation unit, so a project
declaring `[deps.kavach]` and building `--agnos` failed even if it only ever touched `sandbox_*`.
That is how it surfaced: it broke the aethersafha compositor, which never sandboxes anything.

The syscall wrappers genuinely differ by target: Linux `sys_unlink(path)` / `sys_rmdir(path)` take
one argument, agnos takes `(path, pathlen)`. 25 call sites across 8 files used the Linux form with
no guard. Cyrius used to **warn** on an arity mismatch and compile anyway; **6.5.1 made it a hard
error**, which turned latent wrongness into a build stop — the correct direction.

⚠ **`kv_waitpid` is a MODEL adapter, not an arity adapter, and conflating the two would be silently
wrong.** Linux writes a packed wait-STATUS word (low 7 bits signal, bits 8-15 exit code). agnos
`sys_waitpid(pid)` takes one argument and returns the **exit code directly** — cyrius's own
`syscalls_x86_64_agnos.cyr` says so where it defines the agnos `W*` decoders. Every caller in this
repo decodes `(status >> 8) & 255`, so handing them a bare code would put it in the **signal**
field: a child exiting 11 would read as *killed by SIGSEGV*, and a clean exit 0 as *killed by signal
0*. The agnos arm synthesises the packed word.

### Changed — the Linux-only confinement primitives now FAIL CLOSED on agnos instead of failing to compile

Guarded: `_spawn_enter_rootfs`, `confine_child`, `spawn_namespaces_available`,
`spawn_seccomp_available`, `confine_capture`, `_oci_run`.

⛔ **Not one of them returns success on agnos, and that is the whole point.** agnos has no mount
namespaces, no `chroot`, no `prctl`, no cgroups, no landlock, no seccomp — `SYS_CHDIR` and
`SYS_PRCTL` are not even in its syscall enum. A guard that returned 0 would report *"the payload is
confined"* on a platform where not one primitive ran: a sandbox that is silently not a sandbox,
which is the worst failure mode this file could have. agnos sandboxing goes through
`backend_sy_agnos`, not here.

### Known — `--agnos` is CLOSER but still does not build, and the remainder needs a decision, not another sweep pass

Three reachable undefined symbols remain: `sys_fork` (`src/persistent.cyr:69`, `src/spawn.cyr:139`),
`sys_dup2` (`_spawn_redirect_stdio` and the fork children), and `json_v_parse_str` — which is **not
kavach's**, it is a bayan symbol.

⭐ **The regression has a date, and it reframes the work.** `src/confine.cyr` is new in **3.9.1
(2026-07-25)**, and aethersafha's last working `--agnos` binary is dated 2026-07-25 11:24. agnos did
not newly LOSE anything — `sys_fork` was always absent there. What 3.9.1 changed is that the fork
path became **REACHABLE** from the compilation unit, and cyrius only refuses to emit on *reachable*
undefined functions. So the remaining fix is guarding entry points, not porting a process model.

⛔ **Do not reach for `--allow-undef`.** It emits a binary containing undefined functions, which is
exactly the class of silent wrongness this ecosystem pays for in hardware burns.

Full analysis, including the consumer-side pin failure that let this land unnoticed:
`docs/development/issues/2026-08-01-linux-only-backends-break-every-agnos-consumer.md`.

### Changed — cyrius pin 6.4.69 -> 6.5.5; sigil 3.12.2, ai-hwaccel 2.3.16

### Verification

Host build green; **554 tests pass** (540 + 12 + 2), unchanged from before these edits.
⚠ The `--agnos` build is still red by design of what remains — see Known above.


## [3.9.3] — 2026-07-26

### Fixed — the OCI scratch directory and files were open to a local symlink attack
Found by adversarial review of the 3.9.2 changes above, which introduced the scratch files.

`_oci_state_root` built a fully predictable path — `/tmp/kavach-runc-<uid>` — called `sys_mkdir`
and **discarded the result** ("EEXIST is fine"), then trusted whatever was there. On a shared host
another user can create that directory (or symlink it) before the victim's first OCI exec and
thereafter own runc's entire `--root` state plus both new scratch files. `EEXIST` says nothing
about what is actually at the path.

It is now validated: a real **directory** (`lstat`, so a symlink reports `S_IFLNK` rather than its
target's type — `stat` would happily accept a link to a valid 0700 dir), **owned by us**, with **no
group or other permission bits**. Any failure returns 0 and every caller refuses rather than
proceeding into someone else's directory; `oci_exec` reports why.

Two more holes in the same area:
- **The scratch files were opened `O_APPEND` and followed symlinks.** `SPAWN_LOG_FLAGS` is
  `O_WRONLY|O_CREAT|O_APPEND`, so a leftover file made a run's stderr the *concatenation* of the
  previous run's and this one's, and a planted symlink redirected the write. Now
  `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`.
- **`_oci_take_file` read with no `O_NOFOLLOW`**, so winning the race on that predictable path
  turned the read into an arbitrary-file read whose contents became the container's reported
  stderr. Now `O_RDONLY|O_NOFOLLOW`.

**`O_EXCL` alone would have made things worse**, which is worth recording: it makes the child's
open *fail* on a leftover, so stderr goes to the inherited fd 2 and the read-back returns purely
the stale contents. The parent now unlinks both paths before forking — that also removes a planted
symlink (unlink removes the link, not its target), and the state-root validation is what makes the
unlink safe, since nobody else can be racing inside a 0700 directory we own. **532 → 540
assertions.**

## [3.9.2] — 2026-07-26

### Fixed — the OCI backend never reported the container's exit code, so every run looked like success
`oci_exec` reported **`exit_code = 0` for every container that ran**, whatever the payload actually
did. A container that exited 7, died on a signal, or never started at all was indistinguishable
from one that succeeded.

This is the **same defect 3.9.1 fixed for the PROCESS backend** — that release added
`ExecResult_set_exit_code(rr, confine_last_exit())` to `process_exec` and its entry below records
"a failed `execve` no longer reports exit 0". The fix reached one backend of two, and the one it
missed is the backend that gets *selected* whenever `runc` or `crun` is installed, i.e. on most
real hosts.

Three links produced it, all in `src/backend_oci.cyr`:

1. `_oci_run` called the stdlib's `exec_capture`, which returns a **byte count**. runc's wait status
   was never retrieved and is not recoverable from that return value.
2. `oci_exec` passed that byte count straight to `backend_capture_finish`.
3. `backend_capture_finish` sets `exit_code = 0` on every `n >= 0` path.

So the reported exit code was a property of *whether the capture read bytes*, not of the container.

`_oci_run` now forks, execs, and decodes `waitpid` itself, recording the result in
`oci_last_exit()` — `128 + signal` for a signalled child, matching `confine_capture`'s convention
so an exit code means the same thing on both backends. `oci_exec` applies it on the success path
only; when the capture itself failed, `backend_capture_finish`'s own `(1, fail_msg)` pair is still
the truth.

**stderr is now captured too**, which is the other half of the same defect. `exec_capture` `dup2`s
`/dev/null` onto the child's fd 2, so runc's own diagnostics were discarded — `_oci_state_root`'s
comment already records being bitten by exactly that ("mkdir /run/runc: permission denied" going to
a discarded stderr, so "the whole container silently produced nothing and reported success"). That
instance was worked around by passing `--root`; the general case needed the message.

It also closes a quieter hole: because stderr went to `/dev/null`, **anything a container wrote to
stderr bypassed the externalization gate entirely.** A secret echoed to stderr was never scanned.
It is now.

**stdout comes back over a pipe, stderr into a temp file, and the asymmetry is deliberate.**
Draining two pipes from one thread deadlocks the moment either fills: a child writing 64 KiB to
stderr before its first stdout byte blocks forever against a parent reading stdout. A regular file
never blocks its writer, so this needs no concurrent drain, no `poll`/`epoll`, and no
arch-conditional event-struct layout — `epoll_event` is packed differently on x86_64 and aarch64
and the AGNOS wrappers take a different arity again. `test_oci_run_large_stderr_does_not_deadlock`
pushes ~82 KiB of stderr ahead of stdout; it hangs rather than fails if this regresses, which is
the honest signal.

### Fixed — runc's own diagnostics no longer reach the externalization gate
Two further defects surfaced while verifying the above, both instances of one mistake: **kavach was
letting its own secret scanner censor its own error messages.**

`code_scan` rates a runtime diagnostic such as
`runc run failed: ... exec: "/app/x": stat /app/x: no such file or directory` a **HIGH** finding.
The gate turns HIGH into QUARANTINE and `sandbox_exec` turns QUARANTINE into a hard failure, so
every runtime error presented as `externalization blocked: quarantined` — the scanner meant to
police the payload suppressing precisely the message needed to diagnose the failure.

Two changes, because it arrived by two routes:

- **`runc --log <file>`** now sends runc's structured log to its own file rather than onto the
  container's stderr. A non-empty log means the RUNTIME failed and the payload never ran, which is
  reported as a backend error carrying runc's message. This also resolves what would otherwise be
  an unfixable ambiguity: `runc run` exits with the CONTAINER's status on success but its own
  non-zero status on its own failure, so the exit code alone cannot say which happened — the log
  file can. The container's stderr, which *does* belong to the payload, is still gated.
- **`sandbox_exec` no longer gates a diagnostic result at all.** `backend_error_result` and
  `backend_guard_result` now mark themselves via `backend_result_is_diagnostic()`, which
  `backend_capture_finish` clears. The gate's contract is "scan what the payload is about to
  externalize"; a diagnostic is kavach explaining why there was no payload. The result still flows
  back with its non-zero exit code and its reason attached, which is what callers had before this
  path started producing messages long enough to trip the scanner.

Net effect for a consumer: `stiva run <image> /nope` used to print `exit_code=0`. It now reports
exit 1 with `stat /nope: no such file or directory`.

**Residual ambiguity, stated rather than papered over:** for a container that genuinely ran, a
non-zero exit code is the payload's. runc's own failures are separated by the log file, not by the
code — a runtime whose log stays empty while it fails would still be attributed to the payload.

Consumer impact (stiva, whose `exec_container` reads `ExecResult_exit_code` verbatim): `stiva wait`
always yielded 0, `state.json`'s `exit_status` was wrong and stayed wrong across restarts, and
`on-failure` restart policies could never observe a failure. Found while verifying stiva's
`stiva build`, where `stiva run <image> /definitely-not-here` reported exit 0.

Filed as `docs/development/issues/2026-07-26-oci-backend-never-reports-the-container-exit-code.md`.
**494 → 532 assertions.**

## [3.9.1] — 2026-07-25

### Fixed — a sandbox could not say WHICH filesystem to run in, so every payload ran on the host
`SandboxConfig` had no rootfs field. A container runtime consuming this API could unpack an image,
materialize a rootfs, and hand kavach a command — and kavach would `execve` it **on the host
filesystem**. A payload that exists only in the image simply did not run; one that happens to exist
on the host (`/bin/sh`, `/bin/true`) ran the HOST copy. Reported by stiva, where
`stiva run <image> /bin/ticker` exited 0 having executed nothing.

- **`config_rootfs(cfg, path)`** — `SandboxConfig.rootfs`, appended at offset 64 so no existing
  field offset moves. 0 keeps the previous behaviour.
- **`src/confine.cyr`** (new) — the child-side confinement sequence, shared by every backend that
  forks. Extracted from `spawn.cyr` because `backend_process.cyr` is included *before* it, and
  without the split only DETACHED containers would have entered their rootfs — a stranger bug than
  the one being fixed.
- Both paths now enter the rootfs: `sandbox_spawn`'s child, and a new `confine_capture` for the
  blocking path (the stdlib's `exec_capture` forks and execs on the host with no child-side seam).

Entry is `unshare(CLONE_NEWUSER|CLONE_NEWNS)` → uid/gid map → `mount(/, MS_REC|MS_PRIVATE)` →
`chroot` → `chdir("/")`. Ordering is load-bearing: rootfs entry precedes **landlock** (whose path
rules resolve against the current root) and **seccomp** (which denies `mount`/`chroot` to the
payload — correctly, but it would also deny this).

Uses `chroot(2)`, not `pivot_root(2)`. chroot is escapable by a process holding CAP_SYS_CHROOT
*and* a directory fd outside the new root — which is why inherited descriptors are closed first and
why the payload is left with no capability to re-chroot. **pivot_root is the stronger primitive and
is the next increment**; it wants the rootfs to be a mount point of its own, which is a behaviour
change rather than a silent upgrade.

Unprivileged callers get the mount namespace via a user namespace, the same pairing 3.9.0 added
for the network namespace. Without the uid/gid map every file reads as owned by `nobody`, so
anything expecting uid 0 fails in a way that looks like a corrupt image.

### Fixed — the OCI backend ran every container in an empty throwaway rootfs
`oci_prepare_bundle` created a fresh EMPTY directory under `/tmp` and pointed `config.json` at it
(`"root":{"path":"rootfs"}`), ignoring the sandbox entirely. On any host with `runc`/`crun`
installed — where `backend_is_available(OCI)` selects this backend over PROCESS — a container ran
with no filesystem at all. Four defects had to fall for a payload to actually run, each hidden
behind the last:

1. **`root.path` now points at the sandbox's rootfs** (absolute; runc accepts that, so no bind
   mount), and the throwaway directory is only staged when no rootfs is configured.
2. **A minimal `mounts` list.** Without `/proc` runc panics inside its own init ("at least one
   candidate /proc/thread-self path should work"); without a `/dev` tmpfs it fails setting up the
   standard `/dev` symlinks. An image rootfs supplies neither. The previous spec emitted no mounts
   at all, survivable only because it also pointed at an empty rootfs and never got that far.
3. **Rootless support.** An unprivileged runc refuses outright — *"rootless container requires
   user namespaces"* — unless the spec declares a user namespace **and** uid/gid mappings. Emitted
   now when `getuid() != 0`.
4. **`process.args` is real argv, not `/bin/sh -c <string>`**, when the sandbox names a rootfs.
   The shell wrapper made every container depend on the IMAGE shipping `/bin/sh`, so a distroless
   or scratch image — or a single static binary — could not run. `_split_command` moved to
   `util.cyr` so the spec generator and the process backend share one splitter.

Plus: **`runc` is invoked with an explicit `--root`**. The child is exec'd with an empty
environment (deliberate — kavach does not leak the caller's env into a sandbox), and an
unprivileged runc with no `XDG_RUNTIME_DIR` defaults its state root to `/run/runc` and dies with
`mkdir /run/runc: permission denied`. That went to stderr, which the capture sends to `/dev/null`,
so the container produced nothing and reported success.

### Added — confinement failures are diagnosable, and the tests no longer depend on the host
`spawn_exit_name(code)` turns a child's confinement exit code into a sentence. "The container
exited 123" tells a caller nothing; *"cannot create namespaces (unprivileged user namespaces may
be disabled on this host)"* tells them exactly what their kernel is refusing.
`spawn_namespaces_available(flags)` probes, in a forked child, whether the host will actually grant
the namespaces a policy implies — `unshare(2)` mutates the caller, so there is no way to ask
without doing it. It exercises the id-mapping write too, not just the namespace creation: those are
different privileges, and a runner already inside a restricted user namespace grants the first and
refuses the second, so probing only the first certifies a spawn that still dies.

Creating a namespace and mapping ids into it accordingly have **separate exit codes**
(`SPAWN_EXIT_NS` 123 / `SPAWN_EXIT_IDMAP` 118). Sharing one made the two indistinguishable —
which is the exact opacity the per-step codes exist to remove, and it cost a second CI round to
find.

Both exist because the spawn tests were **host-dependent and failed in CI while passing locally**.
They used the default policy, whose zero-filled `network_enabled = 0` reads as "isolate the
network" — which unprivileged Linux grants only inside a USER namespace, and CI runners commonly
deny those. Nine tests died with child exit 123 and no explanation.

The tests now request no namespace where the namespace is not what is under test (spawn/wait/kill/
log mechanics), and a separate environment-aware test asserts the **fail-closed refusal** when the
host denies them — rather than skipping and pretending the path is covered. Verified by stubbing
`security_create_namespace` to fail: the old tests reproduce all nine CI failures exactly, the new
ones pass.

`spawn_seccomp_available()` is the same probe for the seccomp step, added after an audit showed the
identical trap one confinement step further along: `_spawn_running_sandbox` overrode only
`network_enabled`, while `policy_basic()` also sets `seccomp_enabled = 1`, so every spawn child
still loaded a filter. On a host that refuses seccomp that is 11 failures with an opaque exit 125.

The suite is now verified against four simulated hosts — all capabilities, namespaces denied,
uid_map denied, seccomp denied — by stubbing each primitive to fail and rerunning. All four green.

### Fixed — harness include sets
`tests/kavach.bcyr` (and `tests/kavach.tcyr`) include `backend_process.cyr`, which now calls into
`confine.cyr` and `security.cyr`; neither was in their include list, so both failed to compile
with undefined `confine_capture` / `security_create_exec_seccomp_filter`. A `.tcyr`/`.bcyr` file
carries its own include set rather than inheriting `src/lib.cyr`'s, so any module a backend starts
depending on has to be added to every harness that includes that backend.

### Fixed — a failed `execve` was swallowed into exit 0
The blocking capture path reported success for a command that never ran, which is a large part of
why the missing-rootfs bug stayed invisible. `confine_capture` records the child's real status and
`process_exec` surfaces it, so a missing binary now reports **127**.

## [3.9.0] — 2026-07-25

### Security — seccomp filters were never actually applied
`security_bpf_write_insn` built each BPF instruction through a typed
`bpf_insn` struct local (`var insn: bpf_insn = buf + offset; insn.code = …`).
Under this toolchain that compiled to a **no-op**: every field write was
dropped. `security_create_basic_seccomp_filter` therefore returned 184
**zero** bytes, and `security_load_seccomp` failed with `EINVAL` on every call
it has ever received — so **no consumer of this library has ever had a seccomp
filter installed**, while the API reported a policy that requested one.

Nothing failed loudly. The function returned 0, the filter had the right
length, the struct had the right shape, and the only observable symptom was a
`Result` error at load time that no caller was checking closely. Found while
building `sandbox_spawn`, when a child that should have exec'd kept dying at
the confinement step.

Fixed by writing the instruction bytes explicitly. The regression test asserts
the **produced bytes** against the kernel's `struct sock_filter` layout, and a
second test loads a filter in a forked child and confirms the kernel accepts it
and that `execve` still runs — because "the call returned 0" is exactly the
check that passed for the entire time this was broken.

### Added — `sandbox_spawn`: policy-threaded detached spawn
`sandbox_exec` runs to completion and captures output; `persistent_spawn` keeps
a guest on pipes but takes no `Sandbox`, so it threads **no** policy — no
cgroup, no namespaces, no landlock, no seccomp. Neither serves a daemon
container. The named consumer is stiva's `run -d`, which has been blocked on
this symbol existing.

- `sandbox_spawn(sandbox, command, log_path)` → `SpawnedProcess*`
- `spawned_pid` / `_alive` / `_exit_code` / `_try_wait` / `_wait` / `_kill`
- `spawned_terminate(sp, grace_ms)` — SIGTERM, grace, then SIGKILL and reap;
  the escalation a container `stop` needs, where getting it wrong means either
  lost data or leaked processes.

**The policy contract is all-or-nothing.** A detached spawn that quietly drops
half the policy is worse than none, because the caller cannot tell. Every
confinement step either applies or the child `_exit`s with a **distinct code**
(120 stdio · 121 cgroup · 122 no_new_privs · 123 namespaces · 124 landlock ·
125 seccomp) rather than falling through to `execve` unconfined — so a dead
container says *which* primitive was unavailable.

Child ordering, which is security-relevant: `setsid` (or a Ctrl-C in the
launching shell kills the "detached" job) → stdio redirect → close inherited
fds (the CVE-2024-21626 class) → cgroup join → `NO_NEW_PRIVS` → namespaces →
landlock → **seccomp last**, since it would otherwise filter the confinement
steps above it.

### Added — `security_create_exec_seccomp_filter`
A seccomp profile that can be installed **before** `execve`.
`security_create_basic_seccomp_filter`'s 20-syscall allowlist does not include
`execve`, so loading it on any spawn path kills the child on the very syscall
that starts it. The new profile is a **deny-list (default allow)** covering the
~20 syscalls that appear in container-escape chains — `mount`, `pivot_root`,
`setns`, `unshare`, `ptrace`, `process_vm_readv/writev`, module loading,
`kexec_load`, `bpf`, `perf_event_open`, `userfaultfd` and friends.

That is explicitly weaker than a default-deny allowlist, and the comment says
so: a usable default-deny profile needs `execve` plus the whole dynamic-loader
surface — in practice the ~300-entry OCI default list, which is a policy
artifact rather than something this function should invent.

### Fixed — unprivileged network isolation was unobtainable
`_spawn_ns_flags` pairs `NS_USER` with `NS_NETWORK` when not running as root.
`unshare(CLONE_NEWNET)` alone is `EPERM` for an unprivileged process; a network
namespace is only obtainable as part of a new **user** namespace, which is how
rootless containers get one.

## [3.8.3] — 2026-07-22

**samay + ai-hwaccel are now `optional` — consumers stop paying for a bridge kavach
does not ship.** 3.8.0 added `[deps.samay]` (which pulls `[deps.ai-hwaccel]`) as
always-on dependencies. cyrius auto-includes every **active** `[deps.*]` module into
every compilation unit, so every downstream consumer linked ~279 KB of scheduler and
accelerator symbols — for a bridge that is deliberately excluded from `[lib].modules`:
`src/samay_bridge.cyr` is test-only, and `grep samay dist/kavach.cyr` returns nothing.

That cost was not theoretical. In stiva it pushed `tests/stiva.tcyr` past cycc's
identifier cap — `identifier buffer full (261893/262144)`, a hard compile error — and
dragged in ai-hwaccel's `backend_name`, which collided with kavach's own (fixed in
3.8.2 by renaming ours to `os_backend_name`).

- Changed: `[deps.samay]` and `[deps.ai-hwaccel]` are `optional = true`, activated by a
  new default-on `scheduler` feature (`[features] default = ["scheduler"]`). kavach's own
  build and tests are unaffected — `tests/samay_integration.tcyr` still compiles and runs.
  **Consumers are no longer given either bundle**: transitive `[features]` tables are not
  parsed, so an optional dep stays inactive downstream — no clone, no module copy, no
  auto-include. A consumer that genuinely wants samay now declares it directly and on its
  own terms. Same lever libro uses for `sigil-tpm` and mehman for `kavach`.
- No source change; `dist/kavach.cyr` is unchanged apart from its version header.
- Full suite (436 assertions) green.

## [3.8.2] — 2026-07-22

**`backend_name` → `os_backend_name` — symbol-hygiene fix for a silent
last-def-wins collision.** Since 3.8.0 pulled `[deps.samay]`, consumers also
receive samay's transitive `[deps.ai-hwaccel]`, which defines its **own**
`backend_name(b)` over an unrelated enum (`BACKEND_CUDA`..`BACKEND_WINDOWS`,
17 hardware-detection backends). Both enums start at `0`, cycc resolves
duplicate fns last-definition-wins, and ai-hwaccel sorts after kavach — so in
any consumer pulling both, kavach's OS-backend namer was silently replaced by
the hardware one: `backend_name(Backend.OCI)` returned `"intel-npu"`, and
`backend_name(Backend.PROCESS)` returned `"cuda"`. Reproduced end-to-end in
stiva, whose `stiva info` logged `computing security strength score: intel-npu`
instead of `oci`.

The collision also corrupted kavach's **own** error paths — `lifecycle.cyr:165`
and `backend_dispatch.cyr:48` both pass the result to
`kavach_err_print(KAVACH_ERR_BACKEND_UNAVAILABLE, …)` — so a consumer-side
workaround was not possible; the rename had to land here.

`os_` marks this as the OS/isolation-backend namer and leaves the bare
`backend_name` to ai-hwaccel. Same class and resolution as samay's 1.0.1
`uuid_v4` → `samay_uuid_v4` fix, and shipped the same way, as a patch.

**Breaking for direct callers** (one line each): `stiva/src/runtime.cyr:841,955`
and `mehman/src/sandbox.cyr:88`. `backend_parse`, `backend_is_available`, and
`score_backend` are unchanged.

- Changed: `src/backend.cyr:26` `backend_name` → `os_backend_name`; internal
  callers updated at `src/lifecycle.cyr:165`, `src/backend_dispatch.cyr:48`,
  `src/main.cyr:66`. `dist/kavach.cyr` regenerated.
- Note: kavach's 3.8.0 claim "No symbol collisions with kavach's 442-fn surface
  (verified)" was true of kavach vs samay, but did not cover the **transitive**
  closure a consumer actually links. `backend_name` and `path_exists` both
  collide with ai-hwaccel; `path_exists` is benign (identical 1/0 semantics).
- Full suite (436 assertions) green.

## [3.8.1] — 2026-07-21

**samay dep `1.0.0` → `1.0.1`.** Picks up samay's symbol-hygiene fix (its `uuid_v4` was
renamed to `samay_uuid_v4` to avoid a last-def-wins collision with libro's incompatible
`uuid_v4(buf)`). No effect on kavach's `samay_bridge` surface — the rename is internal to
samay's task construction. Full suite (436 assertions) green against the updated dist.

## [3.8.0] — 2026-07-21

**samay integration — size sandboxes from scheduler placements.** kavach now
consumes samay (`[deps.samay]`, `dist/samay.cyr`), realising the AGNOS split
"samay decides placement, kavach executes": a task's samay `ResourceReq`
(cpu_cores / memory_mb / network) maps onto the sandbox's `SandboxPolicy`
cgroup limits, layered on the hardened strict baseline.

### Added

- `src/samay_bridge.cyr` — `sandbox_policy_from_samay_req(req)` /
  `sandbox_policy_from_samay_task(task)`: map a samay `ResourceReq` →
  `SandboxPolicy` (f64 cpu_cores → cpu_limit_tenths with a 1-tenth floor,
  memory_mb → memory_limit_mb, network → the network namespace gate). The
  module is **excluded from `[lib].modules`**, so kavach's own dist bundle
  does not force samay + its transitive deps (ai-hwaccel/bayan/math) on
  downstream consumers of kavach.
- `tests/samay_integration.tcyr` — 12 assertions building against the vendored
  samay dist (real `resource_req_new` / `scheduled_task_new`), covering the
  resource mapping, fractional-cpu rounding, the cpu floor, and the task path.

### Changed

- **Cyrius pin `6.4.62` → `6.4.69`** — samay's `#derive(Serialize)` f64 codec
  requires it (6.4.69 Grisu2). Full suite verified green (**436 assertions**).
- `[deps]`: added `math`, `sakshi`, `atomic` (samay's stdlib closure) and the
  first-party deps `[deps.samay]` (0.7.0) + `[deps.ai-hwaccel]` (2.3.15). No
  symbol collisions with kavach's 442-fn surface (verified).

## [3.7.1] — 2026-07-13

Toolchain + dependency refresh. Pin cyrius `6.3.40` → `6.4.62` and sigil
`3.9.8` → `3.11.1`, both to the current ecosystem. **No source or API change**:
the `dist/kavach.cyr` consumable surface is byte-identical apart from the
version-header restamp, so downstream consumers (mehman) are unaffected.
Build + the full **422-assertion** suite verified green under cc `6.4.62`.

### Changed

- **Cyrius pin `6.3.40` → `6.4.62`.** Clean pin move — all 33 kavach-declared
  `[deps].stdlib` modules exist unchanged in the 6.4.62 snapshot (no rename /
  retirement this move, unlike the 6.1 → 6.2 `json`→`bayan` / `bigint`-drop
  reshuffle). Re-vendored via `rm -f lib/*.cyr cyrius.lock && cyrius deps`
  (65 deps locked, 1 commit-pinned = sakshi transitively via sigil);
  `cyrius deps --verify` green (65 verified, 0 failed).
- **sigil `3.9.8` → `3.11.1`** (latest). Consumed as the committed
  `dist/sigil.cyr` bundle. The benign `sys_error`/`sys_util` symbol overlap
  (`duplicate fn 'err_*' / 'agnosys_*' / 'syserr_*'`, `last definition wins`)
  is unchanged from 3.9.8 — documented in [ADR-006](docs/adr/006-library-surface-and-bundle-generation.md)
  §4 and the README integration caveats. `thread_local` stays declared in
  `[deps]` (opt-in module preceding sigil in the auto-include order; its
  absence SIGILLs at first crypto use).
- Validated the pin move with the CLAUDE.md pipeline: `deps → build → lint
  (0 warnings) → vet (42 deps, 0 untrusted, 0 missing) → test (422/422) →
  bench (22 recorded)`.

### Performance

- 22 benchmarks recorded for 3.7.1 in `benches/bench-history.csv`. The prior
  recorded baseline is **3.4.2** (cc 6.2.11) — releases 3.5.0–3.7.0 shipped
  without a bench row (a process gap, now re-established). Source is unchanged
  from 3.7.0 (the 422 assertions are identical), so the deltas below are
  toolchain/dependency-driven, not algorithmic. CPU-bound micro-ops improved
  substantially under the newer toolchain:
  `config_builder_full` 268 → 158 ns (**−41%**),
  `policy_strict_create` 140 → 87 ns (**−38%**),
  `http_path_extract` 154 → 99 ns (**−36%**),
  `cgroup_wrap_argv` 738 → 478 ns (**−35%**),
  `http_allowlist_hit` 82 → 63 ns (**−23%**),
  `score_backend_process_strict` 37 → 33 ns (**−11%**). The syscall/IO-bound
  benches (`health_check_noop`, `secrets_redact`, `sandbox_full_lifecycle`)
  move within their usual ±10–20% run-to-run noise (µs/ms-scale).

### Docs

- **`agnosys (agnodrm)` naming.** The internalized Linux security backends are
  now written as `agnosys (agnodrm)` at their identity / dependency sites
  (`cyrius.cyml` `[lib]` + `[deps]` comments, `src/main.cyr`, `src/lib.cyr`) —
  their post-decomposition home is agnodrm, not agnosys. The `agnosys →
  agnodrm` arrow (naming the split itself) and the historical v3.5.0 release
  notes are left unchanged.
- Swept stale toolchain/dependency version references (last refreshed at
  v3.4.2) across `README.md`, `docs/architecture/overview.md`,
  `docs/guides/getting-started.md`, `docs/development/roadmap.md`,
  `docs/doc-health.md`, `CLAUDE.md`, and the `cyrius.cyml` comment blocks —
  many still read cc `6.2.11` / sigil `3.7.14` / agnosys `1.4.3` (an external
  dep dropped at v3.5.0) and now carry cc `6.4.62` / sigil `3.11.1`.

## [3.7.0] — 2026-07-03

### Added
- **Persistent guest execution** (`src/persistent.cyr`) — a sandboxed guest that
  stays alive with **live stdin/stdout pipes**, so a host can stream input to a
  running guest and read its output over time (the execution primitive the
  swallow stage's protocol shim delivers events over). API: `persistent_spawn`
  (fork + dup2 + execve with two pipes, after the same `is_safe_argument` +
  `check_command` runtime-guard checks the one-shot path enforces),
  `persistent_send` / `persistent_read` / `persistent_terminate` (SIGKILL +
  `waitpid` reap) + `persistent_pid` / `persistent_alive`. Verified end-to-end
  with a `/bin/cat` round-trip (send bytes → read the echo back); **422-assertion
  suite green**.
- **Security note**: the persistent path applies the pre-exec command-safety
  checks but **not** the externalization gate (which scans a full captured buffer
  — meaningless for an open-ended stream), so persistent-guest stdout is raw. It
  is for trusted-shape guests behind the consumer's capability contract. SIGPIPE
  on writing to a self-exited guest is a documented limitation (send guards on the
  alive flag).

## [3.6.1] — 2026-07-03

### Changed
- Toolchain pin `6.3.15` → `6.3.40`, catching kavach up to the current ecosystem
  (aethersafha / mehman are on 6.3.40). Purely a maintenance bump: no source or
  API change — build + the full **413-assertion** suite verified green under
  6.3.40, and the `dist/kavach.cyr` consumable surface is unchanged, so downstream
  consumers (mehman) are unaffected.

## [3.6.0] — 2026-07-02

Kavach becomes **consumable as a Cyrius source-level library**. Downstream
first-party projects — first up, **mehman**'s M1 sandbox host
(`mehman_sandbox_run_guest`) — can now depend on kavach the same way the
tree consumes sigil/patra/bhumi: a single committed `dist/kavach.cyr`
bundle declared with `[deps.kavach] modules = ["dist/kavach.cyr"]`, which
`cyrius deps` materializes into the consumer's `lib/kavach.cyr`. Purely
additive: no runtime code path changed, so the 413-assertion suite and the
benchmark surface are unchanged by construction (this release ships no new
benchmarkable code).

### Added

- **`[lib]` profile + `src/lib.cyr` aggregation header.** `src/lib.cyr` is
  the public library entry point — the domain `src/*.cyr` modules in
  dependency order (mirroring `src/main.cyr`'s include block) **without**
  the program surface (`main()`, the end-to-end demo, the top-level
  `syscall(SYS_EXIT)`). `[lib].modules` in `cyrius.cyml` lists those 41
  modules in the same order and is the single source of truth `cyrius
  distlib` reads. `src/main.cyr` stays the in-tree smoke/demo entry and is
  deliberately excluded from `[lib]` (bundling it would inline a `main()`
  and duplicate every module body into consumers — the lesson
  bhumi/agnosys already recorded).
- **Committed `dist/kavach.cyr` single-file bundle** (41 modules) +
  **`dist/kavach.deps` sidecar**, generated by **`cyrius distlib`** — the
  same standard first-party dist flow sigil/patra/bhumi use. distlib
  computes the sidecar by symbol analysis, recording only the **10** stdlib
  leaves the bundle's unresolved symbols actually need (`string, fmt,
  alloc, vec, tagged, syscalls, hashmap, str, net, process`); the
  consumer's `cyrius deps` supplies them, and each transitive dep (sigil,
  sandhi, sakshi) carries its own sidecar, so kavach's lists only kavach's
  direct leaves. The transitive sigil dep resolves from this repo's
  `[deps.sigil]`.
- **CI freshness gate** (`.github/workflows/ci.yml`, "Verify dist bundle
  fresh"): regenerates the bundle with `cyrius distlib` and fails if the
  committed `dist/` differs — the same gate sigil/bhumi use.
  `scripts/version-bump.sh` also re-runs distlib so a bump restamps the
  bundle header. See
  [ADR-006](docs/adr/006-library-surface-and-bundle-generation.md).

### Notes

- **Consumer stdlib contract.** `cyrius distlib` records only kavach's 10
  **direct** stdlib leaves in `dist/kavach.deps`; the bundle also pulls
  sigil (crypto: `ct`/`keccak`/`thread`/`thread_local`) and the
  credential-HTTP proxy (`sandhi` → `tls`, `bayan`). Per the Cyrius model
  (distlib prints *"stdlib is supplied by the consumer's `[deps]` stdlib
  list"*), the **consumer declares stdlib** — a consumer with only a
  minimal `[deps].stdlib` fails to *link* (undefined `thread_local_*` /
  `sandhi_server_*` / `TLS_BACKEND_LIBSSL`). A consumer must mirror
  kavach's transitive stdlib (same as kavach declares sigil's opt-in
  modules); the README "Consume kavach as a library" section lists the
  exact set.
- **Verified end-to-end**: a consumer declaring `[deps.kavach]` **and**
  kavach's transitive stdlib resolved via `cyrius deps`, compiled, linked,
  and **ran** the full M1 flow — `kavach_init` → `config_new` →
  `config_backend(PROCESS)` → `sandbox_create` →
  `sandbox_transition(RUNNING)` → `sandbox_exec` → `resolve_best_backend`
  → `sandbox_destroy` — to a clean exit 0. The sigil-backed HMAC audit
  path (`hmac_sha256` / `sha256_global_init`) linked and executed.
- **Known integration clashes** (documented in README + ADR-006 §4):
  - *Benign* — `duplicate fn 'err_*' / 'agnosys_*' / 'syserr_*'` (`last
    definition wins`), the kavach⇄sigil `sys_error`/`sys_util` overlap that
    kavach's own build already emits.
  - *Resolved* — the former `ERR_UNKNOWN` value collision is fixed at the
    source. sakshi (via sigil) mints a generic `ERR_UNKNOWN = 1`; kavach's
    `SysErrorKind` members are now namespaced `KAVACH_ERR_*`
    (`KAVACH_ERR_UNKNOWN = 7`, `KAVACH_ERR_SYSCALL_FAILED = 1`, …), so they
    can no longer collide with any dep's generic `ERR_*` under
    last-def-wins. The rename is confined to `src/sys_error.cyr` (the enum,
    the `err_*`/`syserr_*` constructors, and the `syserr_print` match arms
    — the constructor/accessor **function** names are unchanged, so callers
    are untouched), keeps behavior identical (413 assertions green;
    create-then-read classification still round-trips), and a consumer probe
    confirms `KAVACH_ERR_UNKNOWN` (7) and sakshi's `ERR_UNKNOWN` (1) now
    coexist as distinct values.
  - *Resolved* — the **`KavachError`** enum (`src/error.cyr`) got the same
    treatment. Its members were bare generic names (`OK`, `TIMEOUT`,
    `IO_ERROR`, `OTHER`, …); a two-enum consumer probe under cc 6.3.35
    confirmed the latent hazard was real and — unlike `SysErrorKind` —
    **not** mitigated by kavach's own `KavachError.X` qualified access:
    that access is only sugar for the hoisted global, so `KavachError.OK`
    silently resolved to a later dep's generic `OK` (probe printed `100`,
    not `0`), and the pollution ran **both** directions (kavach's bundle
    last also overwrote a well-behaved dep's `OK`→0/`TIMEOUT`→4). Members
    are now namespaced `KAVACH_ERR_*` (`KAVACH_ERR_OK = 0`,
    `KAVACH_ERR_TIMEOUT = 4`, `KAVACH_ERR_IO_ERROR = 9`, …) and every
    call site (`src/` + `tests/`) uses the bare prefixed name, matching the
    `SysErrorKind` convention. Values, ordering, and `kavach_err_name`
    output are unchanged (413 assertions green), `dist/kavach.cyr` was
    regenerated, and the post-fix probe confirms `KAVACH_ERR_*` and a
    foreign dep's generic `OK`/`TIMEOUT`/`IO_ERROR`/`OTHER` now coexist as
    distinct values in either include order.
  - Consumers also inherit the ~13 MB static scan tables (`CYRIUS_DCE=1`
    drops the unreachable surface).

## [3.5.4] — 2026-06-30

Tier-4 (consumer) step of the coordinated base-security-stack migration
to cyrius **6.3.15**. Toolchain pin + sigil refresh, plus one var-bomb
fix the 6.3.13 stack-locals change turns from latent to fatal. All 413
assertions pass on the new stack.

### Changed

- **Cyrius toolchain pin: 6.2.36 → 6.3.15.**
- **Dependency**: sigil **3.9.8** (was 3.8.1).

### Fixed

- **Landlock ruleset-attr stack smash** (`src/security.cyr`,
  non-agnos path). `var attr[1]` is a **1-byte** function-local (cyrius
  6.3.13 moved these to the guard-paged thread stack, where a local
  `var X[N]` allocates N bytes), but the code does `store64(&attr,
  handled_access)` — an 8-byte write — and passes `&attr, 8` to
  `SYS_LANDLOCK_CREATE_RULESET`. Benign before (scribbled an adjacent
  local), a hard fault under 6.3.13+. Sized to `var attr[8]` to hold the
  u64 `LandlockRulesetAttr`.

## [3.5.3] — 2026-06-29

### Fixed

- **AGNOS build — gate `kernel_audit.cyr`'s raw netlink/`syscall()` paths behind
  `#ifdef CYRIUS_TARGET_AGNOS`** (the same `err_not_supported` pattern `security.cyr`
  already uses for LANDLOCK/SECCOMP/NAMESPACES). The 3.5.1 CHANGELOG *claimed*
  `kernel_audit.cyr` already used this gating — it did not; only `security.cyr` was
  gated. `kernel_audit.cyr`'s `audit_open` / `audit_send_raw` / `audit_recv_raw` /
  `audit_agnos_log` issued **raw Linux x86_64 syscall numbers** (`socket=41`,
  `bind=49`, `sendto=44`, `recvfrom=45`, plus `SYS_AGNOS_AUDIT_LOG=520`) that are
  **catastrophically aliased** on agnos's own 0-62 table — `#41=sleep_ms`,
  `#44=unassigned`, `#45=getrandom`, `#49=sock_recv`, `#272`/`#520` out of range. On
  an agnos build a `syscall(49, fd, sockaddr, 12)` would invoke **`sock_recv` with a
  sockaddr pointer as a destination buffer** — silently memory-unsafe, not merely
  unsupported. The four entry points now return `err_not_supported("NETLINK_AUDIT" |
  "SYS_AGNOS_AUDIT_LOG")` on agnos and never reach the aliased numbers; the Linux
  bodies are unchanged under `#ifndef CYRIUS_TARGET_AGNOS`. The sovereign audit path
  on agnos is the HMAC-SHA256 hash chain in `audit.cyr` (pure-userspace), not netlink.
- **`sys_security_syscalls.cyr` — correct the dangerously-misleading header comment.**
  It described these as "the agnos-only x86_64 syscall numbers"; they are plain
  **Linux x86_64** numbers, and that mislabel is precisely the confusion that bred
  the aliasing hazard. The comment now states they are Linux-host numbers, documents
  the per-number agnos aliasing, and records the invariant: every consumer must
  reference them **only** inside `#ifndef CYRIUS_TARGET_AGNOS`.

### Notes

- Host build + 413/413 tests green. The `--agnos` build still has a **separate,
  pre-existing** blocker — `file_append_locked` / `sys_access` resolve in the vendored
  `lib/io.cyr` only on Linux/macOS/aarch64 syscall layers, not the agnos target (a
  cyrius-stdlib surface gap under the installed 6.3.5 vs pin 6.2.36). That is a
  cyrius-side concern, unrelated to this fix, which removes the syscall-aliasing
  hazard regardless. On agnos, sandbox confinement remains the capability layer's job.

### Changed

- **cyrius toolchain pin `6.2.11` → `6.2.36`** — aligns with the latest cyrius. Host +
  `--agnos` builds re-verified clean (the 3.5.1 Linux-MAC agnos gating holds at 6.2.36).

## [3.5.1] — 2026-06-22

### Changed

- **AGNOS build support — gate the Linux MAC stack behind `err_not_supported`** (`src/security.cyr`).
  AGNOS has none of **Landlock** (FS-confinement), **seccomp-BPF** (syscall-surface
  filtering), or **namespaces/`unshare`** (isolation), and the unconditional
  `SYS_LANDLOCK_*` / `SYS_PRCTL` / `SYS_UNSHARE` references made an agnos build fail to
  even **link**. Each of the three is now `#ifdef CYRIUS_TARGET_AGNOS`-gated to return a
  structured `err_not_supported("LANDLOCK" | "SECCOMP" | "NAMESPACES")` — the same pattern
  `mac.cyr` (SELinux/AppArmor) and `kernel_audit.cyr` (NETLINK_AUDIT) already use — so the
  agnos build **compiles** and the system process gets a clear "this Linux MAC mechanism is
  unavailable here" signal instead of a build break or a silent `Ok(0)` no-op that would
  falsely imply confinement was applied. On AGNOS, sandbox confinement is the **capability
  layer's** responsibility. **Transitional** until AGNOS ships native confinement primitives
  (tracked in the agnos kernel roadmap's *Deferred* table). Linux behaviour is byte-unchanged
  (each body lives under `#ifndef CYRIUS_TARGET_AGNOS`). kavach now builds clean for both host
  and `--agnos`.

## [3.5.0] — 2026-06-19

**Internalizes the Linux security backends — kavach drops its agnosys dependency.**
Part of the `agnosys → agnodrm` ecosystem decomposition (agnosys narrows to the
device model; its subsystems fold to their proper homes). kavach was the heavy
consumer of agnosys's Landlock/seccomp, MAC, and Linux-audit code (landlock 37×,
mac 21×, audit 24×) — it now owns those backends directly.

### Changed

- **Internalized agnosys's security backends**: `security.cyr` (Landlock/seccomp/
  namespaces), `mac.cyr` (SELinux/AppArmor), `kernel_audit.cyr` (Linux audit) +
  their `sys_error.cyr`/`sys_util.cyr` support, plus `sys_security_syscalls.cyr` —
  the 6 agnos-only syscall numbers (`SYS_UNSHARE`, the `*_NR` socket nums,
  `SYS_AGNOS_AUDIT_LOG`). The landlock/prctl/close numbers come from cyrius's
  `lib/syscalls`, so the full per-arch syscall layer is **not** duplicated.
- **Dropped `[deps.agnosys]`** (was bundling the entire agnosys distribution).
- **`[deps.sigil]` 3.7.14 → 3.8.1** — picks up sigil's own agnosys drop, which
  clears the transitive agnosys that collided with the internalized `sys_error`.

### Notes

- The advisory `log_warn` in `kernel_audit.cyr` (agnosys logging) was dropped —
  rewire to kavach's logger when one is wired (logging folds to sakshi separately).
- Verified: `cyrius build src/main.cyr` clean (no duplicate-fn/undefined in the
  aggregated build).

## [3.4.2] — 2026-06-15

Toolchain bump to cyrius `6.2.11` and dependency refresh (sigil `3.7.8 →
3.7.14`, agnosys `1.4.1 → 1.4.3`). The 6.1 → 6.2 stdlib reshuffle retires the
standalone `json` and `bigint` modules, so the vendored `[deps]` set is
re-pointed accordingly. 413 tests pass; lint 0 warnings; vet clean. No
benchmark regressions across the pin move.

### Changed
- **Cyrius pin `6.1.24 → 6.2.11`** (`cyrius.cyml`, CLAUDE.md). Validated by a
  clean `deps → build → lint → vet → test → bench` run on the new toolchain.
- **sigil `3.7.8 → 3.7.14`** (latest) and **agnosys `1.4.1 → 1.4.3`** (latest).
  sigil 3.7.14 keeps `dist/sigil.cyr` self-contained (the SHA-NI / AES-NI banks
  are inlined, as of 3.7.12) and its `crypto_scratch` exercises the
  thread-local TLS path — see the SIGILL note below.
- **Stdlib `[deps]` re-pointed for the 6.2 consolidation.** The pre-6.1
  standalone `json` and `base64` modules were folded into the consolidated
  **`bayan`** data module and no longer ship as separate files; `json` is
  replaced by `bayan` in the vendored set. kavach does not parse JSON or decode
  base64 directly — `oci_json_escape` is hand-rolled (`src/oci_spec.cyr`) — but
  `bayan` is kept declared so `cyrius deps` resolves the union the vendored
  sandhi/sigil bundles forward-reference under the single-pass loader.
- **`fmt` reflow under 6.2.x** — 13 source/test files reindented. cyrius 6.2's
  formatter flattens multi-line call-continuation arguments from paren-aligned
  indentation to a single 4-space level under the statement. Whitespace-only;
  behavior-preserving (rebuilt + 413 tests re-run clean after the reflow).

### Removed
- **`bigint` stdlib `[deps]` entry dropped.** The pre-6.1 `bigint` module is
  retired — sigil 3.x bundles its own `u256`/`u384` inline and kavach has no
  direct big-integer use, so the entry was dead. (`ganita` in 6.2.x is an
  unrelated linear-algebra module, not a `bigint` successor.)

### Notes
- **`thread_local` stays load-bearing.** It must remain declared in `[deps]`
  (preceding sigil in the auto-include order): sigil 3.7.14's `crypto_scratch`
  exercises the TLS path, so without `thread_local` storage the binary links
  clean but SIGILLs (exit 132) at first crypto use. This was latent through
  sigil ≤3.7.12 and is the same class of bug fixed at 3.4.1 — the entry added
  then is what keeps 3.4.2 safe under the 3.7.14 bump.
- **Benchmark** (`bench-history.csv`, `3.4.1 → 3.4.2`): flat within measurement
  noise across all 22 benchmarks (±a few ns / single-digit µs). The toolchain
  and dependency refresh carries no codegen regression on the hot paths
  (scoring, scanning, audit-chain, credential proxy).

## [3.4.1] — 2026-06-10

Toolchain bump to cyrius `6.1.24` and dependency refresh (sigil `3.5.9 →
3.7.8`, agnosys `1.3.0 → 1.4.1`). 413 tests pass; lint 0 warnings. The pin
move surfaced — and this release fixes — a latent opt-in-stdlib gap that
SIGILLs under cyrius 6.1.x.

### Changed
- **Cyrius pin `6.0.43 → 6.1.24`** (`cyrius.cyml`, CLAUDE.md). Validated by a
  clean `deps → build → lint → test → bench` run on the new toolchain.
- **sigil `3.5.9 → 3.7.8`** (latest) and **agnosys `1.3.0 → 1.4.1`** (latest).
  sigil 3.7.8 brings ML-DSA-65 PQC default-on, the ECDSA verify scalar-mult
  speedup, and Solinas field reduction for P-256/P-384.

### Fixed
- **Audit-chain HMAC SIGILL (exit 132) under cyrius 6.1.x.** Since sigil 3.6,
  four stdlib modules are **opt-in** — they are *not* in the cyrius
  auto-prepend union and the `dist/sigil.cyr` bundle does not carry them
  (sigil README §Usage). kavach already vendored `ct`, `keccak`, and `thread`,
  but **`thread_local` was missing from the `[deps]` list**, so it was never
  resolved into `lib/`. Under 6.1.x cyrius only *warns* on the undefined
  `thread_local_init/get/set` and compiles the call site to a `ud2` trap; the
  binary builds, then SIGILLs the moment a crypto path touches it — here, the
  first `audit_chain_record` HMAC. Adding `thread_local` to the vendored
  stdlib closes it. (sigil's own fix for the same class of bug is its 3.7.8
  release.)
- **Latent `async` `ud2` on the HTTP credential-proxy path.** The refreshed
  dependency set pulls a sandhi whose HTTP path references `async_*`; the
  `async` stdlib module was likewise absent from `[deps]`, leaving another
  trap one code path away. Added `async` to the vendored stdlib — the build is
  now free of undefined-function warnings.

### Notes
- Root cause was **vendoring**, not asm-offsets. The prior manifest comments
  framed sigil pin moves as an NI-asm-offset hazard (a cc 5.10.x-era concern);
  the real 6.1.x requirement is declaring the opt-in stdlib modules. Comments
  in `cyrius.cyml` updated to reflect this.
- **Benchmark** (`bench-history.csv`, `3.4.0 → 3.4.1`): the 6.1.24 codegen is a
  net win on real workloads — `code_scan_large_naive` 6.60 → 5.57 ms (−15.6%),
  `score_all_backends_strict` 455 → 338 ns (−25.7%), `gate_clean_output` 370 →
  331 µs (−10.5%), `backend_parse` 193 → 154 ns (−20.2%). A handful of
  sub-microsecond micro-benchmarks moved the other way (`cgroup_wrap_argv` 545
  → 740 ns, `config_builder_full` 194 → 264 ns, `policy_strict_create` 113 →
  137 ns) — codegen variance at the few-hundred-nanosecond floor, not a real
  regression; the larger the workload, the cleaner the win.

## [3.4.0] — 2026-06-02

Aho-Corasick multi-pattern matching for the code scanner — the post-3.3.0
audit's P2 perf finding. 413 tests pass (+7); lint 0 warnings; vet 35 deps, 0
untrusted/missing; pin stays `6.0.43`.

### Added
- **`src/aho_corasick.cyr`** — a reusable Aho-Corasick automaton: trie + BFS
  failure links + dict (output) links, with a single-pass `ac_search` that
  fills a per-pattern first-match-position hit table. Built once over a static
  pattern set and cached (build cost amortized to zero); only the O(n) search
  runs per scan. Public surface: `ac_build(patterns) → ac`, `ac_hits_new(ac)`,
  `ac_search(ac, text, n, hits)`, `ac_num_pats(ac)`.

### Changed
- **Code scanner runs one Aho-Corasick pass instead of ~109 per-pattern
  re-scans.** Each of the 26 pattern groups in `scanning_code.cyr` previously
  called `cstr_contains(lower, LIT)` per literal — O(patterns × n × m), i.e.
  ~109 full walks of the (pre-lowered) artifact. `code_scan` now runs a single
  O(n) AC pass over `lower` and the groups query a cheap per-pattern hit table
  via `_cg_hit()`. Behavior is identical (same groups, order, one-finding-per-
  group, severity/category/name, evidence) — verified by the full existing
  scanner test suite. A literal not in the master pattern list falls back to a
  direct `cstr_contains` scan, so a drifted list can only cost speed, never
  correctness.

  **Benchmark** (new `code_scan_large_*`, ~16 KB benign artifact — worst case
  for the old path since every `cstr_contains` runs to completion):
  - `code_scan_large_naive` (old, 109 scans): **6.60 ms**
  - `code_scan_large_ac` (new, one pass): **0.54 ms** → **~12× faster**

  The win grows with artifact size: naive is O(patterns × n), AC is O(n) plus a
  constant per-pattern lookup, so on multi-MiB artifacts the ratio approaches
  the pattern count (~100×).

### Notes
- Scan context (the cached automaton, the per-scan hit table, and the lowered
  buffer for fallback) lives in `scanning_code.cyr` module globals set at the
  top of `code_scan`. kavach's scan path is synchronous (ADR-004 §1 — no
  async/threads), so this is safe; it is not reentrant.
- The **data** and **phylax** scanners still use per-pattern `cstr_contains` —
  they can adopt the same AC engine next (the engine is scanner-agnostic);
  tracked as follow-up.

## [3.3.4] — 2026-06-02

Final cc 6.0 modernization-arc item: bounds-checked slice reads on the
untrusted-input validation path. Closes the v3.3.x arc. 406 tests pass (+4);
lint 0 warnings; vet 34 deps, 0 untrusted/missing; pin stays `6.0.43`.

### Changed
- **`is_safe_text` / `is_safe_argument` read untrusted input through a
  bounds-checked slice.** These screen command strings for control-char
  injection before tokenize/exec (ADR-005 §H3). The per-byte `load8(s + i)` is
  now `sl[i]` over a `[u8]` slice, which lowers to the stdlib
  `_slice_idx_get_1` — out-of-range traps (`slice bounds violation`, exit 134)
  instead of reading attacker-influenced memory. Behavior is unchanged for
  valid input; this is defense-in-depth against a future off-by-one on a
  security-relevant path. Read-only, cold path — no measurable cost (benches
  flat).

### Added
- **Regression test `is_safe_text`** (plain/tab-newline-CR/empty/ESC cases).

### Notes — typed-slice adoption scope (arc close-out)
The broader "typed `Str`/`slice` everywhere" idea from the arc plan was
evaluated against the real cc 6.0.43 API and deliberately **bounded** to the
above rather than swept across the codebase:
- Slice subscripting is **read-only** — there is no `_slice_idx_set_W`, so
  write loops (e.g. `hex_encode_bytes`' `dst[i*2] = …`) can't use it.
- Field dot-syntax (`s.len`/`s.ptr`) is **not yet wired** in 6.0.43; the
  `slice_len()` / `slice_ptr()` accessors are required.
- kavach's pointer loops are already correctly bounded (`while i < n`), so
  subscripting is future-proofing, not a live bug fix; and the highest-volume
  reads live in the hot scanner paths, where a per-element bounds check would
  regress throughput for little safety gain.
The slice idiom is now established on the most appropriate surface (untrusted
input) and can be adopted further opportunistically. The one *real* deferred
perf finding from the post-3.3.0 audit — the scanners re-scanning the full
buffer per pattern (O(patterns × n × m); a kavach-side Aho-Corasick would
collapse it) — remains the higher-value next investment, tracked for a future
cut.

## [3.3.3] — 2026-06-02

Toolchain patch refresh + the next cc 6.0 stdlib adoption (Result `_r` on the
secure-write path). 402 tests pass (+5); lint 0 warnings; vet 34 deps, 0
untrusted/missing; benchmarks flat within noise.

### Changed
- **Cyrius pin `6.0.40` → `6.0.43`.** Patch-level toolchain refresh within the
  cc 6.0 line, re-validated with a clean `deps → build → lint → vet → test →
  bench` run. The manifest-vs-`cycc` drift warning that had been informational
  since 3.3.0 now clears (pin matches the installed `cycc 6.0.43`).
- **Hardened secure write now carries a distinguishable error.** Added
  `file_write_secure_r` (`util.cyr`) — a `Result`-returning write with the same
  `O_EXCL|O_NOFOLLOW`, mode-0600 guarantee as `file_write_secure`, built on the
  stdlib `_r` primitives (`file_open_r`/`file_write_r`/`file_close_r`) so a
  failure surfaces a typed `IoError` (`IoNotFound`/`IoAccessDenied`/…) instead
  of a bare `-1`. `file_write_secure` is now a thin int wrapper over it, so all
  existing callers are unchanged. The stdlib `file_write_all_r` is deliberately
  **not** used — it opens `O_WRONLY|O_CREAT|O_TRUNC` without the
  `O_EXCL|O_NOFOLLOW` hardening (ADR-005 §C4).
- **Quarantine writes log *why* they fail.** `quarantine_store` now uses
  `file_write_secure_r` and emits a structured error line naming the `IoError`
  (`io_error_name`) when the artifact or metadata write fails — a failed
  quarantine is a security-relevant event, and the trail now distinguishes
  "access denied" / "not found" / staged-symlink from an opaque `-1`
  (satisfies the "structured logging on every external operation" principle).

### Added
- **`file_write_secure_r` + `io_error_name`** in `util.cyr` (the `_r` write
  pattern, available for future leaf-by-leaf migration of other write paths).
- **Regression test `file_write_secure_r`** — `Ok(len)` on a fresh write,
  `Err(IoNotFound)` on a missing parent directory, and the int wrapper still
  returning `-1` on the same failure.

### Notes
- The audit-chain append (`audit.cyr`) stays on `file_append_locked` (flock +
  append; no stdlib `_r` equivalent) — out of scope for this cut. Other secure
  writes (oci_spec / credential / sgx / firecracker) remain on the back-compat
  `file_write_secure` int wrapper; they can adopt `_r` if/when they grow
  error-specific handling.

## [3.3.2] — 2026-06-02

Continues the cc 6.0 stdlib-adoption arc. Cyrius pin stays at `6.0.40`. 397
tests pass (+3); lint 0 warnings; vet 34 deps, 0 untrusted/missing.

### Changed
- **Container-ID entropy now uses the kernel CSPRNG via `getrandom(2)`** (stdlib
  `random.cyr`'s `random_bytes`) instead of hand-rolled `/dev/urandom`
  open/read/close. `util.cyr`'s `read_urandom` is replaced by `fill_random`
  (same contract: bytes filled, or -1); `rand_hex_id` / `rand_u64` /
  `rand_uuid_hex` are unchanged at the call site. Benefits for a sandbox tool:
  no fd lifecycle, one syscall instead of three, and it works where
  `/dev/urandom` isn't mounted (chroot, landlocked, minimal mount namespace) —
  strengthening the unpredictable-id security property (ADR-005 §C3). Uses
  `flags = 0` (blocks only until the pool is seeded); never `GRND_INSECURE`.
  `sandbox_full_lifecycle` bench 9µs → 7µs (fewer syscalls in id generation;
  other benches flat).

### Added
- **`random` added to `[deps] stdlib`** in `cyrius.cyml` (resolved into `lib/`
  by `cyrius deps`).
- **Regression test `fill_random_entropy`** — asserts the full byte count is
  filled and that `rand_u64` draws are nonzero and distinct.

## [3.3.1] — 2026-06-02

Memory-safety + hardening patch from the post-3.3.0 source audit, plus the
first cc 6.0 stdlib adoptions. 394 tests pass (+10 regression cases); lint 0
warnings; vet 34 deps, 0 untrusted/missing. Benchmarks vs 3.3.0 are flat
within measurement noise (e.g. `ct_streq_64` 227→217ns, `audit_chain_record`
13→12µs) — the added bounds checks and clamps carry no measurable cost.

### Security
- **Heap overflow in every exec-capture backend (M1).** `exec_capture`
  (`lib/process.cyr`) fills until `total >= buflen` and can return exactly
  `out_cap`; the per-backend `store8(out_buf + n, 0)` then wrote a NUL one
  byte past `alloc(out_cap)` on attacker-influenced subprocess output. Fixed
  once in the new shared `backend_capture_finish` (see R1) by clamping `n`
  into `[0, out_cap - 1]` before the terminator. Affected all nine capture
  backends (process / gvisor / oci / wasm / sgx / sev / tdx / sy-agnos /
  firecracker).
- **Off-by-one in the three `/proc` integrity readers (M2).** `_integrity_check_{pid,mount,user}_ns`
  in `scanning_runtime.cyr` read the full buffer length then NUL-terminated at
  `buf + n` — OOB when the read filled the buffer. Now read `size - 1`,
  matching `cgroup_supported`.
- **Predictable `/tmp` workdir + symlink TOCTOU in SGX & Firecracker (SEC1).**
  `/tmp/kavach-{sgx,fc}-<epoch_secs>` was a guessable path written via plain
  `file_write_all`. Now uses an unpredictable `rand_hex_id()` name, mode-0700
  `mkdir` with abort-on-`EEXIST`, and `file_write_secure` (`O_EXCL|O_NOFOLLOW`)
  — matching the hardening already on the OCI/quarantine paths (ADR-005 §C3/§C4).
- **Out-of-range backend id → wild fn-pointer (SEC3).** `backend_dispatch_*`
  now route through a bounds-checked `_backend_fp(bid, offset)`; an id outside
  `[0, BACKEND_COUNT)` reads as unregistered instead of indexing
  `_backend_table[320]` out of bounds.
- **cgroup controller false-positive (SEC2).** `cgroup_supported` matched
  `"cpu"` as a substring of `cpuset`. New `_cgroup_has_controller` does a
  whole-token match over `cgroup.subtree_control`.
- **Overflow-checked stdin credential payload (M3).** `credential_proxy_stdin_payload`
  now accumulates lengths via `checked_add` and allocates via `alloc_checked`.

### Fixed
- **Data-scanner evidence pointed at the wrong bytes (P1).** The structural PII
  matchers emitted a single stand-in char (`"4"`/`"0"`/…) as the match pattern,
  so evidence extraction re-scanned the whole (up to 50 MiB) artifact and
  snipped around the first stray digit. New `code_emit_at` /
  `code_extract_evidence_at` take the known `(start, len)` directly — correct
  snippet, no per-finding re-scan.
- **OCI `pids` limit buffer under-allocation (C1).** `oci_generate_spec` sized
  the resources buffer as `alloc(64 + mem_len)`, ignoring `pids_len`; a large
  `max_pids` overflowed it. Now sized with `checked_sum4`/`alloc_checked` over
  both rendered ints.
- **`quarantine_store` / `quarantine_update_status` now null-check `_qpath`**
  before writing (C2).

### Changed
- **R1 — shared exec-backend epilogue.** Extracted `backend_error_result`,
  `backend_guard_result`, and `backend_capture_finish` into `backend.cyr`; all
  nine capture backends route through them. The ~40-line-per-backend duplication
  (which is why M1 lived in nine places at once) is gone, so the overflow fix
  and future changes land in one place.
- **Raw syscalls replaced with stdlib wrappers (S2/S3).** `path_exists` now uses
  `sys_access`; `kavach_err_print` and the `main.cyr` banner use `sys_write` —
  dropping bare `syscall(21,…)` / `syscall(1,…)` and their magic numbers.
- **`mono_now_ns` is now a thin alias over `chrono.clock_now_ns`** (S1) — it was
  a byte-for-byte duplicate of the stdlib monotonic clock; chrono was already a
  dep.

### Added
- **wasm backend resolves `$HOME/.cargo/bin/wasmtime` via stdlib `getenv`** —
  closes the long-standing `# no getenv yet` placeholder now that `getenv`
  ships in `lib/io.cyr`. Probed at config time only (getenv allocates and is
  not async-signal-safe).
- **10 regression assertions** (`tests/kavach.tcyr`): `backend_capture_finish`
  clamp on a full buffer, cgroup controller whole-token match, dispatch-id
  bounds, and position-based evidence extraction.
- **`benches/bench-history.csv`** row for `3.3.1`.

## [3.3.0] — 2026-06-02

Major toolchain + dependency jump to the Cyrius 6.0 line, plus the
release-benchmark discipline now baked into the dev loop. The first-party
tree has moved off the 5.10.x sigil-NI asm-offset bisect gate; validation
is now a clean `deps → build → lint → vet → test → bench` run on the
pinned toolchain. All 384 tests pass; lint is 0 warnings; vet reports 34
deps, 0 untrusted, 0 missing.

### Changed
- **Cyrius pin** — `cyrius.cyml` bumped `5.10.44` → `6.0.40`. `README.md`,
  `CLAUDE.md`, and the `docs/` set updated to match. The DO-NOT rule
  against bumping the pin now references the build/test/bench validation
  path instead of the retired 5.10.x asm-offset bisect. (Local `cycc` may
  sit a patch ahead at 6.0.41 — the manifest pins 6.0.40 and fmt writes
  are skipped locally to avoid minor-version drift against CI.)
- **sigil pin** — `2.9.0` → `3.5.9` (latest). The cc 5.10.x bisect that
  capped sigil at 2.9.0 (2.9.1 → 3.0.1 SIGILL on the ed25519-NI path,
  3.1.0 on aes-gcm-NI) no longer applies under cc 6.0.40 — the NI-path
  offsets are stable across the sigil 3.x line, validated by a clean
  build/test/bench at this pin.
- **`scripts/bench-history.sh`** — ported off the Rust-era
  `cargo bench --manifest-path Cargo.toml` (the stale `Cargo.toml` is
  long gone) to `cyrius bench tests/kavach.bcyr`. Parser rewritten for the
  `name: <avg><unit> avg (...)` format; unit→ns normalization moved from
  `bc` (not installed here) to `awk` so the `time_ns` column is correctly
  comparable across ns/us/ms rows. Seeds `benches/bench-history.csv` (new).

### Added
- **`[deps.agnosys]` transitive override (`1.3.0`)** — sigil 3.5.9 pins
  agnosys `1.2.7` (authored for cc 6.0.1), which fails to compile under
  cc 6.0.40 (the 6.0 line tightened slice-subscript codegen to require the
  `lib/slice.cyr` helpers). agnosys `1.3.0` (cc 6.0.24) is the latest and
  builds clean; override drops once sigil bumps its own agnosys pin
  upstream.
- **Stdlib modules `ct`, `json`, `keccak`, `slice`, `thread`** added to
  `[deps] stdlib`. The cc 6.0 stdlib absorbed constant-time compare into
  `ct.cyr` (which is why sigil retired its own `ct.cyr`), and the sigil
  3.5.9 dist transitively references `json`/`keccak`/`thread`; `slice`
  satisfies the new slice-subscript helper requirement.
- **`benches/bench-history.csv`** — first per-release benchmark baseline,
  labeled `3.3.0` (20 benchmarks). Selected medians at this cut:
  `state_valid_transition_check` 7ns, `cgroup_policy_has_limits` 10ns,
  `score_backend_process_strict` 37ns, `http_allowlist_hit` 74ns,
  `policy_strict_create` 100ns, `ct_streq_64` 227ns,
  `score_all_backends_strict` 365ns, `cgroup_wrap_argv` 545ns,
  `sandbox_full_lifecycle` 9µs, `audit_chain_record_to_tmpfs` 13µs,
  `credential_env_vars_100` 18µs. This is the reference row future
  releases diff against.

### Migration
- **sigil `ct_eq` retired → stdlib `ct_eq_bytes_lens`.** sigil removed
  `src/ct.cyr` and the public `ct_eq` / `ct_eq_32` symbols from
  `dist/sigil.cyr` in the 3.x line in favor of the cyrius stdlib
  `ct_eq_bytes_lens` (identical semantics, one identifier rename).
  `src/util.cyr::ct_streq` migrated accordingly — the audit-chain
  constant-time HMAC compare (ADR-005 §C1) is unchanged in behavior.
- **Renamed kavach helpers that newly collided with cc 6.0 stdlib / sigil
  symbols** (the cc 6.0 stdlib grew `str_contains`/`str_index_of`/`now_ns`
  and sigil's dist now exports `integrity_report_new`, all with
  signatures incompatible with kavach's same-named helpers):
  - `now_ns` → `mono_now_ns` (kavach's CLOCK_MONOTONIC timer; the stdlib
    `bench.cyr` now ships a CLOCK_MONOTONIC_RAW `now_ns`).
  - `str_contains` → `cstr_contains`, `str_index_of` → `cstr_index_of`
    (kavach's cstr-pointer substring helpers; the stdlib's are `Str`-typed
    and char-based — passing a cstr to the stdlib version SIGSEGVs).
  - `integrity_report_new` → `runtime_integrity_report_new` (kavach's
    runtime-scanner report, distinct from sigil's integrity type).
  These were applied across `src/` **and** `tests/kavach.tcyr`.
- **`backend_wasm.cyr`** — removed a dead `syscall(0 - 1, 0)` placeholder
  (unused `home`, flagged by cc 6.0's stricter syscall-arity check); the
  `$HOME/.cargo/bin` probe lands when stdlib `getenv` is available.

## [3.2.1] — 2026-05-11

Toolchain pin refresh — Cyrius 5.10.34 → 5.10.44 across the first-party
tree (majra / nein / agnosys / kavach), re-validated against the
sigil-NI asm-offset bisect. No source changes; CI fmt baseline now
runs at 5.10.44.

### Changed
- **Cyrius pin** — `cyrius.cyml` bumped from `5.10.34` to `5.10.44`.
  `README.md`, `CLAUDE.md`, and `docs/architecture/overview.md` updated
  to match. The DO-NOT rule against running `cyrius fmt` with a
  non-pinned local toolchain now references 5.10.44 as the in-tree
  baseline.

## [3.2.0] — 2026-05-10

Two new feature modules from the v3.2 Ready queue. Both are unblocked
at cc 5.10.34 + sigil 2.9.0 — no upstream wait. The third Ready
feature (Landlock hooks) deferred to v3.3.0 because it requires a
`sandbox_fork_exec(args, pre_exec_fn)` helper that's better built
jointly with future seccomp support; v3.3.0 will be the final cut of
this work arc.

### Added
- **`src/cgroup.cyr`** — cgroups v2 resource limits. Wires
  `SandboxPolicy.{memory_limit_mb, cpu_limit_tenths, max_pids}` into a
  per-sandbox cgroup at `/sys/fs/cgroup/kavach-<random_u64>/`. Writes
  `memory.max` (bytes), `cpu.max` (quota/period with 100ms period), and
  `pids.max` from the policy. Placement uses the shell-prepend pattern:
  user argv gets wrapped in `["sh", "-c", "echo $$ > <path>/cgroup.procs;
  exec \"$@\"", "--", <user argv>...]` so the shell writes its own PID
  into `cgroup.procs` and `exec "$@"` replaces the shell with the user
  command — same PID, same cgroup placement, **no shell re-interpretation
  of the user's argv** (variables and metachars in user args don't
  expand because they pass through `"$@"` positionally, not through
  `<command>` substitution). Graceful no-op when /sys/fs/cgroup isn't
  writable. Public surface: `cgroup_supported()`,
  `cgroup_policy_has_limits(policy)`, `cgroup_setup(policy) → path`,
  `cgroup_wrap_argv(path, user_argv) → wrapped_argv`,
  `cgroup_teardown(path)`. Wired into `backend_process.cyr::process_exec`;
  the OCI backend handles cgroup limits via the OCI runtime spec
  (future enhancement; current `oci_spec.cyr` minimal spec is unchanged
  in this cut).
- **`src/credential_http.cyr`** — closes ADR-004 §4. Sandhi-backed
  HTTP server on `127.0.0.1:<port>` (loopback only — never binds
  `INADDR_ANY`) that serves `GET /v1/secret/<name>` from the existing
  in-memory `CredentialProxy`. Per-instance allowlist gates which names
  this proxy serves; allowlist-miss returns 403 without consulting the
  proxy (no oracle for "does this name exist?"). Every served fetch +
  every 403/404 hits the audit chain when one is wired. Pairs with the
  v3.0 env/file/stdin injection methods — HTTP is the "no secret on
  disk" alternative. Public surface:
  `credential_http_proxy_new(proxy, allowed_vec, audit) → handle`,
  `credential_http_proxy_listen(http, port) → 0|-1`,
  `credential_http_proxy_serve_one(http)`,
  `credential_http_proxy_serve(http, max_requests)`,
  `credential_http_proxy_close(http)`.
- **`file_write_secure_modal` precedent reuse** — the cgroup module's
  `_cgroup_write_int` / `_cgroup_write_str` use plain `file_write_all`
  rather than the secure variant; cgroup files are owned by root and
  the kernel manages their attributes — the precautions
  `file_write_secure` adds (O_EXCL, O_NOFOLLOW, mode 0600) don't
  apply to /sys/fs/cgroup writes.
- **stdlib surface added** to `cyrius.cyml [deps] stdlib`:
  `dynlib`, `fdlopen`, `fs`, `hashmap_fast`, `mmap`, `net`, `result`,
  `sandhi`, `tls` — most are transitive pulls from sandhi's TLS / HTTP
  surface. `net` + `sandhi` are the direct dependencies of the HTTP
  credential proxy.
- **28 new tests** (358 → 386). Coverage:
  - cgroup: `policy_has_limits` shape, `wrap_argv` shape (argv layout +
    body content), `supported()` graceful return, `setup()` no-op when
    unsupported (the common CI environment).
  - credential_http: handle shape, allowlist hit/miss/empty, path
    extraction (valid / wrong-prefix / empty-suffix / nested-path
    rejected), listen+close lifecycle.
- **5 new benches** (15 → 20):
  - `cgroup_wrap_argv` — 498ns (alloc + vec_push of 4 strings)
  - `cgroup_policy_has_limits` — 9ns (3 field reads + compares)
  - `http_path_extract` — 111ns (prefix check + traversal check + alloc)
  - `http_allowlist_hit` — 69ns (linear scan + streq)
  - `http_allowlist_miss` — 81ns (linear scan, no early termination)

### Changed
- **`src/backend_process.cyr::process_exec`** — when the sandbox's
  policy has any cgroup-controlled limit set, the user argv is wrapped
  via `cgroup_wrap_argv()` before being passed to `exec_capture()`.
  The wrap is conditional — sandboxes with no resource limits avoid
  the `sh` dependency entirely. Cgroup teardown via `cgroup_teardown()`
  runs unconditionally after exec (no-op when no setup happened).
  Runtime guard check runs against the *original* command (not the
  wrapped one), so the sh-prepend doesn't bypass argument-smuggling
  detection.
- **`src/main.cyr`** banner string `v3.0.0` → `v3.2.0` (the v3.1.x
  patches didn't touch the banner; this cut brings it current).
- **CI **lint gate** stays hard-fail** (set in v3.1.1); the two new
  modules + bench-file edits ship lint-clean against cc 5.10.34.

### Internal — known upstream gap
- **sandhi 1.3.3 hashmap_ vs map_ naming inconsistency.** sandhi's
  TLS session cache references `hashmap_new_a` / `hashmap_get` /
  `hashmap_set_a` / `hashmap_len` while the stdlib `hashmap` module
  exports the same shape under `map_*` names. The HTTP credential
  proxy is loopback-only and never reaches sandhi's TLS code, but the
  linker still resolves the symbols. Worked around with 4-line shim
  wrappers in `credential_http.cyr` that route `hashmap_*` → `map_*`.
  Tracked: needs an upstream sandhi filing — fold the shims back to
  bare imports when sandhi resolves the naming.

### Race-tolerance note for cgroups v2
Per the 3.1.2 scoping discussion: cgroups v2 placement is done via
the shell-prepend pattern, which introduces a small bounded window
between `fork()` and the shell writing its own PID to `cgroup.procs`
in the new process. During that window the process is NOT in the
target cgroup; its scheduling / accounting falls under whatever
cgroup `kavach` itself sits in (typically the agnos service slice,
fine). Functional impact: resource accounting from the first ~few
syscalls of `sh` startup is attributed to kavach's parent cgroup,
not the sandbox's. This is the standard race-tolerant model used by
container runtimes that don't have a custom fork+pre_exec helper
available. v3.3.0 + the `sandbox_fork_exec` helper will close this
window for the configurations that need exact accounting from the
first instruction; today's pattern is correct for the 99% case
where cgroup limits exist to constrain steady-state, not to bound
microsecond-scale startup costs.

### Deferred to v3.3.0 (final cut of this work arc)
- **Landlock hooks** — needs the `sandbox_fork_exec(args, pre_exec_fn)`
  helper to install the ruleset post-fork in the child.
- **`sandbox_fork_exec` helper itself** — same infrastructure that
  future seccomp (waiting on the upstream cyrius `sys_prctl` /
  `sys_seccomp` wrappers) will slot into.
- **OCI backend cgroup integration** — populate the `resources` section
  of the OCI runtime spec so `runc` / `crun` set up cgroups directly.
  Independent of the fork-infra; deferred only to keep this cut tight.

### Still deferred (unchanged)
- **`cyrius fmt` drift** across 7 src/ files + 2 tests/ files. Local
  cyrius is 5.10.44; pin is 5.10.34. Awaiting 5.10.34 toolchain to
  clear safely. CI fmt step remains `::warning::` informational.

## [3.1.2] — 2026-05-10

Closes out the 3.1.x arc by filing the v3.2 Blocked-queue items
upstream as P1 issues in the projects that own them. No source /
behavior changes in kavach; this is documentation work that
externalises kavach's wait-list so upstream maintainers can plan.

The three v3.2 "Ready" feature items that the cc-5.10.34 verify pass
unblocked (Landlock hooks, cgroups v2, HTTP credential proxy) are
**deliberately deferred to 3.2.0** — each is a new module plus
post-fork wiring, which is minor-sized work, not patch-sized.

### Added (upstream filings)
- **[`cyrius/docs/development/issues/2026-05-10-kavach-sandbox-syscall-wrappers.md`](https://github.com/MacCracken/cyrius/blob/main/docs/development/issues/2026-05-10-kavach-sandbox-syscall-wrappers.md)**
  — single coordinated filing covering the six sandbox-runtime
  syscall wrappers kavach v3.2 features will use: `sys_prctl`
  (157), `sys_seccomp` (317), `sys_setresuid` (117),
  `sys_setresgid` (119), `sys_execveat` (322), `sys_fchmod`
  (91). Per-wrapper detail: numbers (x86_64 + aarch64), the
  kavach feature it gates, the async-signal-safe post-fork
  context, the workaround-via-raw-syscall pattern (kavach 3.1.1
  ships `SYS_FCHMOD` this way as the precedent), and a
  suggested landing order. Filed P1 with explicit "severity
  rationale" letting an upstream maintainer re-rate to P2 if
  scheduling pressure is elsewhere (workaround exists in-tree).
- **[`sigil/docs/development/issues/2026-05-10-kavach-sgx-sev-tdx-attestation-modules.md`](https://github.com/MacCracken/sigil/blob/main/docs/development/issues/2026-05-10-kavach-sgx-sev-tdx-attestation-modules.md)**
  — single coordinated filing covering the TEE attestation +
  sealing surface for kavach's SGX / SEV-SNP / TDX backends.
  Calls out: SGX quote parser + IAS/DCAP cert chain; SEV-SNP
  guest attestation parser (VCEK chain); TDX TD-quote parser;
  SGX sealing (key derivation against MRSIGNER + ISVSVN).
  Notes which crypto primitives sigil 2.9.0 already ships
  (sha256 / hmac / ct / hkdf / ed25519 / verify) and what's
  missing (ECDSA P-256, minimal X.509 cert-chain primitives,
  quote-format parsers). Suggested placement: sigil 3.2-or-later
  (sigil 3.1 alloc-free verify rewrite shouldn't be displaced).
  Filed P1 with explicit "severity rationale" letting an upstream
  maintainer re-rate to P3 (enhancement; kavach ships fine
  today without quote verify — the backends start the runtime
  but don't attest its identity).
- **Stiva OCI backend** — no upstream filing. There's no stiva
  Cyrius port repo today; the blocker resolves when one ships,
  and will be revisited then.

### Changed
- **`docs/development/roadmap.md` § v3.2 Blocked rows** — each
  blocker row now cross-links to its upstream filing under the
  "Who owns it" line. SGX / SEV / TDX rows merged into a single
  unified row (they share the upstream filing). Meta block updated
  with a summary of the upstream-filing work landed in this patch.

### Deferred to 3.2.0 (deliberately)
The three v3.2-Ready feature items unblocked at cc 5.10.34 are
**not** in this patch — each is new-module work that belongs in a
minor cut, not a patch:
- **Landlock hooks** — new `src/landlock.cyr` + post-fork hooks in
  `backend_process` / `backend_oci`.
- **cgroups v2 resource limits** — new `src/cgroup.cyr` + pre-exec
  hook in `sandbox_exec.cyr`.
- **HTTP credential proxy** — new `src/credential_http.cyr` using
  sandhi + tls from stdlib.

### Still deferred (unchanged from 3.1.1)
- **`cyrius fmt` drift** across `src/{audit,backend_sy_agnos,composite,credential,quarantine,scanning_gate,scanning_secrets}.cyr`
  + `tests/kavach.{tcyr,bcyr}`. Local toolchain is 5.10.44; pin is
  5.10.34. Awaiting a 5.10.34-toolchain install to clear safely.

## [3.1.1] — 2026-05-10

Post-3.1.0 patch cut. Drains the doc-sweep queue the v3.1.0
`doc-health.md` left open, plus three concrete v3.2-Ready items:
lint clean, `FileInjection.mode` honoring helper, and the
`rust-old/` removal. Also a verify-pass against cc 5.10.34
that reclassifies three "Blocked" items as Ready and rewrites
the v3.2 Blocked table with full per-item context. No
behavior changes to the sandbox runtime, scanners, audit
chain, or threat classifier.

### Added
- **`credential_inject_files(injections)`** in
  [`src/credential.cyr`](src/credential.cyr) — closes
  [ADR-005](docs/adr/005-v2-hardening-pass.md) §M2. Iterates the
  FileInjection vec, writes each via the new
  `file_write_secure_modal(path, buf, len, mode)` helper, returns
  the count of successful writes (or `-(n+1)` on first failure).
- **`file_write_secure_modal(path, buf, len, mode)`** in
  [`src/util.cyr`](src/util.cyr) — variant of `file_write_secure`
  that holds the fd across an fchmod-to-caller-mode before close.
  Closes the TOCTOU window between write and chmod that
  `file_write_secure` + post-close `sys_chmod` would re-open.
  Raw `syscall(91, fd, mode, 0)` since stdlib has no
  `sys_fchmod` wrapper at cc 5.10.34 — folded back to a wrapper
  when upstream ships one. SAFETY-commented per the raw-syscall
  convention.
- **5 new tests** in `tests/kavach.tcyr` covering
  `credential_inject_files`: empty vec, single file with mode
  honoring, two-file batch, O_EXCL refuses preexisting target,
  failure return-code shape (`-(written + 1)`). Test count:
  349 → 358.

### Changed
- **`cyrius lint` clean across `src/`** — 37 long-line warnings
  (inherited from the v3.0 cut, chiefly in the scanner pattern
  lists) cleared by rewrapping call sites. Affected files:
  `scanning_code.cyr` (16 `code_emit` call sites rewrapped to
  two-line form, plus all sibling sites in the same module for
  style consistency); `scanning_data.cyr` (16 `_dg_emit` sites,
  same treatment); `backend_sgx.cyr` (3 long string literals
  split into `p1a`/`p1b`, `p2a`/`p2b`, `p3a`-`p3f` with adjacent
  `memcpy` calls — same bytes emitted, smaller per-line
  surface); `oci_spec.cyr` (1 string-literal split via `mid1a` /
  `mid1b`); `scanning_runtime.cyr` (1 multi-arg `vec_push` call
  rewrapped). No semantic change. CI lint gate flipped from
  `::warning::` informational to hard-fail.
- **CHANGELOG `[Unreleased]` block from 3.1.0 → `[3.1.1]`** —
  the post-cut doc sweep (README, CLAUDE.md, getting-started,
  rust-old-removal) is now dated. See the rolled-in detail below.
- **`docs/development/roadmap.md` § v3.2** — rewritten. Three
  items reclassified out of "Blocked — awaiting upstream" after
  a cc-5.10.34 verify pass:
  - **Landlock hooks** — `sys_landlock_create_ruleset`,
    `sys_landlock_add_rule`, `sys_landlock_restrict_self` ship
    in stdlib (`syscalls_x86_64_linux.cyr` L614-630 + aarch64
    peer). Moved to Ready.
  - **HTTP credential proxy** — `sandhi` (HTTP server/client),
    `tls`, `net` all ship in stdlib at 5.10.34. Moved to Ready.
  - **cgroups v2** — never actually needed a stdlib wrapper;
    `/sys/fs/cgroup/<scope>/{memory.max,cpu.max,pids.max}`
    writes work via plain `fs.cyr`. Mis-classified in v3.0;
    moved to Ready.

  Remaining "Blocked — actually awaiting upstream" rows each
  carry **what it means** (concrete kavach-side surface that
  gates on the missing piece), **who owns the upstream work**,
  and **trigger condition** (what has to ship): seccomp hooks,
  Firecracker jailer/vsock/snapshot, H4 binary-path TOCTOU
  (residual from ADR-005 §H4), SGX attestation + sealing,
  SEV/TDX attestation, Stiva OCI backend.

### Removed
- **`rust-old/` tree** (1.4 MB, 25,935 lines of Rust). Parity
  audit re-verified 2026-05-10 — every public Rust API has a
  Cyrius equivalent per
  [`docs/development/rust-old-removal.md`](docs/development/rust-old-removal.md).
  Heritage `# Ported from rust-old/src/...` header comments
  in `src/` preserved as breadcrumbs to git history; the source
  tree itself is reachable via git history pre-3.1.1. Suggest
  tagging `kavach-pre-rust-removal` at the parent commit for
  easy rollback / archaeology. `.gitignore` `rust-old/target/`
  line dropped (parent directory no longer exists).

### Doc sweep (rolled in from the pre-3.1.1 [Unreleased] block)
- **`README.md`** — Cyrius floor bumped to 5.10.34 with the
  pin-lock rationale (sigil-NI asm-offset bisect); `cyrius
  deps` step added to the build instructions; `cyrius.toml`
  → `cyrius.cyml`; v3.0 status block split into v3.1
  modernization arc + v3.0 port summary; dep list updated
  against `[deps] stdlib` + sigil 2.9.0; `doc-health.md`
  cross-link added.
- **`CLAUDE.md`** — Rust-era `MSRV: 1.89` line dropped;
  Version bumped to v3.1.0 (now → v3.1.1); new `Language:
  Cyrius (pinned at 5.10.34 …)` line carrying the pin-lock
  rationale. Cleanliness Check lines swapped from `cargo *`
  → `cyrius *`. Key Principles translated from Rust-attribute
  idioms to Cyrius-shaped equivalents. DO-NOT list rewritten
  with the pin-bump prohibition + `cyrius fmt` on
  non-pinned-toolchain prohibition + `lib/`/`build/`
  gitignore reminders. `Cargo.lock` reference dropped.
- **`docs/guides/getting-started.md`** — § 1 "Build +
  install" rewritten: `cyrius deps` step added; toolchain
  line bumped to 5.10.34; dep list aligned to `[deps]
  stdlib`; sigil pin updated 2.1.2 → 2.9.0; `lib/`
  gitignored model documented.
- **`docs/development/rust-old-removal.md`** — sed recipe
  `cyrius.toml` → `cyrius.cyml`; commit message bumped v3.0
  → v3.x; pre-removal checklist gains the
  cyrius.cyml-migration-prereq row.
- **`docs/doc-health.md`** — bucket counts walked after the
  sweep: Fresh 5 → 9, Stale 3 → 1, Read-through 2 → 0.
  Per-row Last touched / Status / Notes refreshed.

### Still queued (carried into v3.2 backlog)
- **`cyrius fmt` drift** across `src/{audit,backend_sy_agnos,composite,credential,quarantine,scanning_gate,scanning_secrets}.cyr`
  + `tests/kavach.{tcyr,bcyr}`. (Shorter list than v3.1.0
  documented — the lint-cleanup pass incidentally restyled
  `scanning_code.cyr` and `scanning_data.cyr`.) Needs a clean
  run against the cc 5.10.34 toolchain; CI fmt step remains
  `::warning::` informational until cleared.

## [3.1.0] — 2026-05-10

**Modernization arc.** Brings the kavach build / dependency / CI / release
surface into line with majra and nein. No behavior changes to the sandbox
runtime; the v3.0.0 surface (10 backends, 3-scanner pipeline, HMAC audit
chain, threat classifier, hardening pass) is unchanged. The previously
queued "v3.1 — unblocking queue" backlog has cascaded to v3.2 — see
[`docs/development/roadmap.md`](docs/development/roadmap.md) for the
new shape.

### Changed
- **Cyrius toolchain pin: 4.5.0 → 5.10.34.** Same floor as majra / nein /
  agnosys post-M6. Picks up the cc5 type-check default-on surface
  (cstring / Str annotations) and the arch-peer include resolution
  under `~/.cyrius/versions/<V>/lib`.
- **Manifest format: `cyrius.toml` → `cyrius.cyml`.** Mirrors the majra
  shape: `version = "${file:VERSION}"` so the `VERSION` file is the
  single source of truth; `[deps] stdlib = [...]` lists the union of
  stdlib modules included across src/, tests/, and fuzz/;
  `[deps.sigil]` switched from path/absolute-path workaround to
  `git = "https://github.com/MacCracken/sigil.git"` + `tag = "2.9.0"`.
- **`lib/` is no longer committed.** Added `/lib/` to `.gitignore`.
  `cyrius deps` is now the source of truth — it populates `lib/` from
  the cc 5.10.34 stdlib snapshot plus the `[deps.sigil]` git tag.
  Mirrors majra / nein post-M6.
- **`.cyrius-toolchain` removed.** The cyrius pin lives in
  `cyrius.cyml`'s `cyrius = "5.10.34"` field — single source of truth.
  CI installers read the pin via a grep on `cyrius.cyml` (same
  pattern as majra / nein).
- **sigil pin: 2.1.2 → 2.9.0.** Same gate the rest of the first-party
  tree is on. 2.9.1 through 3.0.1 SIGILL on the ed25519-NI path under
  cc5 5.10.x; 3.1.0 also breaks aes-gcm-NI. Bump only when sigil
  ships an asm-offset-stable release (tracked upstream).
- **VERSION: 3.0.0 → 3.1.0.**

### Added
- **CI rewrite** (`.github/workflows/ci.yml`). Version-pinned toolchain
  installer (`~/.cyrius/versions/<V>/{bin,lib}` + `~/.cyrius/{bin,lib}`
  symlinks), source-archive fetch for the stdlib snapshot (release
  tarball ships `bin/` + `deps/` only under 5.10.x), `cyrius deps` +
  lockfile hash verification, `cyrius fmt / lint / vet` gates,
  build / smoke / test / bench / fuzz pipeline, security scan
  (raw-execve allowlist + `/etc` writes guard), docs presence +
  version-consistency + CHANGELOG-date currency gates. Pattern lifted
  from majra / nein / agnosys.
- **Release rewrite** (`.github/workflows/release.yml`). Same installer
  + deps flow, version verify (semver shape + VERSION-vs-tag match +
  `${file:VERSION}` literal check on `cyrius.cyml`), binary +
  source-archive assets, SHA256SUMS, dated CHANGELOG body
  extraction for the release notes. Accepts both `v3.1.0` and
  `3.1.0` tag styles.
- **`docs/doc-health.md`** — initial doc-currency ledger, modeled on
  majra's. Buckets the ~22-file surface into fresh / stale /
  read-through / evergreen / frozen, queues the 3 stale rows
  (`README.md`, `CLAUDE.md`, `benchmarks-rust-v-cyrius.md`) and 2
  read-through rows (`docs/guides/getting-started.md`,
  `docs/development/rust-old-removal.md`) for the 3.1.x follow-up.

### Removed
- **`cyrius.toml`** — replaced by `cyrius.cyml`.
- **`.cyrius-toolchain`** — cyrius pin moved into `cyrius.cyml`.
- **`cyrius.lock`** — will be regenerated by the first `cyrius deps`
  run under the new manifest; stale lockfile from the v3.0 toolchain
  deleted.
- **`lib/` (working tree, 27 vendored stdlib + sigil modules)** —
  resolved by `cyrius deps` from now on. Gitignored.

### Notes for consumers
- SY / stiva / kiran / AgnosAI / hoosh / bote / aethersafta: kavach is
  binary-only at the moment, so consumers don't pull a manifest
  reference. If a consumer starts embedding kavach modules at the
  source level (similar to how majra is consumed), a `[lib]` profile
  and `dist/kavach.cyr` bundle will land in a 3.1.x patch.

## [3.0.0] — 2026-04-13

Complete language migration — **Rust → Cyrius**. First release of kavach in
Cyrius; supersedes the Rust v2.0.0 line. Major version bump reflects the
language/ABI change and the intentional API refinements (async → sync,
monotonic IDs → UUID-v4-equivalent random, field consolidations). 25,935
lines of Rust → 33 Cyrius modules, ~7K lines. See
[ADR-001](docs/adr/001-cyrius-port-architecture.md) for the port rationale.

The v3.0.0 release bundles three internal waves of work:

1. **Port skeleton** — all 10 backends, scanner pipeline, threat classifier,
   lifecycle FSM, credential proxy, audit chain, quarantine storage.
2. **P(-1) hardening pass** — see [ADR-005](docs/adr/005-v2-hardening-pass.md).
   9 CWE-class findings fixed in-tree (CWE-208, CWE-116, CWE-59, CWE-276,
   CWE-532, CWE-88, CWE-316, CWE-190, CWE-252).
3. **Feature closeout** — UUID v4 IDs, WARN-verdict redaction, OffenderTracker,
   integrity monitoring, composite backend, observability + attestation types.

### Added (gap-close wave)
- **CompositeBackend port** (`src/composite.cyr`) — `merge_policies(base, overlay)` with stricter-wins semantics, `score_composite(outer, inner, policy)` returning the layered score with +5 defense-in-depth bonus, and `composite_exec(...)` for executing through an outer backend with a merged inner policy.
- **Observability types** (`src/observability.cyr`) — `HealthStatus`, `HealthState` enum, `health_probe(sandbox)`, `SandboxMetrics` struct (CPU/memory/PID/IO/wall fields; cgroup-backed populator pending), `sandbox_metrics_from_result`, `SpawnedProcess` handle for fire-and-forget execs.
- **Attestation types** (`src/attestation.cyr`) — `AttestationResult` + `AttestationTrust` enum (Contraindicated < Warning < None < Affirming), `attestation_is_acceptable(result, min_trust)`, `SgxAttestationReport` with `sgx_report_verify_structure` (MRENCLAVE/MRSIGNER hex + IAS signature length check; full cryptographic verify deferred to v3.0 sigil EAR helpers).
- **33 Cyrius modules total** — added composite.cyr + observability.cyr + attestation.cyr.

### Documentation
- **Benchmarks — Rust v2.0 vs Cyrius v3.0** (`benchmarks-rust-v-cyrius.md`) — apples-to-apples per-op comparison with honest commentary on where Cyrius is slower (unoptimized codegen tax) and where it's faster (no tokio startup on sandbox lifecycle).
- **Guides** (`docs/guides/`): getting-started (build → configure → execute), composite-backends (defense-in-depth merge rules), threat-tracking (intent scoring + OffenderTracker + decay tuning).
- **Worked examples** (`docs/examples/`): 4 progressive walkthroughs covering Noop, Process+audit, scanner verdicts with WARN redaction, offender tracking across execs.
- **rust-old removal readiness** (`docs/development/rust-old-removal.md`) — per-symbol audit confirming Cyrius coverage, pre-removal checklist, removal command.
- **Benchmark harness** (`tests/kavach.bcyr`) — 15 benches via `lib/bench.cyr` covering scoring, policy build, credentials, scanners, gate, lifecycle, audit.
- **349 tests** (was 326) — 23 new tests for composite merge + score, health probe, metrics, attestation trust ordering, SGX report structure.

### Feature closeout wave

Drains 5 of the 7 "ready" items from the internal roadmap; leaves
`FileInjection.mode` helper and `cyrius audit` for a future release.

- **UUID v4 IDs** — Sandbox, ScanFinding, and Quarantine entry ids are now 64-bit random values from `/dev/urandom` via new `util.cyr::rand_u64`. Monotonic counters removed. Collision probability across 2^32 entries is ~2^-32.
- **Secret redaction on WARN verdict** — `secrets_redact(text)` walks the text once, rewrites every secret-pattern span to `[REDACTED:CATEGORY]`, returns the cleaned cstr. `gate_apply` now invokes it on `stdout`/`stderr` when the verdict is WARN and `policy.redact_secrets == 1`.
- **OffenderTracker** — `offender_tracker_new/with_config/record/prune/agent_score/should_escalate/count`. Per-agent violation score accumulates with integer-only half-life decay (score × decay_factor^(age / half_window)). Defaults match the Rust original: 1h window, decay 0.5 per half-window, escalation threshold 3.0.
- **Sandbox integrity monitoring** — `check_integrity()` returns an `IntegrityReport{intact, checks[3], checked_at}` verifying PID namespace (`/proc/1/cmdline` not systemd/init), mount namespace (`/proc/mounts` no host `/home` without overlay), and user namespace (`/proc/self/uid_map` populated).
- **Integer-overflow guards completed (M1 closeout)** — new `checked_sum4` + `alloc_checked` wired through audit `_sign_input`/`_entry_to_jsonl`, quarantine `_qpath`/`_meta_jsonl`, and `oci_generate_spec`. Every multi-term allocation refuses negative sizes or anything over 64 MiB per single allocation.

### Changed
- **`QuarantineStorage.next_id` field retained for ABI** but no longer incremented. Entry IDs come from `rand_u64()` per `quarantine_store()` call.
- **349 tests passing, 0 failing**.
- **33 Cyrius modules**.

### Security
- **P(-1) hardening pass completed** — see [ADR-005](docs/adr/005-v2-hardening-pass.md). Fixes applied, with CWE/CVE analogs:
  - **Constant-time HMAC verification** (CWE-208, CVE-2016-2107 class) — `audit_entry_verify` now uses sigil `ct_eq` via new `util.cyr::ct_streq`. HMAC-signing-key extraction via verify-latency oracle is closed.
  - **Full RFC 8259 JSON escape** (CWE-116, CVE-2021-44228 class) — `oci_json_escape` now escapes all control chars 0x00–0x1F as `\uXXXX` with short forms for `\b\f\t\n\r`. Audit JSONL routes `event_type` + `payload` through it; quarantine metadata escapes `sandbox_id`. Log forgery via control chars in user-controlled strings is closed.
  - **Symlink TOCTOU on /tmp** (CWE-59, CVE-2024-21626 class) — container IDs include 16 random hex chars from `/dev/urandom`. `oci_prepare_bundle` uses mode 0700 + checks `sys_mkdir` returns; files via new `file_write_secure()` with `O_CREAT|O_EXCL|O_NOFOLLOW`. Symlink-preseed redirection of config writes is closed.
  - **Sensitive artifacts mode 0600** (CWE-276) — audit log + quarantine `.bin`/`.meta` + OCI/FC/SGX configs now created with mode 0600 (not stdlib default 0644). Audit log additionally `sys_chmod`-tightened after `file_append_locked`.
  - **Secret evidence redaction** (CWE-532) — `_evidence_copy` in scanner now keeps first 4 + `****` + last 4; full secrets never land in findings, audit logs, or quarantine files. Prefix preserves signal (`AKIA****…`) without leaking the secret.
  - **Argument smuggling via control chars** (CWE-88) — `backend_process.cyr::process_exec` rejects commands with any byte < 0x20 except tab. Newline-smuggled second tokens past the runtime guard are closed.
  - **HMAC key lifetime** (CWE-316, CVE-2019-1559 class) — new `audit_chain_close(chain)` calls sigil `zeroize_key` on the key buffer and clears the chain's pointer.
  - **Integer overflow guards** (CWE-190, partial) — new `util.cyr::checked_add` + `checked_mul`. `oci_json_escape` caps input at 1 MiB before the ×6 expansion.
- **32 new hardening-specific tests** added to `tests/kavach.tcyr` (constant-time comparator, JSON control-char escape, argument-smuggling rejection, overflow guards, redacted evidence, key zeroing).

### Added
- **All 10 backends registered** — Noop, Process, gVisor, OCI, WASM, SyAgnos, SGX, SEV, TDX, Firecracker. Dispatch table fully populated; ADR-002's extension pattern is fully demonstrated.
- **SyAgnos backend** (`src/backend_sy_agnos.cyr`) — docker/podman shell-out against the hardened AGNOS container image (`ghcr.io/maccracken/agnos:latest`), with Phylax scanner extending the secrets scanner to detect verity violations, nftables bypass, namespace escape, and mount-escape attempts.
- **SGX backend** (`src/backend_sgx.cyr`) — `gramine-sgx` with an auto-generated Gramine manifest. Requires `/dev/sgx_enclave`.
- **SEV backend** (`src/backend_sev.cyr`) — `qemu-system-x86_64` with SEV-SNP confidential-guest object. Requires `/dev/sev`.
- **TDX backend** (`src/backend_tdx.cyr`) — `qemu-system-x86_64` with tdx-guest object. Requires `/dev/tdx_guest`.
- **Firecracker backend** (`src/backend_firecracker.cyr`) — minimal microVM config.json + `firecracker --no-api --config-file`. Jailer/vsock/snapshot deferred.
- **WASM backend** (`src/backend_wasm.cyr`) — `wasmtime run` shell-out with fuel-based CPU metering (`--fuel`), memory limit (`--max-memory-size`), and directory preopens (`--dir`). Takes a `.wasm` file path as the command. Registers into the dispatch table.
- **OCI backend** (`src/backend_oci.cyr`) — `runc`/`crun` shell-out against the shared OCI bundle. Picks first available runtime from PATH. Same dispatch registration pattern as gVisor.
- **Shared OCI spec module** (`src/oci_spec.cyr`) — extracted from the gVisor backend: container-id generation, JSON escape, minimal runtime spec v1.0.2, bundle mkdir, and cleanup (unlink config.json, rmdir rootfs/, rmdir bundle/). Both gVisor and OCI backends call into this.
- **Bundle cleanup on exit** — `oci_cleanup_bundle(bundle)` called after every exec regardless of outcome. Prevents `/tmp/kavach-gvisor-*` and `/tmp/kavach-oci-*` accumulation.
- **gVisor backend** (`src/backend_gvisor.cyr`) — OCI bundle generation + `runsc run` + auto-cleanup. Registers into the dispatch table via `backend_gvisor_register()`. Proves ADR-002's "3-line extension" pattern: same dispatch slot layout, different `exec_fn`.
- **`path_exists` + `which_exists`** — real implementations via `access(2)` syscall. Enables meaningful `backend_is_available()` probes and `resolve_best_backend()` ranking.

### Fixed
- **`cyrius.toml` sigil path** — switched from `path = "../sigil"` to
  absolute path to work around a `cyrius deps` bug where relative `path`
  entries produce broken symlinks in `lib/`. Symptom was
  `undefined function 'hmac_sha256'` despite successful dep resolution.
  Fix is temporary; file upstream for cyrius 4.4.0.: `error`, `util`, `backend`, `policy`, `scoring`,
  `lifecycle`, `scanning_types/_secrets/_code/_data/_gate/_runtime/_threat`,
  `audit`, `credential`, `quarantine`, `backend_dispatch/_noop/_process`,
  `sandbox_exec`
- **Function-pointer dispatch table** for backends — O(1) lookup, O(3-line)
  extension cost. See [ADR-002](docs/adr/002-backend-dispatch-fnptr-table.md).
- **Fixed-point threat scoring** — intent_score is `_x1000` (0..1000). See
  [ADR-003](docs/adr/003-fixed-point-threat-scoring.md).
- **HMAC-SHA256 audit chain** via [sigil](https://github.com/MacCracken/sigil) ≥ 2.1.2
- **End-to-end demo** (`./build/kavach`): backend dispatch → gate → threat →
  audit, writes `/tmp/kavach-demo.audit` with linked HMAC chain.
- **Architecture docs**: [overview](docs/architecture/overview.md) +
  4 ADRs + README rewrite for the Cyrius edition.
- **Integration tests**: real `/bin/echo` fork+exec via PROCESS backend;
  full scanner pipeline validated with synthetic inputs.

### Changed
- **Language**: Rust 2021 → Cyrius 4.0.0+
- **Async → sync**: all exec paths are synchronous in v3.0. See
  [ADR-004 §1](docs/adr/004-deferred-features.md).
- **Build tool**: `cargo` → `cyrius build`
- **Dependency model**: `Cargo.toml` → `cyrius.toml`; binary deps via sigil
- **Test runner**: `cargo test` → `cyrius test tests/kavach.tcyr`
- **Module layout**: nested `src/<module>/mod.rs` → flat `src/<module>.cyr`

### Deferred — see [ADR-004](docs/adr/004-deferred-features.md)
- 8 of 10 backends (Noop + Process shipped; slots reserved for the other 8)
- Seccomp / Landlock / cgroups kernel-level enforcement hooks
- HTTP credential proxy (direct env/file/stdin injection shipped)
- OffenderTracker (per-exec threat classification shipped)
- Sandbox integrity monitoring (`/proc` readers)
- Secret redaction on WARN verdict
- UUID v4 (monotonic counters shipped — audit HMAC covers trust boundary)
- Full PCRE regex (literal-prefix + char-class matchers shipped for all
  distinctive secret/data patterns)

### Removed
- `rust-old/` contains the entire v1.x Rust source (25,935 lines) preserved
  for reference. Will be deleted in v3.0 once port reaches feature parity.
- Cargo workspace, Makefile, `deny.toml`, `rust-toolchain.toml` —
  replaced by `cyrius.toml`.

---

## [2.0.0] — 2026-04-02 (Rust, superseded by 3.0.0 Cyrius port)

### Added
- **Firewall types in agnosys** — `TrafficDirection`, `Protocol`, `FirewallAction` enums, `FirewallRule` and `FirewallPolicy` structs with constructors, `apply_firewall_rules()` function, nftables ruleset rendering
- **`sandbox_core` module enabled** — unblocked by agnosys firewall API; `#[cfg(feature = "agnostik")]` now compiles and links
- **Delegation depth limit** — capability token delegation chains capped at 5 levels to prevent unbounded chains
- **Process substitution detection** — `<(` and `>(` patterns added to code scanner shell metacharacter group
- **`shell_words()` validation** — now returns `Result` and rejects unclosed quotes instead of silently accepting malformed input
- **Namespace check fail-safe** — `is_in_separate_namespace()` returns `true` (assume isolated) when namespace inodes are unreadable, preventing false-negative escape verdicts
- **Exec timeout enforcement** — `child.wait()` now bounded by remaining timeout budget; prevents zombie processes hanging indefinitely after I/O completes
- 5 new tests: unclosed quote rejection, process substitution detection, delegation depth, cascade revocation, namespace fail-safe

### Changed
- **Dependencies updated** — hmac 0.12→0.13, sha2 0.10→0.11, nix 0.29→0.31, seccompiler 0.4→0.5, oci-spec 0.7→0.9, wasmtime 42→43, criterion 0.5→0.8, libc 0.2.183→0.2.184
- **HMAC `KeyInit` import** — adapted `scanning::audit` for hmac 0.13 API change
- **`deny.toml`** — added `GPL-3.0-only` and `CDLA-Permissive-2.0` to license allowlist
- **agnos-common workspace license** — corrected from deprecated `GPL-3.0` to `GPL-3.0-only`
- Dependency count reduced from 513 to 448 crates

### Fixed
- 6 collapsible-if clippy warnings in `v2.rs` and `credential_proxy.rs`
- 2 collapsible-if clippy warnings in `sandbox_core.rs` teardown

### Security
- P(-1) scaffold hardening audit completed — 13 findings across security, correctness, and performance
- 872 tests passing (up from 561 at v1.0.0)

## [1.0.0] — 2026-03-25

### Added
- **TDX backend** (`Backend::Tdx`) — Intel Trust Domain Extensions, 10th backend variant (strength 85)
- **Backend auto-selection** — `Backend::resolve_best()` ranks by strength; `resolve_min_strength()` filters by minimum
- **`SandboxPool`** — pre-warmed sandbox pool with `claim()`/`replenish()` for fast startup
- **`CompositeBackend`** — stack isolation layers with policy merging (stricter-wins, intersected allowlists, +5 scoring bonus)
- **`Backend::FromStr`** — parse backend names case-insensitively, returns `KavachError`
- **`SandboxPolicy::from_preset()`** — parse policy preset by name
- **Code scanner** (`scanning::code`) — 25 pattern groups: command injection, exfiltration, privilege escalation, supply chain, obfuscation, filesystem abuse, crypto misuse
- **Data scanner** (`scanning::data`) — PII (Visa/MC/Amex/IBAN, phone, IPv4) and compliance (HIPAA, GDPR, PCI-DSS, SOC2)
- **Threat classifier** (`scanning::threat`) — intent scoring (0.0-1.0), 7 kill-chain stages, co-occurrence amplification, 4-tier escalation
- **Repeat offender tracker** — rolling window + time decay + per-agent scoring
- **Quarantine storage** (`scanning::quarantine`) — file-based with metadata sidecar, approval/reject workflow
- **Audit chain** (`scanning::audit`) — HMAC-SHA256 append-only log with chain verification and tamper detection
- **Runtime guards** (`scanning::runtime`) — fork bomb detection, 15-path sensitive blocklist, 26-command blocklist, shell metacharacter detection, time anomaly checks
- **Sandbox integrity monitoring** — PID/mount/user namespace isolation verification
- **Entropy-based secret detection** — Shannon entropy > 4.5 on unrecognized high-entropy strings
- **Multi-scanner gate** — ExternalizationGate runs secrets + code + data scanners on every exec
- **HTTP credential proxy** (`credential::http_proxy`) — transparent proxy on 127.0.0.1, Authorization header injection, CONNECT tunneling, host allowlist
- **SEV attestation** — `SevAttestationReport`, `SevAttestationPolicy`, `SevGuestPolicy` with composable bit flags
- **SGX attestation** — `SgxAttestationReport`, `SgxAttestationPolicy`, sealed data API (`SealedData`, `SealKeyPolicy`)
- **Unified attestation** (`backend::attestation`) — `Attestable` trait, `AttestationResult`, EAR conversion for Veraison/IETF RATS
- **Phylax scanner** (SyAgnos) — verity violation + nftables bypass + namespace/mount escape detection
- **Image managers** — `SyAgnosImageManager` and `OciImageManager` for pull/build/list
- **Firecracker** — vsock communication, snapshot/restore, network TAP with iptables isolation
- **Dependencies** — `hmac` v0.12, `sha2` v0.10, `ear` v0.5 (optional), `sigstore` v0.13 (optional)
- **Infrastructure** — `scripts/bench-history.sh`, `make semver`, overhead benchmark, `.cargo/audit.toml`

### Changed
- **Seccomp blocklist** expanded from 14 to 17 entries (added `io_uring_setup`, `io_uring_enter`, `io_uring_register`)
- **Audit chain** upgraded from SipHash to cryptographic HMAC-SHA256
- **`AttestationTrust` ordering** — now `Contraindicated < Warning < None < Affirming` (higher = more trusted)

### Fixed
- Zombie process leak on I/O error path in `execute_with_timeout`
- `eprintln!` in pre_exec replaced with `libc::write(2)` for async-signal-safety
- All `tracing::*` calls removed from post-fork path (namespaces, landlock, capabilities)
- iptables rule ordering — ACCEPT ESTABLISHED before DROP in TAP config
- IP overflow in `TapConfig::for_vm()` for > 60 VMs
- Gate stdout/stderr boundary — newline separator prevents false positives
- SGX seal/unseal — direct tool invocation instead of shell command
- Vsock CONNECT response validation
- Audit chain — `sorted_json` propagates errors instead of swallowing
- HTTP proxy — CRLF sanitization, 8 KiB request line cap, exact/suffix host matching
- Composite network allowlists intersected (not unioned)
- `cgroups.rs` — `.unwrap()` replaced with `.unwrap_or()`

### Performance
- Seccomp BPF cache — 61-71x faster filter retrieval via `LazyLock`
- Capabilities cache — `OnceLock` eliminates 5 `/proc` reads per exec
- UTF-8 zero-copy — `lossy_utf8()` avoids 1 MiB copy for valid output
- Cow redact — `SecretsScanner::redact()` returns `Cow<str>`, zero-copy when clean
- Gate caching — `ExternalizationGate` created once per sandbox
- Policy clone optimization — `LandlockParams` extracts only needed fields; rlimits use raw scalars
- Code scanner patterns pre-lowercased, no per-match allocation
- `resolve_min_strength` scores each backend once via `filter_map`

### Security
- `#[non_exhaustive]` on all 18 public enums and key structs
- `#[must_use]` on ~35 pure functions
- `#[inline]` on ~12 hot-path functions
- `// SAFETY:` comments on all 4 unsafe blocks
- All public items documented (0 `missing_docs` warnings)
- 561 tests across 35 source files

## [0.22.3] — 2026-03-22

### Changed
- Version bump for stiva 0.22.3 ecosystem release

## [0.21.4] — 2026-03-21

### Fixed
- aarch64 Linux build — legacy syscalls mapped to modern equivalents via `#[cfg(target_arch)]`
- cargo-deny license failure — added `MPL-2.0` for `sized-chunks` (wasmtime)
- Release workflow packages platform binaries as `kavach-{version}-{arch}.tar.gz`

## [0.21.3] — 2026-03-21

### Added
- `#[derive(Debug)]` on all backend structs
- `#[must_use]` on `Backend::is_available()` and `Backend::available()`
- 39 tests (error.rs, gVisor, OCI, exec_util)
- Benchmark history log

### Changed
- Extracted `execute_with_timeout()` — eliminated ~250 lines of duplication across 7 backends
- `which_first()` returns `&str` instead of allocating

### Fixed
- OCI backend missing `#[derive(Debug)]` with `--features full`

### Performance
- `secrets_redact` 2.4x faster (single-pass replacement)
- LazyLock regex caching
- `shell_words()` pre-allocates capacity

## [0.21.2] — 2026-03-21

### Added
- Benchmark suite — 23 benchmarks
- Adversarial integration tests — 30 tests

## [0.21.1] — 2026-03-21

### Added
- gVisor and OCI backends
- Health monitoring, sandbox metrics, OCI spec generation, Firecracker config

## [0.21.0] — 2026-03-21

### Added
- Initial release — Backend trait, 7 backends, strength scoring, policy engine, credential proxy, secrets scanner, externalization gate, lifecycle FSM
