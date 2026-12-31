# ADR-014 — The wasmtime a program names, and why kavach does not look in PATH

**Status**: Accepted
**Date**: 2026-12-31
**Version**: v3.14.11

## Context

The WASM backend runs the `wasmtime` program. It looked for one in `/usr/local/bin`, `/usr/bin` and `$HOME/.cargo/bin`, while the
comment beside it and the error said "PATH". A game cannot ask its players to install wasmtime, and wants its scripts to run on the
version it was tested with ([issue](../development/issues/archived/2026-12-30-a-wasmtime-of-the-programs-own.md), from kiran). So a
program needs a way to say which one, and the words have to be true: either PATH is looked at, or nothing says so.

On this backend wasmtime *is* the boundary. Whoever chooses that file chooses what holds the guest, or that nothing does.

## Decision

**A program can name one: `wasm_binary_set(path)`.** This one and no other.

- **Checked once, and then held.** The path must be absolute, and the file is opened and checked as `kv_exec_pin` does for every
  binary (ADR-005 § H4): a regular file with an execute bit. Every other pin is made for one exec. This one is kept, and each run
  gets a descriptor of the same open file, so what runs is what was checked, whatever is put at the path afterwards. Its device
  and inode are compared before each run, because a consumer that closes every descriptor it does not know, as one becoming a
  daemon does, leaves the number to the next file it opens. The time it was made is compared too: a file that is replaced and
  closed is gone, and ext4 gives its inode's number to the next one. A file system that keeps no such time leaves the first two.
- **A refusal leaves none.** After a name that cannot be used, the backend is unavailable until another is given. It does not fall
  back to the system's: the program said which one it trusts, and a different wasmtime is a different boundary.
- **0 takes the name back.**

**PATH is not looked at, and the comment and the error no longer say so.** It was weighed against the threat model in
[SECURITY.md](../../SECURITY.md):

- PATH belongs to whoever starts the program, and kavach is asked to hold a guest for the program, not for its caller. A
  service with more rights than its caller, a game started from a launcher or a shell inside an unpacked archive, would take its
  boundary from an environment variable. An entry may be relative or empty, which is the working directory, or a folder others
  can write to; pinning closes the time between the check and the exec, and does nothing about the wrong file being found.
- The stdlib's `path_which` answers with some care (absolute entries only), but nothing can tell a caller's entry from an
  administrator's.
- Every other runtime kavach starts (runc, crun, runsc, docker, qemu, firecracker) is looked for in fixed folders of the system,
  which only root writes. One backend finding its boundary another way would have to be remembered by everyone who reasons
  about it.
- What it would give is small now. A program that wants the user's own wasmtime can look in PATH itself, and name what it finds:
  then that choice is in the program that answers for it.

**`$HOME/.cargo/bin` stays**, though HOME is an environment variable as well, because consumers rely on it. It is narrowed to an
absolute HOME: through 3.14.10 a relative one gave a relative path, which cannot be pinned and is exec'd by whatever the working
directory holds. A program that does not want it names its wasmtime.

**Not checked**: who may write to the file or its folder. A file system without Unix modes, as a games drive formatted for
Windows is, shows every file as writable by all, so the check would refuse what it is for. Nor the version.

## Consequences

- A program that brings its own wasmtime calls `wasm_binary_set` once, before its first run, and its modules run on that one on
  every machine.
- An update that replaces the file takes effect when the program is started again. Until then its modules run on the old one.
- A policy with landlock names wasmtime to the kernel by its path. If another file is there by then, the held one is not in the
  ruleset, and the run fails closed (127).
- On Windows nothing is looked for: a program has to name one ([ADR-015](015-the-wasm-profile-and-windows.md)).
- The other backends' errors still say "not found in PATH" for a search in fixed folders. That is as untrue as it was here, and
  is left to a release that touches them.
