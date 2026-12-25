# ADR-012 — User ids and agent ids: a userland identity surface, and how a capability check names the caller

**Status**: Proposed. Nothing here is built. [Open questions](#open-questions) lists what the operator has to settle.
**Date**: 2026-12-10
**Version**: unassigned

## Context

The operator ruled on 2026-12-10 (agnosticos
[`identity-and-authorization-model.md`](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/identity-and-authorization-model.md),
the block at the top):

1. shakti, the sudo-class tool, is an agnos target.
2. Users and agents have separate ids, and privilege runs on them.
3. The ids are userland identities, rooted in sigil and enforced by kavach. The agnos kernel gets no uid or gid, no
   credentialed exec, no `setuid` and no `capset`, and `getuid` keeps returning 0.

So kavach has to answer "may this id do this?", and it cannot ask the kernel who is calling. Read from source on
2026-12-10, this is what there is to build on:

| Piece | Today |
|---|---|
| kavach 3.14.9 | No check takes an id. Its "capabilities" are Linux `CAP_*` bits (`config_capabilities`). On agnos every confinement primitive answers not-supported or fails closed. |
| t-ron 2.2.5 | Policy is keyed by an `agent_id` string the embedder passes in. "t-ron does not authenticate it" (`src/middleware.cyr`). |
| daimon 2.5.6 | An agent's id is a counter that starts at 1 in each daimon process, so it repeats after a restart. Its API authenticates no caller (its roadmap's 2.6.x). |
| agnostik 2.0.0 | `AgentId` and `UserId` are both a 16-byte UUID with one shared representation, so either parses as the other. |
| sigil 3.14.0 | Ed25519 signing, a keyring with rotation and signed issuance, a revocation list. |
| libro 2.11.3 | A hash-linked chain whose entries carry one `agent_id` string and no user field. |
| avatara 2.17.0 | Its "overlay" is a typology read off an archetype. It holds no user record, although the identity plan describes a user's "avatara overlay". |

And this is what the agnos kernel (1.57.19, `docs/development/agnos-userland-abi.md`) offers:

| Fact | Consequence |
|---|---|
| A `chan_op`#97 endpoint works only for the process that owns it. The kernel compares the owner's pid and its incarnation on every operation, and an inherited copy is refused. | Whoever holds one end knows exactly which process is on the other. |
| An endpoint reaches a process in two ways: the process minted it, or its parent placed it at birth with `CH_ENDOW`. `CH_HANDOFF` is reserved and not implemented. | Identity has to be given at spawn. It cannot be fetched later. |
| `CH_ENDOW` arms **one** endpoint per child. | A process born with a terminal or a display connection cannot also be born with an identity channel. |
| 16 processes and 16 channels for the whole machine; 64-byte records; a 64-record inbox from which `CH_SEND` drops the oldest record when it is full. | A channel per process is not affordable, and a sender must never run ahead. |
| Every process is uid 0 and file modes are stored but decide nothing (`planning/ipc.md`, "Identity"). shm buffers have no owner. | A file proves nothing by where it is or who owns it. Only a signature does. |
| PID 1 is a kernel function, `kybernet()` in `kernel/user/init.cyr`. It runs one program, `/bin/agnsh`, and waits for it. The kybernet repo has no agnos target. | Every process on agnos today descends from the shell. |

## Decision

### 1. An id is a kind and 16 bytes

An id is `user` or `agent` plus agnostik's 16-byte UUID, written `user:<uuid>` or `agent:<uuid>`. The kind is part of
the id everywhere it is stored, sent, compared or logged, because the UUID alone does not say which it is. Names are
labels in the id's record. They may change, and no check uses one.

There is no third kind. A system service (daimon, the compositor, ark's daemon) runs under an agent id of agnostik's
type `Service`, owned by the device and not by a user.

Each id has one **identity record**:

- **both kinds**: the id, a name, a state (`active` or `retired`), a revision number, the grants (§5);
- **a user**: the user's sigil public key, which is also their identity to the network;
- **an agent**: its type, its **owner** (a user id, or the device), and the id that created it.

Records are signed with the **device key**, a sigil Ed25519 key. The signature is what makes a record real on a system
where any process can write any file. Rotating a user's key writes a new revision under the same id. An id is never
reused and a record is never deleted: a retired id stays readable for the audit trail, and an agent whose owner is
retired is refused.

### 2. Where an id comes from

- **A user id** is created at install (agnova), or later by an action that needs `identity.manage` (§5). Recognition,
  meaning a switch-user pick today and avatara's ambient signals one day, **selects** which user id a session gets. It
  never creates one and never adds a grant. Stronger recognition does not buy more authority.
- **An agent id** is created when the agent is created, by whoever runs agents. That is daimon, and the id replaces its
  per-process counter. The owner is the user who asked for the agent. An agent that creates an agent passes on its own
  owner, and can grant no more than it has.

With one user on the machine, the session gets that user's id with no question asked. This design adds no login.

### 3. The identity authority is the root of the process tree

One process holds the device key, the records and the decisions: the **identity authority**. It must also be the process
that starts sessions and services, because on agnos only the parent can give a child its identity channel. So it is the
first userland process, and the shell becomes its child.

kavach supplies the authority as a module, not as a daemon of its own. The identity plan gives "PID 1 sets up the
user-session context" to kybernet, so **kybernet's agnos build hosts it**. That build does not exist yet. Until it does,
a small host in kavach's tree stands in: the authority, one session shell, nothing else. It takes the `/bin/agnsh` slot
the kernel runs, as daimon's guest test already does, so no kernel change is needed.

The authority is small on purpose: fixed-size records in, no parsing of anything richer than a length-checked string.

### 4. A process proves its id by the channel it was born with

Before the authority spawns a process it mints a channel, binds its own end to an id, and endows the other end into the
child. From then on, whatever arrives on that end came from that one process. This is daimon's ADR-005 ("identity is by
construction") applied to the whole system.

- **The caller never says who it is.** A request carries no claim of the sender's id. The environment variable
  `AGNOS_IDENT_FD` names the descriptor, and a process that lies about it only breaks its own channel.
- **Only a voucher may name another id, and only one it created.** daimon's agents keep the single channel they have, to
  daimon. When agent A needs a check, daimon asks on its own channel and names A. The authority accepts that only if A's
  record says daimon created it, and it logs both ids. Compromising daimon therefore exposes the agents daimon runs, and
  no user and no other service.
- **No channel, no id.** A child does not get its parent's id. A process with no identity channel is answered
  `NO_IDENTITY`, which is a refusal.
- **The id ends with the process.** The kernel closes the endpoint at death, and a recycled pid is a different
  incarnation. If the authority dies, every check is refused.

| Process | Started by | Channel at birth | Runs as |
|---|---|---|---|
| the console shell | the authority | identity | the session's user |
| daimon, aethersafha | the authority | identity | its own `Service` agent id |
| an agent | daimon | daimon's agent channel | its agent id, vouched by daimon |
| an elevated command | shakti's broker | identity, to the broker | the caller's id, with one elevation (§8) |
| any other program a shell starts | the shell | none | no id |
| a window client | aethersafha | setu | no id |
| a shell in a terminal window | puka | the terminal | no id, until a child can be endowed with two channels |

The last row is a real limit: in v1 a desktop terminal cannot elevate. It needs either a second endowment (as
`exec_redirect`#62 grew from one pair to four in agnos 1.57.6) or `CH_HANDOFF`.

On Linux the client speaks the same protocol over a `socketpair` inherited at spawn, as daimon's agents do. That arm
lets the suite run on a host. It does not replace shakti's uid model there.

### 5. Grants, and the check

A **grant** lets an id use a capability. Capabilities are names in a table kavach owns. In the API the word is *grant*,
because *capability* already means a Linux `CAP_*` bit in kavach's public names.

A grant has a **mode**, and may have a scope (a path prefix, a host name):

- `held` — allowed, with no question;
- `ask` — allowed after a confirmation (§6) for this one action;
- no grant — denied.

The table also sets a **floor** per capability and kind, the least strict mode a record can give. A record cannot set
`held` where the floor is `ask`. The floor is the `irreversible` flag of the L4 plan. The first set takes L4's default
list, and the two operations agnos guards today with a constant any process can send:

| Capability | User floor | Agent floor | Enforced by |
|---|---|---|---|
| `package.install`, `package.remove` | ask | ask | ark |
| `disk.write_raw` | ask | ask | agnova, before `blk_open`#76 arms writes |
| `system.write` (files under `/bin`, `/etc`, `/boot`) | ask | ask | the elevated tool, through shakti |
| `service.control` | ask | ask | kybernet |
| `identity.manage` (ids, grants, signed policy) | ask | ask | the authority |
| `data.other_user` | ask | ask | whoever decrypts the data |
| `payment.sign` | ask | ask | the wallet |
| `power.control` | held | ask | kybernet, before `reboot`#13 |
| `file.delete` (outside the agent's working directory) | held | ask | daimon's tools, agnoshi's AI lines |
| `net.external`, `message.send` | held | ask outside its scope | daimon's tools, hoosh |

`power.control` is `held` for a user because the operator ruled on 2026-11-02 that a typed `reboot` asks nothing
(agnoshi ADR-011).

**An agent's effective mode is the stricter of its own grant and its owner's**, worked out at the check. Taking a grant
from a user takes it from all their agents at once.

The **enforcer**, the process about to do the thing, calls the check:

```
kavach_grant_check(client, capability, action, action_len)
    -> KAVACH_GRANT_ALLOW | KAVACH_GRANT_DENY | KAVACH_GRANT_NO_IDENTITY | KAVACH_GRANT_UNAVAILABLE
```

`ALLOW` is the only answer that permits. A closed channel, a timeout, a malformed reply and an unknown capability name
are all refusals. `action` is the text a person would be asked about (`install ark:foo 1.2.0`), at most 512 bytes; a
longer one is refused, never cut. On the wire a request is a 64-byte header and up to eight records of text. A client has
one request outstanding, so the inbox can never overflow.

A voucher uses `kavach_grant_check_for(client, agent_id, …)`.

**t-ron stays in front.** t-ron decides whether this agent may call this tool from this provenance. kavach then decides
whether the id holds the capability the tool needs. Neither replaces the other. t-ron's `agent_id` becomes the text form
of the id, supplied by daimon, and its external-origin tag travels in the request so that the prompt can show it.

### 6. Confirmation

This is the L4 confirmation token and the identity plan's Layer 4. It shows that a person at the machine means this one
action. It is not a login and it is not a password.

- **The authority asks, on a path the requester is not on.** At the console, it flushes typeahead (`console_mode`#110),
  prints the prompt and reads the answer itself. On the desktop the compositor presents the prompt, since it owns the
  keyboard and the screen; that is a later bite, and until then a desktop request is refused and says why. An answer
  relayed by the requester is never accepted.
- **The prompt says who, what and why it is being asked**: the id's kind and name (for an agent, its owner too), the
  capability, the action text with control bytes escaped, and whether external content triggered it.
- **The user types a short random code shown in the prompt.** A code and not `y`, so that a stray or buffered key cannot
  approve. A code and not a password, because any process on agnos can read console keys (`kbscan`#42 ignores who owns
  the line). A code that is used once is worth nothing to a listener. agnos has no call that injects keystrokes, so a
  listener cannot answer either.
- **No token leaves the authority.** The result of a confirmation is the answer to that one check. There is nothing to
  copy, replay or put in an LLM's context. "Single use" and "bound to the action" hold by construction.
- **An agent's request asks its owner.** Holding the grant and making the request is the agent's half; the person at the
  console gives the other half.
- **Bounds**: one prompt at a time. 60 s to answer, and no answer is a denial. After three denials or timeouts in ten
  minutes, that id is refused without a prompt until the ten minutes pass, so an agent cannot wear a person down.

A hardware key is a second way to answer the same prompt, for a later release.

### 7. Audit

Every decision on an `ask` capability, every denial, every elevation and every change to a record is one entry on a libro
chain, `/var/log/agnos/audit/identity.jsonl`. The authority is its only writer.

- `source` is `identity`. `action` is a dotted verb: `grant.allow`, `grant.deny`, `confirm.refused`, `elevate.begin`,
  `elevate.end`, `record.change`.
- libro's `agent_id` slot holds the actor's full id, `user:` or `agent:`. The kind prefix makes that unambiguous, and
  `chain_by_agent` finds either.
- `details` holds the owner, the voucher, the capability, the action text and its SHA-256, the mode that applied, how it
  was confirmed, the provenance tag, and the elevation number.

**The entry is written and `fsync`ed before the answer goes out. If it cannot be written, the answer is a denial.** Uses
of `held` grants are not logged one by one; an enforcer that wants them logged already has its own chain.

kavach's HMAC chain (`src/audit.cyr`) keeps recording sandbox runs, unchanged.

### 8. Elevation

shakti ([its ADR-012](https://github.com/MacCracken/shakti/blob/main/docs/adr/012-agnos-backend.md)) runs a command that
does not call kavach itself, or whose rules live in shakti's policy. The authority gives it two operations, accepted only
on a channel to a broker the authority started:

- `kavach_elevate_begin(client, capabilities, action, confirm)` — checks every capability against the caller's id. If any
  of them is `ask`, or `confirm` is set, it asks once for the whole command line. It then writes the audit entry and
  opens an **elevation**: the caller's id, those capabilities, one process.
- `kavach_elevate_end(client, status)` — records the exit status and closes it.

Inside an elevation, a check for one of its capabilities is allowed without a second prompt and logged under the
elevation's number. **The id does not change.** An elevated command still runs as the person or agent who asked, and the
audit trail never says "root".

### 9. Packaging

- `src/identity.cyr`: ids, records, grants, the evaluation, the authority's request handler.
- `src/identity_client.cyr`: the client, with an agnos arm (channel) and a Linux arm (socketpair). A `[lib.identity]`
  bundle carries only this, as `[lib.confine]` does for confinement, so ark does not link the sandbox.
- Names are `kavach_ident_*`, `kavach_grant_*` and `kavach_elevate_*`, prefixed from birth (the 4.0.0 item).
- The library gains no dependency. The host passes in a function that writes an audit entry, so libro is the host's
  dependency, as it already is kybernet's.

## What this stops, and what it does not

**On agnos today nothing in the kernel makes a process ask.** Any program can open any file, arm raw disk writes and
reboot. A check binds the programs that call it.

| Threat | Stopped? |
|---|---|
| An agent whose model is fully taken over by injected text | **Yes**, for every tool that checks. A model acts only through tools, its id comes from daimon and not from its words, and it cannot type the code. This is the attack L4 exists for. ⚠ A tool that runs arbitrary programs without a check turns this row into the fourth one. |
| A process claiming another's id | **Yes.** The kernel enforces endpoint ownership. |
| A forged or edited record or policy file | **Detected**, as long as the device key is not read off the disk (see the open questions). Putting an old signed copy back is detected only by comparing its revision with the audit chain. |
| A native program, run by the user, that does not ask | **No.** It calls the kernel directly. |
| A native program that draws over the prompt (`blit`#39 is open to all) while its own request is pending | **No.** The code does not help if the description above it is replaced. |

What is enforced at spawn today is real but narrow: a child's descriptors (`SPAWN_F_CLEANFD`), its channels (endowment),
and its memory and CPU (`spawn_limits`#107). No document should say more than this until the last two rows change.

## Consequences

- An audit entry names a person or an agent on every elevated action, and "who" survives a restart.
- The kernel is unchanged. The one thing this would like from agnos, a second endowment, is about channels, and it widens
  coverage to desktop terminals.
- The authority is a single point of failure. If it dies, nothing can elevate until the session restarts, and recovery is
  the kernel's emergency shell.
- The shell stops being the first userland process. That is a boot change in the kybernet host, and it costs one of 16
  process slots.
- Every tool that should check has to be changed to. The L4 phases (shadow, audit-only, enforce) apply per capability, so
  ark does not start refusing on the day the authority ships.
- Two ids that differ only in kind are different ids. A policy that names a user does not match that user's agents.

## Alternatives considered

- **A credential in the kernel** (uid, gid, `setuid`, a credentialed exec, `capset`). Ruled out by the operator.
- **Signed bearer tokens the caller presents.** Rejected. On agnos a token in a file or an environment is readable by any
  process, so it needs an owner check, which is the problem again.
- **Each program checks itself against the signed records.** Rejected. A program that decides its own answer is not
  checked, and nothing would own the prompt or the audit chain.
- **A loopback TCP service.** Rejected. Any process may connect, and `sock_peer`#106 gives an address and no process.
- **Matching the sender's pid against `proclist`#99.** Rejected. Pids are recycled, and the record carries no
  incarnation.
- **A separate authority daemon that kybernet starts.** Workable, but kybernet would have to relay every request, since
  it and not the daemon is the parent of the sessions. That costs a slot and puts a relay in PID 1 for no gain in trust.
  Reconsider when `CH_HANDOFF` exists.
- **Putting it in daimon.** Rejected. AGNOS must stand with no AI running, and user ids cannot depend on the agent host.
- **`y/N` at the prompt.** Rejected for the buffered-key reason in §6.

**Prior art.** In Genode a session's label is assembled by the components that route the request, so a server reads a
path its client could not write; the voucher rule here is the short form of that. In Plan 9 a userland process,
`factotum`, vouches for a user, and through `cap(3)` hands another process the right to become them. `cap(3)` changes the
kernel's user id and this does not. systemd's `run0` keeps the authentication prompt off the terminal where it can.

## Open questions

Each has a recommended default, which is what the text above assumes.

1. **Who is the first userland process on agnos?** Recommended: kybernet's agnos build, with kavach's authority inside
   it, and the small stand-in host until then.
2. **What makes a native program ask?** Nothing today. Closing that needs the kernel to refuse some calls to some
   processes. That could be done with no id in it, set by the parent at spawn and only ever narrowing, as
   `spawn_limits`#107 is. This ADR does not propose it. The question is whether something of that shape is inside the
   ruling, or whether the checks stay cooperative for native code by decision.
3. **The confirmation primitive** (also kavach 3.16's open decision). Recommended: the typed code, with a hardware key
   later.
4. **Who is asked when an agent acts** (question 8 of the identity plan). Recommended: the owner, once, with the agent
   named in the prompt.
5. **Are services agents?** Recommended: yes, of type `Service`, owned by the device. The ruling names two kinds of id,
   and this keeps it at two.
6. **Where does the device key live before encryption at rest exists?** Recommended: on disk, unsealed, and documented as
   forgeable by native code. Sealing it behind a boot passphrase would add a login and stop nothing that question 2
   leaves open. Seal it when Layer 1 lands.
7. **May we ask agnos for a second endowment per child?** Recommended: yes, as an ordinary channel-band request. Without
   it, desktop terminals cannot elevate.
8. **Which release?** Recommended: ahead of 3.16, whose gate needs an id to name. The roadmap lists it unslotted.

## References

- agnosticos: `docs/development/planning/identity-and-authorization-model.md` (Layers 3 and 4, question 8),
  `docs/development/planning/agent-injection-defense.md` (L4).
- agnos: `docs/development/agnos-userland-abi.md` (rows 43, 62, 76, 96, 97, 99, 107, 110; §4.8),
  `docs/development/planning/ipc.md` §9.3, `kernel/core/syscall.cyr` (`chan_auth_as`, `chan_place_into_child`),
  `kernel/user/init.cyr`.
- daimon ADR-005 and ADR-007; agnoshi ADR-011; t-ron `src/middleware.cyr`.
- Genode Foundations,
  [the init component](https://genode.org/documentation/genode-foundations/25.05/system_configuration/The_init_component.html);
  Plan 9 [`cap(3)`](https://man.aiju.de/3/CAP);
  [`run0(1)`](https://www.freedesktop.org/software/systemd/man/latest/run0).
