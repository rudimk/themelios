# Phase 9 — Testing and benchmarks (plan, v2 — after three adversarial review passes)

**Deliverable:** make ThemeliOS's failure behaviour *observable*, then measure what is
actually measurable.

> ### Revision note — v2
>
> v1 was reviewed along three lenses (codebase grounding, technical feasibility, and
> falsifiability/loopholes). **All three returned REVISE.** Eleven v1 claims were false,
> including both of the architecture predicates 9.1 was built on, the dependency arrow
> between its first two sub-phases, and the acceptance criterion of the sub-phase that
> would have been written first — which passes against an unmodified kernel.
>
> One v1 sub-phase is **cut** (the uaccess fixup) because the window it closes is
> already closed by construction, so the mechanism would have had no reachable trigger
> and could not have been mutation-tested. One is **split into four**, because the
> ring-3 payload pipeline it needs was allocated zero words and is comparable in size to
> 8.5c.
>
> Everything corrected is recorded in **Corrections from v1** at the foot of this file
> rather than quietly overwritten. The Phase 8 plan established that convention for the
> same reason: a plan that silently repairs itself teaches nobody which kind of claim to
> distrust. The single most useful entry is C7 — a quotation v1 attributed to the source
> and which is not in it, copied from `CLAUDE.md` instead of read from the file, inside
> the document whose invariant 4 forbids exactly that.

## Why the phase is ordered the way it is

The roadmap's Phase 9 asks for

> Security and isolation tests (capability violations, unauthorized memory access,
> process escape attempts — **all must fail cleanly**)

and **nothing in ThemeliOS fails cleanly.** A fault raised by ring 3 halts the machine on
both architectures. Verified from source, not from the trackers:

- **amd64** (`arch/x86_64/idt.rs:488-500`): `if vector == 3` returns; everything else
  reaches `println!("  FATAL — halting CPU"); loop { cpu::cli(); cpu::halt(); }`. The
  privilege level is **printed** (`frame.cs` at `:463`, `code & 4` at `:480`) and never
  tested in the decision.
- **aarch64** (`arch/aarch64/exceptions.rs:433-515`): the `match` handles IRQ slots,
  `TAG_LOWER_A64_SYNC if ec == EC_SVC64`, and `TAG_CUR_SPX_SYNC if ec == EC_BRK`. An EL0
  abort arrives at slot 8, falls through `_ => {}` at `:514`, and reaches `panic!` at
  `:595`.

So every isolation test in the suite asserts a **clamp that fires before the hardware
would**. `test_container_confinement` stages a real `/host_secret` and a malicious
`../../evil` layer entry and checks the path layer refused it. `test_path_resolve` is a
pure unit test of `crate::path::resolve_path`. These are good tests of the guard. They
are not tests of what happens when the guard is bypassed, and they cannot be, because
finding out halts the node.

**The precise statement, which v1 overstated** (correction C5): `servers/isolation-smoke`
*does* run as a container `/init` and attempts a path escape and an unauthorized
`socket()` from ring 3, and the kernel's refusal is asserted
(`test_runner.rs:4550-4561`, fail codes 6 and 7). What has never been observed is
behaviour under a userspace that provokes a **hardware fault**.

Hence: observability first (9.1), then recovery (9.2–9.3), then the payloads that can
provoke (9.4), then the suite (9.5), and only then measurement (9.6–9.7).

## The two measurable definitions of done

Phase 8's measure worked because it could not be satisfied by prose. v1's could: review
found that "`55 + N` tests still report at the end of one boot" is satisfied by N
provocations that provoke nothing — a "wild store" to an address the HHDM already maps,
an "unmapped fetch" in a task never actually dropped to ring 3. It catches
under-*recovery* and not under-*provocation*, and worse, **nothing parses the results
line**: `cmd_test` reads only QEMU's exit code and `cmd_test_aarch64` greps sentinels.
Neither reads `Results: N passed`. That is `LIMINE_BRANCH` — a number asserting a claim
to no reader.

> **M1 — the node survives userspace.** All four hold, on both architectures:
>
> **(a)** A kernel counter `faults_recovered() -> usize`, bumped only on the ring-3
> recovery path. Each injection test reads it before its provocation and fails unless it
> rose by **exactly** the number of faults that test provokes. Not `>=`: a task that
> re-faults forever satisfies `>=` while the node is unusable.
>
> **(b)** Each injection test reads the provoked task's state **out of the scheduler**
> and asserts `TaskState::Dead` and absence from the ready queue. Death is read, never
> inferred from "the suite continued".
>
> **(c)** `run_tests` asserts `passed + failed == TESTS.len()` before reporting, and
> prints `[test] RAN: <n> RECOVERED: <m>`.
>
> **(d)** **Both** harness paths parse those two lines and fail unless
> `RAN == TESTS.len()` and `RECOVERED == <the class's expected total>`, *before*
> honouring exit code 3 or the PASS sentinel.
>
> **M2 — a performance regression fails the build.** The gate runs as a step **inside
> the existing `test` and `arm64` jobs** — which already gate `release` through
> `needs:` — with no `continue-on-error` and no `|| true`. Acceptance is **a link to a
> real workflow run** on a branch carrying a deliberate regression, showing that job red
> and `release` skipped. For **every** tracked metric, one at a time, a mutation of
> (band + 50%) must turn the gate red **naming that metric and no other**; plus a
> negative control of ten unmodified runs that must stay green. A metric for which no
> such mutation can be built is not tracked.

**And the ratchet that protects Phase 8's result, which nothing currently does.** The
kernel's `TESTS.len() + SKIPPED.len() + ARCH_ONLY.len() == SUITE_SIZE` assertion
(`test_runner.rs:296`) **re-balances**: move an entry from `TESTS` to `SKIPPED`, or lower
`SUITE_SIZE`, and it still passes. It is an assertion about table sizes before anything
runs — about the source file, not about execution. So an `xtask` unit test asserts
`SUITE_SIZE >= 55` and `ARCH_ONLY.len() <= 1`, parsed out of `test_runner.rs`. Four
lines, and it is the only thing that would defend 0-skipped/1-arch-only from a future
author with a deadline.

## Grounding

Read from the tree at `eec0739`. v1's grounding was mostly sound — the three reviewers
sustained claims about the fatal handlers, the absent fixup, the absence of timing
infrastructure, and three of the four "features that do not exist". What follows is what
v1 got **wrong or missed**, since that is what a reader needs.

### The ring-3 predicate (v1 named the wrong one on both arches)

**amd64.** `idt.rs:468` guards the whole error-code decode with `if vector == 14`. So
`code & 4` is the **#PF-specific** User/Supervisor bit:

- `#UD`, `#DE`, `#MF`, `#XF` push **no error code**; `isr_stub_no_error!`
  (`idt.rs:191-207`) substitutes `0`. A `#UD` from ring 3 — v1's own "privileged
  instruction from ring 3" case — reads `code & 4 == 0`, is judged kernel, and halts.
  **v1's acceptance test would have failed on its own named case.**
- `#GP`/`#NP`/`#TS`/`#SS` push a **segment selector index**. Bit 2 of a selector is the
  low bit of its index, so a *kernel* `#GP` on an odd-indexed selector reads as "user".

That second direction is the dangerous one. The kill path must take `SCHEDULER`;
`InterruptMutex` wraps a non-reentrant `spin::Mutex` (`sync.rs:85`) and `schedule()`
holds it across most of its body. A kernel fault misclassified as ring 3 while that lock
is held **deadlocks inside the handler with nothing printed** — which is why the aarch64
reporter deliberately reads `TPIDR_EL1` rather than `sched::current_task_id()`
(`exceptions.rs:524-528`).

**The predicate is `frame.cs & 3 == 3`**, which the frame already carries
(`idt.rs:176`) and which is valid for all 22 vectors.

**aarch64.** The EC pair v1 named covers two of roughly nine EL0-reachable classes.
Also reachable from EL0 and currently fatal: **`0x18` trapped MSR/MRS** — which *is*
"privileged instruction from ring 3" on ARM, and is not an abort — plus `0x0E` illegal
state, `0x22` PC alignment, `0x26` SP alignment, `0x07` FP trap, `0x2C`/`0x2F` FP
exceptions, and `0x3C` `BRK` from EL0 (the `BRK` arm is keyed `TAG_CUR_SPX_SYNC`, so an
EL0 `brk` is fatal today, while amd64's ring-agnostic `vector == 3` return means a ring-3
`int3` *does* resume — an asymmetry nothing has ever exercised).

**The predicate is the vector tag (slots 8–11), checked before the EC**, which is the
rule `exceptions.rs:468-474` already states and justifies: *"keyed on the slot, then the
EC, in that order and deliberately"*, because an EL1 `svc` arrives at slot 4. v1
prescribed EC-suffix keying, i.e. precisely the mistake that comment was written to
prevent.

### The amd64 harness holds one trit, so it cannot see any of this

`cmd_test` launches QEMU with `-serial stdio` and `.stdout(Stdio::inherit())`
(`xtask/src/main.rs:3172`): the serial stream goes to the terminal and **the harness
never holds a byte of it.** Its entire verdict is exit code 3 / 1 / timeout.

Consequences, both load-bearing for this phase:

1. **There is no amd64 equivalent of `AARCH64_BOOT_FAILURES`**, the scan that exists
   because *"a kernel with a broken EL0 round trip reached `[test] RESULT: ALL TESTS
   PASSED` and this function exited 0 — observed during 8.4c"*. Phase 9 introduces a
   whole new class of diagnostic output; the amd64 harness scans for none of it.
2. **"Died mid-suite" and "a test failed" are the same exit code on amd64** (1). So
   v1's falsification experiment was a machine check on one architecture and a human
   reading a terminal on the other.

The two arches do not even fail the same way: amd64's `loop { cli; halt }` idles and QEMU
never exits → the harness reports a **hang**; aarch64's fatal arm `panic!`s and the
test-mode panic handler calls `psci::shutdown_or_hang()` (`main.rs:720-721`) → QEMU
**exits with no sentinel** → the harness reports **died mid-suite**. Both are
distinguishable from a pass, which is what matters, but a falsification step that does
not say which to expect on which arch reads as a flake.

**This makes serial capture a prerequisite, not a nicety — hence 9.1.**

### `destroy_process` cannot be called on the current process

- `sched::kill_task` returns `false` for `sched.current_id` and documents it: *"Cannot
  kill the idle task or the currently running task"* (`sched/mod.rs:812-818`).
- So inside `destroy_process`'s loop (`process/mod.rs:600-602`) the faulting task is
  **not** killed — it stays `Running` and in the task table — and then
  `address_space.destroy()` (`:606-608`) frees the page-table frames **while
  `CR3`/`TTBR0_EL1` still point into them.**

That is verbatim the hazard the Phase-5.7 comment at `process/mod.rs:594-601` was written
to prevent, reached by a path the comment's reorder does not cover, because it assumed
exit-path callers pass already-`Dead` tasks. A fault-kill does not. On amd64 it
compounds: `schedule()` skips the `CR3` write when `process_pml4(next_pid)` is `None`
(`sched/mod.rs:491-496`), and a destroyed process's slot *is* `None`, so the dying task's
`CR3` stays loaded, pointing at freed frames.

**A deferred reaper is therefore a named deliverable**, for the same structural reason
`cleanup_dead_tasks` cannot free the stack it is standing on (`sched/mod.rs:970-979`).

### What a ring-3 task owns, and what the exit path actually releases

`destroy_process`'s doc says it "destroys its address space (freeing all page table
frames)" — literally true and much narrower than it reads.

| owned thing | released today? | evidence |
|---|---|---|
| kernel stack | yes, deferred | `cleanup_dead_tasks`, `sched/mod.rs:982-993` |
| page-table frames (4 levels) | yes | `AddressSpace::destroy`, `mm/page_table.rs:733-789` |
| **mapped user data pages** (text/data/stack/heap/brk/mmap) | **no — leaked** | `destroy` frees the leaf *tables*, never the pages they map |
| CSpace / capabilities | yes | dropped with `Process`, `process/mod.rs:609-610` |
| **Linux fd table** | row dropped; **server-side fd never closed** | no `fs::kclose` in `destroy_process` |
| **IPC endpoints the process created** | **no — no owner field exists** | `ENDPOINT_REGISTRY`, `ipc/mod.rs:103-113` |
| **blocked waiters on an endpoint** | **no** | `ipc/mod.rs:198-201`: *"Any tasks blocked on this endpoint will remain blocked"* |
| **`DELIVERY_TABLE` slot** (indexed by `TaskId`) | **no** | `ipc/mod.rs:133` |
| ring-3 socket state in net-server | kernel cap dies; server-side socket leaks | `net/socket.rs` holds ids only |
| `SharedRegion` frames | **no `Drop`** | `mm/shared.rs:30-92` |
| process's task list | `remove_task_from_process` is **dead code** | `process/mod.rs:625`, zero callers |

Two are correctness landmines rather than leaks, and 9.2 is what arms them. A task killed
while blocked in `ipc_receive` stays in the endpoint's receiver queue; a later
`ipc_send` pops that stale `TaskId`, writes `DELIVERY_TABLE[stale]` and calls
`wake_task(stale)`. **This is harmless today only because `Scheduler::alloc_id`'s
slot-reuse branch appears unreachable as written** (`sched/mod.rs:123-134`: the guard is
`i >= self.next_id.min(self.tasks.len())`, and `create_task` keeps
`next_id == tasks.len()`, so no `i < len` ever qualifies). Ids are never recycled; the
task `Vec` and `DELIVERY_TABLE` grow forever instead. **One well-intentioned fix to
`alloc_id` turns that leak into cross-task message injection into an unrelated live
task.** The dependency gets a comment pinning it in 9.3.

### Zombie containers already exist — 9.2 does not create them

v1's risk 4 guessed this was a class 9.1 would create. It exists now.
`registry::note_exit` has exactly three callers: `container::terminate`
(`container/mod.rs:256`), the `run` shell command's waiter (`shell/commands.rs:1184`),
and nothing else. `mgmt::start` sets `Running` (`mgmt.rs:294`) and only `stop` sets
`Exited`. `linux::thread::exit_group` records `process::set_exit_code` and **never
touches the registry** (`linux/thread.rs:252-269`).

So a container started through the management API whose `/init` exits normally sits at
`Running` in `docker ps` forever, today. A fault-kill is strictly worse in one respect:
`exit_group` at least records an exit code, so a fault-kill that records nothing would
make even the `run` waiter's polling loop (`shell/commands.rs:1180-1190`) time out rather
than report.

### Four of v1's five benchmark metrics cannot be measured here

- **No cycle counter exists on amd64 at all.** `grep -rn rdtsc kernel/src`: zero hits.
  aarch64 has `CNTVCT_EL0`/`CNTFRQ_EL0` (`arch/aarch64/timer.rs:57-71`). The arches are
  asymmetric from line one.
- **Neither `-icount` nor `-accel` is passed anywhere in `xtask`.** Both suites run plain
  TCG with QEMU's virtual clock slaved to host wall time, so a cycle count measures *host
  seconds spent emulating*, dominated by translation-block cache warmth. And the counter
  is not a fixed rate across hosts: `CNTFRQ` reads **62.5 MHz** in CI and **24 MHz** on
  an Apple Silicon host.
- **amd64's only clock is the 100 Hz PIT** — 10 ms resolution. A context switch is orders
  of magnitude below that, so the only available form is *iterations per tick*: the
  metric 7.3 measured and rejected, recording shares of "4.5×, 1.2× and 1.45× across
  three otherwise identical boots" and concluding that *"asserting on it would be
  asserting on the emulator's mood"* (`arch/aarch64/boot.rs:626-630`). v1 proposed to
  resurrect it under a new name.
- **The kernel under test is a debug build.** `cmd_test`/`cmd_run` use
  `target/{target}/debug/themelios` (`xtask/src/main.rs:2998`); only servers get
  `--release`. So a benchmark measures an unoptimised kernel with `debug_assertions`
  live, including `schedule()`'s assert on every switch.
- **Runners are shared**, which `xtask` already concedes — the amd64 budget went 90 s →
  180 s because a loaded runner exhausted it mid-suite (`:3010-3016`).

**So 9.6 measures counts and sizes, not rates.** Deterministic, emulator-independent,
comparable across architectures, and gateable with a **zero-width band** rather than a
band derived from a spread wider than the signal.

### The re-scoping, corrected

`docs/src/milestones.md:413-426` lists **14** deliverables, not 15. v1's partition closed
only by miscounting *and* double-counting: two rows were split by name so one half read
"delivered" and the other "out of scope", and two rows vanished. One row, one disposition:

| # | roadmap row | disposition |
|---|---|---|
| 1 | CI infrastructure (Actions + QEMU + `isa-debug-exit`) | **delivered** — `build.yml`; `isa-debug-exit` at `xtask:3030`, aarch64 uses a serial sentinel + PSCI `SYSTEM_OFF` instead (`:2962-2969`) |
| 2 | Boot smoke tests | **this phase, 9.8** — exists on aarch64 (4 smokes), absent on amd64. v1 listed this under "do not re-do" while its own 9.6 fixed it |
| 3 | Kernel unit tests (allocator, scheduler, caps) | **delivered** — `test_frame_allocator`, `test_heap`, `test_heap_growth`, `test_scheduler`, `test_capabilities`, `test_paging_selftest` |
| 4 | Kernel integration tests (spawn + grant + IPC + verify) | **delivered** — `test_server_spawn` drives exactly that chain |
| 5 | Security and isolation tests, all failing cleanly | **this phase, 9.5** — the clamp half exists; the hardware half has never run |
| 6 | Container runtime tests | **delivered** — `test_container_run`, `_isolation`, `_confinement`, `_logs`, `_registry`, `test_oci_unpack` |
| 7 | …with standard images (alpine, busybox, nginx) | **deferred again, to Phase 10.** Not "belongs elsewhere": this is the *third* deferral of real-image busybox, after Phase 5 and Phase 8. Blocked on the live registry transport |
| 8 | Custom test images (memory stress, network, filesystem I/O, multi-process isolation) | **this phase, 9.6.** v1 dropped this row silently and it is squarely in scope — load-generating payloads need no absent feature, and a memory-stress image is what gives 9.6's frame-accounting metric a signal |
| 9 | Container lifecycle (create, start, stop, restart, destroy, exec) | **split.** create/start/stop/logs **delivered** via `SYS_MGMT`; `destroy` exists as `container::terminate` (`container/mod.rs:248`) and is **untested for that verb → 9.5**; `restart` and `exec` **absent → Phase 10** |
| 10 | Multi-container isolation validation | **partly delivered** (correction C4): rootfs confinement is one axis, **capability-set confinement is a second and is already asserted from ring 3** by `test_container_isolation` (`socket()` must return `-EPERM`, fail codes 6/7), per-process address spaces a third. What is absent is *two live containers at once* → **Phase 10** |
| 11 | Container networking tests | **absent → Phase 10.** Zero hits for per-container net identity. v1 credited the net-stack tests against this row; **none of those six tests involves a container** |
| 12 | Resource limit enforcement | **absent → Phase 10.** Zero hits for `cgroup|rlimit|quota`; `mgmt::create` takes only image and name; `api-server` does not even parse `HostConfig` |
| 13 | Cloud validation (per-hyperscaler boot, IMDS, networking) | **unwritten hardware phase.** No driver in the tree runs on any of the three — ENA/gVNIC/MANA and NVMe throughout |
| 14 | Benchmarks + history for regression detection | **this phase, 9.6–9.7** |

Sum: 6 delivered, 1 partly, 4 this phase, 2 Phase 10 plus 2 more inside row 9, 1 other
phase, 1 deferred again. **14.**

## Sub-phases

Fresh branch + PR each, off the latest `main`. amd64 green at every step.

### 9.1 — Make the amd64 harness able to see (prerequisite, no kernel change)

`cmd_test` captures serial to a log file as `cmd_test_aarch64` does, and gains a verdict
chain in this order: (1) fail on any signature in a **single `const` list shared by both
harness paths** (`FATAL —`, `panic`, `[selftest] …FAIL`, any abort syndrome not claimed
by an injection test); (2) fail unless the `RAN:`/`RECOVERED:` lines parse and satisfy
M1(d); (3) only then honour exit code 3. One shared list, so a diagnostic added for
aarch64 cannot be invisible on amd64.

Also lands the **`SUITE_SIZE >= 55` / `ARCH_ONLY.len() <= 1` ratchet** and an `xtask` unit
test asserting **every `cargo xtask <cmd>` string in `.github/workflows/*.yml` is a
command `xtask` dispatches** — invariant 7 in mechanical form, and needed now: the
workflow invokes `arm64-fs-smoke` while this plan's v1 CI table claimed
`arm64-shell-smoke`. It works only because of the alias, i.e. the workflow and the plan
already disagreed about what CI runs, inside the document asserting they must not.

**Acceptance:** mutation-tested both ways — a run that prints `FATAL` and exits 3 must
fail; a deliberately truncated suite must fail on `RAN`. Lowering `SUITE_SIZE` must fail
`cargo test -p xtask`.

**Status: implemented (see the 9.1 PR for the mutation table).** Two deliberate departures
from the text above, both recorded as D1–D2 under *Corrections found during
implementation*: the `RAN` clause is checked against the existing `Results:` line and
`RECOVERED` is deferred to 9.2 behind a tripwire; and the ratchet has a third bound,
`SKIPPED` empty, without which it misses one of the two moves it is justified by.

### 9.2 — A ring-3 fault kills the task, not the node

**Deliver:**

- The correct predicates: `frame.cs & 3 == 3` on amd64; vector slot 8–11 checked before
  the EC on aarch64, with the EL0-reachable EC list enumerated in the code.
- `kill_current_from_exception()`, because `kill_task` refuses the current task **and
  returns `false` silently** — the kind of value a `-> !` handler path ignores, and
  ignoring it leaves the task `Ready`, re-entered, re-faulting: a fault storm in which
  the recovery counter rises monotonically and every "the node lived" assertion holds.
  That is why M1(a) reads *exactly* N.
- A **deferred reaper**: the handler marks `Dead` and enqueues `(pid, reason)`;
  `destroy_process` runs once a different task is current.
- A guard on the diverging path: `schedule()` **can return** when `next_id == current_id`
  (`sched/mod.rs:435-438`) and sets the task back to `Running` — silently un-killing it.
  Falling through to `iretq`/`eret` then resumes a dead task in ring 3, which re-faults:
  a hang indistinguishable from a wedge. `exit_current_task` already guards this with
  `panic!("dead task was resumed")` (`:690`); the abort path needs the same.
- `exception_handler` takes `&InterruptStackFrame`, not `&mut` (`idt.rs:415`) — needs
  changing; aarch64 already has `&mut`.
- An **amd64 per-CPU task reporter**. v1 said "aarch64 already does this via
  `TPIDR_EL1`/`PerCpu`; reuse it" — there is nothing to reuse. x86's `PerCpu` has two
  fields, `kernel_stack_top` and `user_rsp_scratch` (`arch/x86_64/syscall.rs:272-281`).
  This is new work v1's phrasing hid.
- The **GS-base hazard**: `isr_common` does no `swapgs` (`idt.rs:280-350`, documented at
  `arch/x86_64/syscall.rs:1024`), so everything added to the handler before `schedule()`
  runs with the *user's* GS base. Nothing uses `gs:` there today; the first `gs:`-relative
  access anyone adds — such as a per-CPU fault counter for M1(a) — becomes a kernel write
  through an attacker-controlled base. The counter therefore must not live in `PerCpu`.
- The **bare-EL0-no-process case**: `user_selftest`, `el0_ipc` and the soak drop to EL0
  with no process on purpose. A lower-EL fault from one of those marks the task dead and
  must **not** attempt process teardown — `with_address_space` returns `None` for them.
  The mirror image of 8.6's `*_bounds_only` note.

**Acceptance:** M1(a)+(b)+(c) hold for one provocation per architecture. **Falsification:**
revert the ring-3 branch; the harness must report **hang** on amd64 and **died mid-suite**
on aarch64 — named per arch, with the verdict line pasted into the PR body, because a
falsification performed and unrecorded is indistinguishable from one not performed.

**Resolved, so not a risk:** `schedule()`'s `debug_assert!(!arch::irq::are_enabled())`
(`sched/mod.rs:395`) is caller-agnostic — it reads the live register, so it already covers
the abort vector. Both vectors satisfy it: amd64 uses `INTERRUPT_GATE` for all 22
(`idt.rs:100`), aarch64 masks `DAIF` on entry and nothing in the handler path unmasks.
`debug_assert_irqs_masked` is called only from the IRQ and SVC arms (`:464`, `:500`), so
a resumable fatal arm should add the third call site. And reaching `schedule()` from a
non-tick exception context **already happens** — `SYS_EXIT` → `block_current_task`
(`arch/aarch64/syscall.rs:684`, `sched/mod.rs:841-855`) — so v1's risk 1 was false.

**Status: implemented (see the 9.2 PR for the mutation table).** Deviations D4–D7 below.

### 9.3 — Teardown: the fault-kill must be observable from outside the kernel

**Deliver** the reaper hook recording **both** `process::set_exit_code` and
`registry::note_exit` with a fault status (`terminate` already uses `137` for SIGKILL, so
a SIGSEGV-equivalent is `139`); a **`FaultKill` variant in `AuditOp`**, which has 13
variants and no fault among them (`audit/mod.rs:56+`) — the house precedent is explicit
that a distinct variant beats a magic detail on an existing one, and it is also the
cleanest non-vacuous way for 9.5 to assert a fault happened; the teardown inventory above
with a **per-row decision** (fix / leak-with-reason / out of scope); and the comment
pinning the `alloc_id`/`DELIVERY_TABLE` dependency.

Fixing the normal-exit gap is the same hook, so `exit_group` gets it too — closing a
zombie-container bug that predates this phase.

**Acceptance:** a container whose `/init` faults reports a terminal state through
`SYS_MGMT` list/inspect **within the same test**. A container still reported `running`
after its only task is `Dead` fails. Without this, every other criterion in the phase
passes for a node whose `docker ps` lies.

**Status: implemented (see the 9.3 PR for the mutation table).** Deviations D9–D12 below.

### 9.4 — The fault-payload pipeline

**Allocated zero words in v1 and comparable in size to 8.5c.** You cannot provoke a
ring-3 fault from kernel code: `run_tests` executes tests sequentially on task 0
(`test_runner.rs:314`). Each provocation needs a userspace payload. That means a new
crate under `servers/` (one argv-parameterised `fault-smoke`), entries in **both**
`SERVER_ELFS` and `SERVER_ELFS_ARM64` (`xtask/src/main.rs:358`), `global_asm!` `_start`
routines for **both** arches taking syscall numbers from `linux::nr` as `const` operands
(the 8.5b/8.9 rule), **both** hash manifests regenerated via `verify-servers --update`,
and the existing divergence unit test extended.

**Acceptance:** the payload builds, stages and hashes on both arches, and
`both_arches_stage_the_same_smoke_elfs` covers it. Note the 8.9 lesson: "it builds" is
not "it works" — 9.5 is where each provocation is first proven.

**Status: implemented (see the 9.4 PR for the mutation table).** Deviations D13–D16 below.

### 9.5 — The hostile-userspace suite (M1)

**Developed one provocation at a time**, each landing only once its class is handled,
because `run_tests` has no per-test isolation — no `catch_unwind` in `no_std`, no per-test
task — so an uncovered class does not fail a test, it ends the run.

**Two classes, split deliberately:**

- **`fault_*`** — each provokes a hardware exception and satisfies M1(a)+(b).
  **Only these count toward `RECOVERED`.**
- **`cap_violation_*`** — each asserts a denied operation returns its specific error
  **and that `faults_recovered()` is unchanged**. A capability check that faults instead
  of refusing is a bug this split catches. v1 mixed the two, which both inflates the
  count with tests that cannot fault and hides that failure mode.

Cap-type coverage is machine-checked by a `match` over `CapType` (`cap/mod.rs:151`) with
**no `_` arm**, so adding a variant breaks the build — the `DEVICE_IN_TCB` idiom already
in the tree. v1's "each cap type" had no denominator and was satisfiable by two.

**Acceptance:** (1) M1(a)–(b) per test. (2) Every test mutation-tested by **deleting its
provocation**, failing *that test by name*; the (test, mutation, observed `[FAIL]` line)
table committed in the PR body. (3) An `xtask` unit test asserts the fault table is
`#[cfg]`-free — every entry's name present in both arches' build. (4) An `xtask` unit
test fails if a `fault_*` body lacks a `faults_recovered()` read, so a provocation cannot
be added without its observation.

**Dropped from v1: "extend the 8.10 lint to this class."** The lint strips comments,
finds `\nfn test_*` bodies and matches two literal gate strings followed by
`Ok(())`/`{}`. It is syntactic; "this provocation did not provoke" is a runtime property
no extension of it can see. It would also miss the very cheat v1 described — a
`#[cfg(target_arch = "x86_64")]` provocation with no aarch64 arm contains neither gate
string. Criteria (3) and (4) do the job instead.

**Also here:** `test_frame_allocator` asserts frame counts by **exact equality**
(`test_runner.rs:454`, `:465`), and `cleanup_dead_tasks` frees stacks *asynchronously* at
whatever later `schedule()` runs with a different current task. CLAUDE.md records this
exact test breaking "5 runs of 5" in 7.4 for exactly this reason. 9.5 makes dead tasks
routine, so it must either drain to quiescence before returning or re-express that test
as a delta — **stated, and mutation-tested by reordering the suite.** Third time this
project has been bitten by asynchronous stack reclamation.

Plus a **frame-count invariant across the class**, which is what catches "a hostile
userspace is a memory-exhaustion attack" given that user data pages are leaked today.
Budgets: `-m 256M` on amd64, `512M` on arm64.

**Status: implemented (see the 9.5 PR for the mutation table).** Deviations D19–D22 below.

### 9.6 — Measurement: counts and sizes, not rates

**Deliver** `cargo xtask bench --arch {amd64,arm64}` measuring only quantities that are
deterministic under emulation:

- `switch_context` invocations to complete a fixed workload (`test_scheduler` already has
  the shape: 5 tasks × 10 increments).
- IPC messages and syscalls to complete one container cold start — a regression here is a
  real algorithmic regression.
- Frames and heap bytes consumed by one container start, and **peak across the suite**
  (doubling as 9.5's leak detector).
- Kernel `.text`/`.rodata`/`.bss` from the ELF — measured on the host, no QEMU at all.
- Tick-resident fairness: the one *timing* quantity 7.3 proved stable under TCG, and it is
  stable precisely because it is a ratio of counts.

Also the roadmap's **custom test images** (row 8): memory stress, filesystem I/O,
multi-process. These are the load generators the counters measure, and they reuse 9.4's
pipeline.

Emitted JSON has **no field for a single value**: every metric carries `median`, `p25`,
`p75`, `n`, and `n == 1` is a schema error — invariant 5 enforced by the producer rather
than by the author's discipline.

**Acceptance:** ten consecutive runs per arch; each metric's relative IQR written to a
committed `bench-stability.md`. Complete only if **at least four metrics, including at
least one per architecture, show relative spread of 0%** — these are counts, so anything
above 0 means a nondeterminism worth understanding before it is tracked. A metric above
it carries `"status": "unusable"` **in the emitted data**, not in prose.

**Explicitly decided, not left open:** the kernel stays a **debug** build, because every
existing boot self-test's timing bound is calibrated against it and switching would
invalidate them for no gain — counts do not care about optimisation level. Recorded here
because v1 left it unstated and either choice has consequences.

**Status: implemented.** Ten runs per architecture are in `xtask/bench-stability.md`. Deviations
D23–D25 below.

### 9.7 — Baseline and gate (M2)

Band is **zero-width for count metrics**; a size metric gets `max(3 × measured IQR, 2%)`
written into the baseline as a literal number rather than derived at compare time.
`bench --check` fails if the count of `status: usable` metrics drops below the committed
count, so a metric cannot be reclassified to silence the gate without a reviewed diff
showing the count go down.

The baseline records commit, architecture, QEMU version and accelerator. **A mismatch
fails the gate** — it does not skip the comparison. There is no `--allow-mismatch`. v1
said "refused, not scaled", which is unspecified between *fail* and *skip*, and the
implementation that keeps CI green is to skip; unpinned `qemu-system-*` on
`ubuntu-latest` then guarantees the first image refresh turns the gate off permanently
with no red build to notice it by. `LIMINE_BRANCH`, exactly.

Gate placement and mutation requirements are M2 above. Also: both suites bind a fixed
host TCP port and cannot run concurrently, so `bench` needs its own port or explicit
serialisation, and its QEMU boot must fit inside each job's `timeout-minutes`.

### 9.8 — The three gaps CI cannot see

- **`cargo xtask amd64-shell-smoke`**, driving the same command list as the arm64 smoke,
  with an `xtask` unit test asserting the two drive tables are **equal** on commands both
  arches implement. Mutation-tested: delete amd64's `fs::boot_storage()` call and the
  smoke must exit 1 naming it, with `/ : not mounted` in the log, while the suite stays
  green — the mutation 8.6 ran on arm64.
- **An OVMF boot of the amd64 ISO**, asserting the banner **and** failing on any
  abort/panic signature from 9.1's shared list. Mutation-tested by truncating
  `BOOTX64.EFI` in the staged ESP: the step must fail, not time out.
- **`run` from the shell.** Needs a demo payload that is a program, which is 9.4's
  pipeline again — `container::demo_bundle` embeds `embedded::LINUX_SMOKE`
  (`container/mod.rs:302`), so replacing it moves every container test's observable
  output. **And note the trap this phase builds for itself:** after 9.2 a faulting
  `/init` no longer halts the node, so the symptom that made this bug visible in 8.10 is
  gone. `run` could read green in both smokes while `/init` still faults on its first
  instruction and is merely killed. So both smokes assert the payload's known line,
  assert `procs` no longer lists the task, **and assert `faults_recovered()` is unchanged
  across the `run`** — exposed through the shell for this purpose. Without that last
  clause, 9.2 has removed the only evidence this bullet was ever checkable by.

### 9.9 — Finalize

mdbook `docs/src/testing.md` (the measurement discipline, the per-arch exit contracts,
how to read a benchmark diff), reachable from `SUMMARY.md`, with **every sentinel string
or exit code it quotes asserted to exist in the source by a unit test** — a doc that
quotes a sentinel is a second copy of it, and this repo has lost that race before.

Trackers reconciled, mechanically: an `xtask` unit test parses the suite counts out of
`CLAUDE.md`'s status block and asserts they equal `SUITE_SIZE`, `TESTS.len()`,
`SKIPPED.len()`, `ARCH_ONLY.len()`. This is invariant 6 in enforced form and is the check
that would have caught the status line that sat stale through three sub-phases reading
"54/54" against a `SUITE_SIZE` of 55.

The **Phase 10 prerequisite list** lands in `docs/src/milestones.md`, not in this file —
nobody reads `.sisyphus/plans/phase9-*.md` at Phase 10.

## Cut from this phase: the uaccess exception table

v1 made this 9.2 and called it a precondition of M1. All three claims supporting it were
false.

1. **It is not downstream of fault recovery, and fault recovery does nothing for it.** A
   faulting `copy_from_user` executes **in the kernel** — at EL1 after `svc`, or CPL 0
   after `syscall`. On aarch64 that is `EC_DATA_ABORT_CURRENT` at **slot 4**, the half
   9.2 explicitly keeps fatal; on amd64 a `#PF` with `frame.cs` ring 0, which 9.2's
   predicate classifies as a kernel bug and halts. They are independent mechanisms.
2. **Its acceptance test passes against an unmodified kernel.** Since 8.6
   `user_range_ok` **walks the page tables** (`arch/uaccess.rs:126-136`) and returns
   `false` on the first unmapped page; `copy_from_user` returns `None` (`:148-150`) and
   `linux/fs.rs:157` returns `EFAULT`. An unmapped-but-in-range pointer already returns
   `EFAULT` without faulting, on both arches. v1's own grounding stated the walk exists
   and its sub-phase contradicted it two pages later.
3. **The window has no reachable trigger.** The only way to fault a validated range is
   TOCTOU, and nothing can produce it: `SYS_MUNMAP` and `SYS_MPROTECT` are **no-ops
   returning 0** (`linux/syscall.rs:124`); `mmap`/`brk` only add mappings;
   `destroy_process` kills every task before freeing tables and `kill_task` removes the
   victim from the ready queue, so a thread preempted mid-copy never resumes
   (`sched/mod.rs:826`, `process/mod.rs:594-601`). The window is **closed by
   construction**, so the fixup could not be mutation-tested — inert machinery, which
   invariant 3 forbids.

**Recorded as the prerequisite of whatever reopens the window** — a real `munmap`, PAN
enablement, or demand paging — in `docs/src/milestones.md`, where the phase that builds
one of those will see it. The module docs at `arch/uaccess.rs:41-50` already frame it
this way.

**And when it is built, the design should probably not be Linux's.** An exception table
cannot register a fixup for a *compiler-generated* instruction, and the chokepoint is a
Rust `for` loop over `read_volatile`/`write_volatile` (`arch/uaccess.rs:156-181`) — so
the table means **rewriting the copies in `asm!` with `.pushsection`** on both arches,
re-establishing in assembly the volatility and byte-wise properties the docs say are
load-bearing (`:68-80`). It also needs a new section in both linker scripts, which
declare explicit `PHDRS` and end with `/DISCARD/` and no catch-all
(`linker-x86_64.ld:33,96`, `linker-aarch64.ld:13,51`), so an unassigned `__ex_table`
would be an orphan section at an unspecified address in no program header.

The alternative, for two call sites: a **per-task** fixup slot — set
`task.uaccess_fixup = Some(resume_pc)` before the copy, clear after; the handler
redirects on a kernel-mode fault when the current task has one. No linker change, no
assembly rewrite. **It must be per-task and not per-CPU**, and "single-CPU kernel" is not
the reason to think otherwise: the copies run with **interrupts enabled** — aarch64's FS,
net and mgmt arms are wrapped in `blocking()`, which does `irq::enable()` around the body
(`arch/aarch64/syscall.rs:363-368`), and the amd64 dispatcher calls `cpu::sti()` on the
same arms. A copy is preemptible, so a per-CPU flag is clobbered by the next task's copy.
Single-CPU does not mean single-context.

## Invariants (each with its mechanical form, or marked as a practice)

| # | invariant | enforced by |
|---|---|---|
| 1 | amd64 stays green | the CI job, which gates `release` via `needs:` |
| 2 | No test retired, skipped or weakened | the 8.10 lint **plus 9.1's `SUITE_SIZE >= 55` / `ARCH_ONLY <= 1` ratchet**, without which the kernel's equation just re-balances |
| 3 | Every new test must be able to fail | **9.5's criteria (2)–(4)**; a committed mutation table per PR. This is the invariant the whole phase rests on, and v1 left it as prose |
| 4 | A claim is checked before it is written | **a practice, not an invariant** — demoted. Its one checkable form: 9.9 fails if this file still contains an `UNVERIFIED` marker no sub-phase resolved |
| 5 | A number is reported with its spread | **the emitted schema**: no single-value field, `n == 1` is an error |
| 6 | Trackers change with the code | **9.9's CLAUDE.md-counts unit test** |
| 7 | A CI step lands with or after the code | **9.1's workflow-command unit test**. Needed now — the workflow and v1's own CI table already disagreed |

## Risks

1. **9.4 and 9.8 both need new ring-3 payloads, and that pipeline is the phase's largest
   unknown quantity.** 8.5c is the size precedent. If it runs long, 9.6–9.7 are the
   natural things to cut, not 9.5 — a measured node that lies about failures is worse
   than an unmeasured one that does not.
2. **9.5's frame-count invariant may be unachievable** while user data pages are leaked
   (see 9.3's inventory). If so, the honest outcome is to fix the leak or to state the
   invariant as "no *growth* in page-table frames", not to drop it.
3. **`remove_task_from_process` is dead code with zero callers** (`process/mod.rs:625`).
   9.2's teardown is its first caller, or it should be deleted — a `pub fn` documented as
   "called when a task exits" that nothing calls is the same uncompiled claim this
   project's trackers keep finding.
4. **Every test 9.5 adds must bump `SUITE_SIZE` in the same commit**, or the suite aborts
   at line one on both arches. Mechanical, but it costs a CI cycle each time.

## Corrections from v1

- **C1.** v1's amd64 ring-3 predicate (`code & 4`) is the #PF-specific bit, guarded by
  `if vector == 14`. `#UD` from ring 3 — v1's own named case — reads as kernel and halts;
  a kernel `#GP` on an odd-indexed selector reads as user and would deadlock the handler
  on `SCHEDULER`. Correct predicate: `frame.cs & 3 == 3`.
- **C2.** v1's aarch64 predicate (the `EC_*_ABORT` `_LOWER` half) covers two of ~nine
  EL0-reachable classes and ignores `0x18` trapped MSR/MRS, which is the ARM form of
  "privileged instruction from ring 3". There is also no enumerated "fatal set" — fatality
  is `_ => {}` fall-through to `panic!`. Correct predicate: the vector slot, checked
  before the EC, per `exceptions.rs:468-474`.
- **C3.** v1's M1 is satisfied by N inert provocations, and nothing parsed the results
  line. Replaced with M1(a)–(d).
- **C4.** "There is no second isolation axis" is false: capability-set confinement is a
  second axis and is already asserted from ring 3 (`test_container_isolation`, fail codes
  6/7); per-process address spaces are a third. What is absent is two live containers.
- **C5.** "ThemeliOS has never once observed its own behaviour under a hostile userspace"
  overstates it. `isolation-smoke` runs as a container `/init` and is refused from ring 3.
  Never observed: behaviour under a **hardware fault**.
- **C6.** The re-scoping arithmetic was wrong — 14 deliverables, not 15; two rows
  double-counted into "delivered" *and* out of scope; "custom test images" and most of
  "container lifecycle" dropped silently. "Custom test images" is in scope (now 9.6), and
  "boot smoke tests" was listed under "do not re-do" while v1's own 9.6 fixed it.
- **C7.** v1 attributed **"says nothing about the scheduler"** to the source in quotation
  marks. **That phrase is not in the tree.** `arch/aarch64/boot.rs:629` says "asserting on
  it would be asserting on the emulator's mood", and `:628` records shares of "4.5×, 1.2×
  and 1.45× across three otherwise identical boots" — three per-boot ratios, not a 4.5×
  boot-to-boot variation. v1 reproduced `CLAUDE.md`'s paraphrase instead of reading the
  file, **inside the document whose invariant 4 forbids exactly that**. The most useful
  correction here: the trackers are a narrative, not a source.
- **C8.** v1 claimed the three-way exit contract made 9.1 unfakeable. It is aarch64-only;
  the amd64 harness inherits stdout and holds one trit. Serial capture is now 9.1.
- **C9.** v1 said the zombie-container class would be *created* by fault recovery. It
  exists today — `mgmt::start` sets `Running`, only `stop` sets `Exited`, `exit_group`
  never touches the registry.
- **C10.** v1's risk 1 ("both arches have exactly one path to `schedule()` and it is the
  tick") is false: `SYS_EXIT` → `block_current_task` already does it. And its 9.1 hazard
  is resolved — `schedule()`'s `debug_assert!` is caller-agnostic.
- **C11.** v1 said "reuse" the aarch64 lock-free task reporter on amd64. There is nothing
  to reuse; x86's `PerCpu` has two fields. New work.
- **C12.** Four of v1's five benchmark metrics are unmeasurable here (no `rdtsc` on amd64
  at all; 10 ms PIT; TCG slaved to host wall time; debug build; shared runners). Replaced
  with counts and sizes.
- **C13.** v1's "extend the 8.10 lint" cannot work — the lint is syntactic and the failure
  mode is a runtime property; it would also miss the cheat v1 described.
- **C14.** v1's 9.2 (uaccess fixup) is cut, for the three reasons above. Also: "the
  per-arch part is only how the abort vector finds the table" is the opposite of true —
  the chokepoint would need rewriting in assembly.
- **C15.** Minor: `xtask` dispatches **12** commands, not 16 (v1 counted accepted string
  literals, including the `arm64-fs-smoke` alias). CI invokes `arm64-fs-smoke`, not
  `arm64-shell-smoke`. "`isa-debug-exit` since Phase 1" is unverifiable — this repository's
  history begins at Phase 5.1. `copy_to_user_bounds_only` has **no caller**, so 8.6's
  "must not be deleted" note applies to one of the pair.

## Corrections found during implementation

Recorded here rather than folded into the sections above, for the same reason the v1
corrections are: a reader should be able to see which claims survived contact with code.

- **D1 (9.1).** Step (2) of the verdict chain parses `RAN:`/`RECOVERED:` lines that no
  kernel prints until 9.2, while 9.1 is a no-kernel-change sub-phase. Resolved by splitting
  the clause, not by tolerating absence. `RAN == TESTS.len()` is the same quantity as
  `passed + failed == total - skipped - arch_only`, all of which the existing `Results:`
  line carries, so 9.1 checks it there — cross-checked against the per-test lines and
  against `SUITE_SIZE` read from the source. `RECOVERED` has no producer and no expected
  value before 9.2, so 9.1 does not pretend to check it; instead the harness **fails** any
  log containing `[test] RAN:` or `[test] RECOVERED:`, so the 9.2 change that first prints
  one cannot go green without extending `check_suite_serial`.
- **D2 (9.1).** The ratchet as specified (`SUITE_SIZE >= 55`, `ARCH_ONLY.len() <= 1`) does
  not catch "gate a `TESTS` entry to x86_64 and list it in aarch64's `SKIPPED`" — neither
  quantity changes. That is one of the two re-balancing moves the plan cites as the reason
  the ratchet exists. Added `SKIPPED` empty on every `#[cfg]` arm; mutation-tested.
- **D3 (9.1).** Not a plan error but found while writing it: in `xtask`'s test module the
  doc comment of `both_arches_stage_the_same_smoke_elfs` had been split around
  `no_phase8_test_was_retired_by_weakening_it`, so rustdoc attached the first half of one
  test's explanation to the other. Rejoined.
- **D4 (9.2).** "`exception_handler` takes `&InterruptStackFrame`, not `&mut` — needs
  changing" did not survive implementation. The kill path diverges: it never writes the
  frame and never returns through it, because the dead task is not resumed. Nothing needed
  `&mut`, so the signature is unchanged.
- **D5 (9.2).** Missed by the plan: **`AddressSpace::destroy` freed roots that were still
  installed.** `schedule()` installs a root for a task that has one and never removes one,
  so after a user task dies and a kernel task runs, CR3 / `TTBR0_EL1` still points at the
  dead process's tree. Every caller of `destroy_process` from a kernel task had this hazard
  before 9.2: the reaper, and every test that tears down an exited server. Fixed inside
  `destroy` with `paging::release_user_root` on both architectures. **The fault test could
  not catch it**: deleting the guard left the suite green, because freed frames keep their
  contents until reused. So 9.2 checks the property directly
  (`destroy_moves_off_installed_root`), and that check fails under the same mutation.
- **D6 (9.2).** "One provocation per architecture" did not wait for 9.4's payload pipeline.
  `spawn_server` takes any flat binary, so the two provocations are `global_asm!` blobs in
  `test_runner.rs` (the `process::init` mechanism). They make no syscalls, so there are no
  numbers to keep in sync, and there are no hash manifests to regenerate. 9.4 is still
  needed for 9.5's argv-parameterised suite. 9.2 provokes two faults per architecture, not
  one, because `#UD` is the case C1 showed the v1 predicate getting wrong.
- **D7 (9.2).** The falsification verdicts differ from the plan's text, because 9.1 changed
  the harness. Reverting the ring-3 branch on amd64 is not reported as a **hang** any more:
  the harness sees `FATAL — halting CPU` and stops at step (1). On aarch64 it is not reported
  as **died mid-suite** either: the panic handler prints `KERNEL PANIC` before PSCI powers off,
  and step (1) catches that first. Both runs are red, and the reports are more specific than
  the plan expected. The exact lines are in the PR.
- **D8 (9.2).** Found while running the aarch64 falsification under load, and older than
  this phase: `test_container_registry` and `test_container_run` read `process::exit_status`
  **once**, as soon as the payload's result page showed its magic. The payload writes that
  page, and its stdout line, *before* calling `exit_group`. A preemption between the two
  leaves the status `None`. Observed: `linux-smoke ok`, no `exit_group` line, then
  `[FAIL] test_container_registry: db row not Exited(0) after a real exit`. Both now wait,
  bounded, for the exit itself. Fixed in 9.2 because a flaky gate is worse than none, and
  the fix is a bounded wait rather than a weakened assertion.
- **D9 (9.3).** The `alloc_id`/`DELIVERY_TABLE` hazard was **live, not latent**, so it was
  fixed rather than only pinned. The plan called a dead receiver left in an endpoint's
  queue harmless while ids are never reused. It was not: the next `ipc_send` pops the dead
  receiver, writes the message into its delivery slot, gets nothing from `wake_task`, and
  returns `Ok`, so the message is lost and the sender is told it was delivered. Measured:
  with `ipc::forget_task` disabled, `test_killed_task_leaves_no_ipc_waiter` fails with
  `the message went to the killed receiver and was lost`. The `alloc_id` comment was still
  written, because other stored `TaskId`s (futex queues, `clone` records) are unaudited.
- **D10 (9.3).** The plan named `exit_group` as the normal-exit gap. **Plain `exit` from a
  process's last thread was a second one**: `thread_exit` recorded nothing at all. It now
  calls `record_exit` when no live thread remains. **This is untested.** No payload's last
  thread calls plain `exit`, so disabling the branch leaves the suite at 58/58. Owner: 9.4.
- **D11 (9.3).** `test_container_registry` called `registry::note_exit` by hand after
  reading the exit status. **That is why it passed while the zombie-container bug was
  live.** It now waits for the registry row to reach `Exited` unaided, and reverting
  `exit_group` to the old half-hook fails it.
- **D12 (9.3).** The shell's `run` waited on `process::exit_status`, which the fault reaper
  makes permanently `None` by removing the process slot. It now waits on the registry row,
  and `arm64-shell-smoke` drives `run`, asserting `exited with code 139`. That command
  halted the node from Phase 5 until 9.2. (Not mutation-tested: the old waiter would spin
  through 5,000,000 yields, far past any budget, before failing.)
- **D13 (9.4).** D10's branch is tested now. `fault-smoke`'s `exit` mode is a single-threaded
  plain `exit(42)`, run as a container `/init` by `test_last_thread_exit_is_recorded`, which
  requires both the registry row and the process table to read 42. Disabling the branch fails
  it with `the last thread called plain `exit` and the container is still running`.
  **The other half of that condition is still untested**: recording the exit on *every*
  thread's `exit`, not only the last one's, leaves the suite at 59/59. Catching it needs a
  payload whose first thread exits while a sibling lives on. **Closed in 9.5** by
  `test_first_thread_exit_is_not_the_process`.
- **D14 (9.4).** C2 calls `0x18` "the ARM form of privileged instruction from ring 3". That is
  half of it. Measured on QEMU's `cortex-a72`: `msr daifset, #2` at EL0 reports `0x18`, and
  `mrs x9, sctlr_el1` reports `0x00`, the undefined-instruction class. Both were already in
  `EL0_RECOVERABLE_ECS`, so only the comment was wrong. 9.5 must not expect `0x18` for an
  arbitrary system register, and `fault-smoke`'s `privileged` mode uses `daifset` for that
  reason.
- **D15 (9.4).** Every faulting mode was run once per architecture in a throwaway build, not
  in the suite, and each raised exactly one fault with the expected class and address. The
  results are in the PR. They are evidence that the payload works, not regression coverage,
  which is still 9.5's to add. Two modes one might expect are missing because the
  architectures disagree about them: aarch64's `udiv` does not trap on zero, and amd64 resumes
  after `int3` while aarch64 kills on `brk`.
- **D16 (9.4).** Found while reading, not fixed: **`mgmt::start` can resurrect the zombie
  row.** It calls `container::start` and *then* sets the row to `Running`, so an `/init` that
  exits in between has its `Exited` overwritten for good. The shell's `run` sets `Running`
  first, which is the safe order. Not observed in a run; it is read from the code.
  **Fixed in its own PR after 9.4**: the row is claimed as `Running` before the launch, and
  `test_start_keeps_an_early_exit` forces the bad interleaving on every run.
- **D17 (before 9.5).** M1 says the node survives userspace, and a container could end it
  without raising a single hardware fault. Growing `brk` again after shrinking it, a `brk` or
  `mmap` length that overflowed when rounded up, and a `writev` count that overflowed each
  panicked the kernel from an ordinary syscall. Fixed in their own PR before 9.5, with a 64 MiB
  limit per process and 4 MiB of frames held back for the kernel.
- **D18 (before 9.5).** Found by the same reading and **not fixed**: `linux::elf::load_into` does
  not check segment addresses. An image whose first `PT_LOAD` sits at `0xffffffff80000000`
  panics the kernel in `map_page`. One whose address is unmapped would presumably get user
  pages inside the kernel half, which is worse; that part is read from the code, not tried.
  A `p_memsz` of `u64::MAX` panics too, at `elf.rs:255`, with `attempt to add with overflow`.
- **D19 (9.5).** Found while reading, not fixed: `fs::vfs_open` gives every descriptor it mints
  `READ | WRITE`, whatever the `Filesystem` capability it came from allows. So a process that
  was granted a mount read-only can open a file and write to it. Read from the code, not tried.
- **D20 (9.5).** **`Endpoint` capabilities are not enforced**, which was known and is now recorded
  by the suite: `calls_accepting` in `test_runner.rs` lists none for them. The native IPC calls
  take a raw endpoint id, so any native process can send to, or receive from, any endpoint.
  Closing it changes the IPC ABI and every server, so it gets its own sub-phase.
- **D21 (9.5).** **`destroy_process` could run a task in another process's address space.** It
  removed the process from the table before killing its tasks. A timer tick in between
  scheduled the task, x86_64's `schedule()` found no page tables for it, and left the previous
  ones loaded. The suite found it as one fault too many (12 for 11) in a single run. Fixed by
  killing first, with `test_doomed_task_never_runs`; `schedule()` also loads the kernel's
  tables now when a task's process is missing.
- **D22 (9.5).** Naming and counting differ from the text above. The capability tests are one
  table-driven test, `test_cap_violations` (340 refusals), rather than one `cap_violation_*` per
  type. `test_dead_processes_leave_no_frames` also provokes faults, one per round, so 5 of the
  14 in `EXPECTED_FAULTS_RECOVERED` are not from a `test_fault_*`.
- **D23 (9.6).** The bench boots twice, which the text above does not say. Context switches do not
  repeat under QEMU's ordinary clock, because the timer interrupts wherever it likes. They do
  under `-icount`, but only while no timer interrupt lands inside the workload, since where one
  lands depends on how many instructions ran before it. So a switch count is `unusable` if the
  timer made any of the switches, even when every sample agrees. Containers take longer than a
  tick and have no switch count. **For 9.7:** the fairness metrics also come from the `-icount`
  boot and are made of timer switches by definition. They have been steady, but a change to the
  kernel's instruction count could move them by a tick, so they should not get a zero-width band.
- **D24 (9.6).** "Peak across the suite" is measured across the bench's own container workloads and
  not across the test suite, which runs once and so could only give a single sample. Kernel heap
  bytes per container are not steady: most samples agree to within a few bytes, but one round
  in five can be over 8 KB higher. They are `unusable` in any run where the samples differ, and
  usable by luck in some others, so 9.7 should not track them.
- **D25 (9.6).** Found while measuring, not fixed: **allocating one frame on aarch64 takes about
  20 ms under TCG** (ten took 203 ms). `allocate_frame` scans its bitmap from physical address 0
  every time, and `virt` has no RAM below 1 GiB, so each call first reads 32 KiB of zeros in a
  debug build. It is probably a large part of why that suite takes over ten minutes. Starting
  the scan at the first usable frame would fix it.
