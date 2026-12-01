# Phase 9 — Testing and benchmarks (plan, v1 — NOT yet adversarially reviewed)

**Deliverable:** make ThemeliOS's failure behaviour *testable*, then measure it.

Those are one phase and not two, and the ordering is forced. The roadmap's own Phase 9
entry asks for

> Security and isolation tests (capability violations, unauthorized memory access,
> process escape attempts — **all must fail cleanly**)

and **nothing in ThemeliOS fails cleanly today.** A fault caused by ring 3 halts the
machine, on both architectures. So the first half of this phase is not test-writing at
all: it is giving the kernel a failure mode that a test can survive observing. The
benchmark half then rides on the same precondition — a benchmark that cannot be run
twice in one boot because the first hostile case halted the node is not a benchmark.

## The measurable definition of done

Phase 8 had one: `test_runner`'s `SKIPPED` list empty on aarch64, counted by an
assertion the kernel makes about itself before it runs anything. It worked because it
could not be satisfied by prose. Phase 9 gets **two** such measures, both
machine-checked, and the phase is not complete until both hold on **both**
architectures:

> **M1 — the node survives userspace.** A new `test_runner` class provokes each class
> of ring-3 misbehaviour (wild store, unmapped fetch, privileged instruction, bad
> syscall pointer, capability violation) and asserts (a) the offending task is dead,
> (b) the kernel is still scheduling, and (c) **the suite continues to the next test**.
> The measure is not "the test passes" — it is that `55 + N` tests still report at the
> end of one boot, which is only possible if every injected fault was recovered.
>
> **M2 — a performance regression fails the build.** `cargo xtask bench` emits a
> machine-readable measurement set, a baseline is committed, and CI fails when a metric
> moves outside a stated band. Proven by mutation: slow a measured path down on purpose
> and watch CI go red naming the metric.

M1 subsumes the roadmap's security deliverable, and is the reason this plan does not
treat it as test-writing. M2 is the only genuinely new infrastructure in the phase —
**nothing in the tree measures elapsed time for any purpose other than a timeout.**

## Grounding (read out of the tree at `eec0739`, not recalled)

Every claim below was read from the source. The house rule from Phase 8 applies: a note
written for a future sub-phase is an unverified assertion like any other, and four of
Phase 8's were false. Claims I could not verify are marked **UNVERIFIED** and written
as checks to perform, not facts to build on.

### A userspace fault halts the node, on both architectures

- **amd64** — `arch/x86_64/idt.rs:485-500`. `#BP` (vector 3) returns; **everything else
  halts**:

  ```rust
  // All other exceptions in kernel mode are fatal. We don't have recovery
  // mechanisms yet (no page fault handler that maps pages, no GPF recovery).
  println!("  FATAL — halting CPU");
  loop { cpu::cli(); cpu::halt(); }
  ```

  Note what the comment says and what the code does. The comment says "in kernel mode".
  The code **never tests whether the fault came from ring 3** — `code & 4` is read at
  line 480 only to *print* the word "user", and takes no part in the decision. So a
  ring-3 page fault takes the same `loop { cli; halt }` as a kernel one.

- **aarch64** — `arch/aarch64/exceptions.rs:517,570-573`. `EC_DATA_ABORT_LOWER` and
  `EC_INSTR_ABORT_LOWER` — *from a lower EL*, i.e. from EL0 — are in the fatal set
  alongside their EL1 counterparts. `BRK` and the `SVC` path are the only recoveries.

This is recorded in `CLAUDE.md` as discovered during 8.10 and is **confirmed here from
the primary source**, including the amd64 half, which 8.10 guessed would merely kill the
task and then measured as fatal.

### The existing isolation tests never provoke a fault — by construction

`test_container_confinement` (`test_runner.rs:4636+`) stages a real `/host_secret`
outside the container base and a malicious `../../evil` layer path, then asserts the
**clamp** held: the escape was prevented *at the path layer*, so no hardware fault ever
occurs. `test_path_resolve` (line 4090) is the same shape — `"Escape attempts clamp at
the root — the whole point."` `test_container_isolation` (line 4620) likewise compares
a clamped read against a direct read.

These are good tests of the clamp. **They are not tests of what happens when the clamp
is bypassed**, and they cannot be, because the only way to find out is to let ring 3
touch memory it does not own — which halts the machine. The suite's one fault-injection
test, `test_virtio_queue_failure` (line 1746), injects a *device* failure, not a CPU
exception.

So the honest statement of coverage today is: **ThemeliOS has never once observed its
own behaviour under a hostile userspace.** Every isolation test checks a guard that
fires *before* the hardware would.

### There is no uaccess fixup on either architecture

`arch/uaccess.rs:43`, `arch/syscall.rs:77-78`, `arch/aarch64/uaccess.rs:61-62` all say
so in their own docs:

> The merge gave both architectures the *check*; neither has the *fixup*.

8.6 unified `user_range_ok`/`copy_from_user`/`copy_to_user` into one implementation with
x86's page-table walk. What it did not add is the exception table that makes a faulting
copy return `-EFAULT` instead of dying. The TOCTOU window between walk and copy is open
too, and has been since Phase 3. Both are in scope here: M1 is unreachable without the
first, and the second is the same machinery.

### Nothing measures time

`grep -riE 'bench|rdtsc|cntvct|elapsed|latency|throughput' kernel/src` returns seven
files, every one of them a *timeout* or a tick-count self-test
(`arch/aarch64/timer.rs`, `boot.rs`, `el0_soak.rs`, `el0_ipc.rs`, `test_runner.rs`,
`drivers/virtio/mod.rs`, `drivers/pci/mod.rs`). There is no `cargo xtask bench`, no
measurement output, no baseline, no history. **M2 is greenfield.**

### What CI runs today

Two jobs plus a gated release, on `.github/workflows/build.yml`:

| job | steps |
|---|---|
| amd64 | `cargo test -p xtask` (4 host tests), `verify-servers --arch amd64`, `test --arch amd64` |
| aarch64 | `arm64-gate`, `verify-servers --arch arm64`, `arm64-smoke`, `arm64-iso-smoke`, `arm64-gicv3-smoke`, `arm64-shell-smoke`, `test --arch arm64` |

`cargo test -p xtask` landed with 8.10 and is the newest addition. `xtask` has
**16 commands**; there is no `bench`.

### Three gaps CI structurally cannot see

Carried forward from Phase 8's own record, each verified here:

1. **No amd64 shell smoke.** `cmd_arm64_shell_smoke` (`xtask/src/main.rs:1906`) drives
   11 commands over serial with asserted output. There is no amd64 counterpart, so the
   x86 half of `boot_userspace` — which 8.7 *moved* — is unverified by CI. The comment
   at line 922 records the consequence: `run` has been broken from the amd64 shell since
   Phase 5 and nobody noticed.
2. **The amd64 ISO's UEFI path is published but never executed.** `test --arch amd64`
   boots with `-cdrom` and no pflash, which is SeaBIOS. `BOOTX64.EFI` ships in every
   release without CI ever running it. Verified by hand once, under OVMF, for the Limine
   bump.
3. **The suite cannot cover the shell at all** — test mode never calls
   `boot_userspace`. This is why three sub-phases of Phase 8 each left a set of shell
   commands inert while the suite read green, and why `arm64-shell-smoke` exists.

## Re-scoping: what the roadmap's Phase 9 list actually contains

The roadmap's fifteen deliverables were written before Phases 4–8 existed. Sorted
against the tree as it is now, **six are already delivered, four test features that do
not exist, and two belong to another phase.** Writing this down is most of the planning
work, because the alternative is a phase that spends its time re-delivering CI
infrastructure and then implements Phase 10 under a Phase 9 label.

### Already delivered — do not re-do (6)

| roadmap deliverable | where it already lives |
|---|---|
| CI infrastructure (GitHub Actions + QEMU + `isa-debug-exit`) | `build.yml`; `isa-debug-exit` since Phase 1 (`xtask/src/main.rs:3004-3028`). aarch64 deliberately uses a serial sentinel + PSCI `SYSTEM_OFF` instead — `virt` has no such device (line 2964) |
| Boot smoke tests | `arm64-smoke`, `arm64-iso-smoke`, `arm64-gicv3-smoke`, `arm64-shell-smoke` |
| Kernel unit tests (allocator, scheduler, caps in isolation) | `test_frame_allocator`, `test_heap`, `test_heap_growth`, `test_scheduler`, `test_capabilities`, `test_paging_selftest` |
| Kernel integration tests (spawn + grant + IPC + verify) | `test_server_spawn`, `test_process`, `test_userspace_init`, `test_ipc`, `test_shared_memory` |
| Container runtime tests | `test_container_run`, `test_container_isolation`, `test_container_confinement`, `test_container_logs`, `test_container_registry`, `test_oci_unpack` |
| Container networking **plumbing** tests | `test_net_server_stack`, `test_dhcp`, `test_udp_echo`, `test_tcp_client`, `test_net_icmp_echo`, `test_socket_capability` |

Six of fifteen. The one thing worth *adding* to this group is honesty about the second
row: the boot smokes exist on aarch64 and not amd64 (gap 1 above), which 9.6 fixes.

### Tests for features that do not exist — NOT this phase (4)

Verified absent by grep over `kernel/src`:

- **Resource limit enforcement tests.** `memory_limit|cpu_limit|cgroup|rlimit|quota`:
  **zero hits.** There are no resource limits. A test asserting a limit is enforced
  would be asserting a feature into existence.
- **Container networking tests** (as distinct from the net-stack plumbing above).
  `container.*(net|veth|bridge)|net.*namespace`: **zero hits.** Containers have no
  network identity of their own.
- **Container `exec`.** `grep exec kernel/src/container/mod.rs`: **zero hits.**
  Explicitly deferred in Phase 6 ("interactive `exec`/websocket streaming").
- **Multi-container isolation validation.** `container/` is two files (`mod.rs`,
  `registry.rs`); the isolation that exists is *rootfs* confinement via one `host_path`
  choke point. There is no second isolation axis to validate.

All four are **Phase 10 work** — K8s needs limits, pod networking and `exec` — and they
are feature work wearing a test label. Naming them here is the deliverable; building
them is not.

### Belongs to another phase — NOT this phase (2)

- **Cloud validation (boot on each hyperscaler, IMDS, networking, container
  workloads).** This is the unwritten hardware/cloud phase Phase 8 deliberately
  deferred. The decisive fact is already recorded and still true: **none of AWS, GCP or
  Azure runs virtio** (ENA, gVNIC, MANA; NVMe throughout), so there is no device driver
  in the tree that runs on any of them. A Phase 9 that tries this does driver work.
- **Container runtime tests with standard images (alpine, busybox, nginx).** Blocked on
  the live registry transport deferred from Phase 5. `test_container_registry` drives a
  mock layer. Pulling a real image is transport work, not test work. **9.7 records it as
  the single largest Phase 10 prerequisite** rather than attempting it.

### Genuinely new, and the phase (3 of 15, plus one the roadmap omits)

- Security and isolation tests that **fail cleanly** → requires M1, which requires fault
  recovery and a uaccess fixup. **9.1–9.3.**
- Benchmarks (boot time, context switch, IPC throughput, allocation, container cold
  start) → **9.4.**
- Benchmark history / regression detection → **9.5.**
- **Not in the roadmap but belongs here: the three coverage gaps CI cannot see** →
  **9.6.** The roadmap could not have listed them; they were discovered by Phases 7–8.

## Sub-phases

Each is a fresh branch + PR off the latest `main`, as every sub-phase since Phase 6 has
been. amd64 stays green at every step; the suite is the gate. Each states what it
retires and how it is falsified.

---

### 9.1 — A userspace fault kills the task, not the node

**The precondition for the entire phase.** Until this lands, no test may deliberately
provoke a fault, which is why the isolation suite tests clamps instead.

**Deliver:**

- Both exception handlers gain a ring-3 test *in the decision*, not just in the
  diagnostic print. On amd64 that is `code & 4` at `idt.rs:480`, read today and
  discarded. On aarch64 it is the `_LOWER` half of the `EC_*_ABORT` pair, which the
  fatal arm currently merges with the `_CURRENT` half.
- A fault from ring 3: report the syndrome as now, mark the task dead, `schedule()` to
  something else. A fault from ring 0 keeps today's `FATAL — halting` behaviour
  unchanged — a kernel bug must stay loud.
- The report must name the task (aarch64 already does this via `TPIDR_EL1`/`PerCpu`
  without taking the scheduler lock — 7.3's reporter; reuse it rather than inventing a
  second mechanism).

**Acceptance:** a new test faults ring 3 on purpose and the suite **reaches the next
test**. That is the whole criterion and it cannot be faked: a halted node reports
nothing at all, and the harness's exit contract (serial sentinel + `isa-debug-exit` /
PSCI `SYSTEM_OFF`) distinguishes "died mid-suite" from "hung" from "finished".

**Falsification:** revert the ring-3 branch and the suite must stop mid-run rather than
fail a test — the two outcomes look different in the harness by design.

**Hazard to check, not assume:** the aarch64 SVC-exit invariant
(`exceptions.rs` asserts `DAIF.I` still set at `eret`, because the
`ELR_EL1`/`SPSR_EL1` write-back is only atomic while masked). A recovery path that
reaches `schedule()` from an abort vector must satisfy the same discipline that caught
8.9's `SYS_SCHED_YIELD` bug on its first run. **UNVERIFIED:** whether `schedule()`'s
`debug_assert!` on masked interrupts (added 7.3) already covers the abort vector, or
only the timer path.

---

### 9.2 — The uaccess fixup both architectures are missing

**Deliver:** an exception table — faulting instruction registered, abort handler
redirects to a fixup returning `-EFAULT` — so `copy_from_user`/`copy_to_user` fail the
syscall instead of the node. One implementation in `arch::uaccess`, as 8.6 established,
with the per-arch part being only how the abort vector finds the table.

This also closes the **TOCTOU window** between `user_range_ok`'s walk and the copy,
open on x86 since Phase 3: with a fixup, the race's bad outcome becomes `-EFAULT`
instead of a fatal abort, which is the only reason the window was tolerable to leave
open this long.

**Note what must NOT be deleted.** `arch::aarch64::uaccess::*_bounds_only` exists
because the strong check resolves through the process table, and the bare-EL0 self-tests
(`user_selftest`, `el0_ipc`, the soak) drop to EL0 with **no process** on purpose. For
them the strong check is not stricter but *wrong*. 8.6 recorded this; it is the kind of
note that gets "cleaned up" by a later reader.

**Acceptance:** a test passes a deliberately-unmapped-but-in-range pointer to
`SYS_STAT` and gets `EFAULT` back, on both arches. Today that pointer passes
`user_range_ok`'s bounds check and the copy's abort is fatal — i.e. **this test is
exactly the one-syscall node halt 8.6 identified and avoided by routing through the
stronger check.** Now it gets handled instead of avoided.

---

### 9.3 — The hostile-userspace suite (M1)

Only writable after 9.1 and 9.2. **Deliver** a fault-injection test class covering, at
minimum: wild store to kernel space, unmapped instruction fetch, privileged instruction
from ring 3, syscall with a hostile pointer (9.2's case), capability violation on each
cap type, and a container escape attempted *through the hardware* rather than through a
path string.

Each asserts the same three things: the offender is dead, the kernel still schedules,
and the suite continues.

**The vacuity trap, named in advance.** Phase 8's lint exists because "a passing line
carrying no information" is this project's recurring failure mode — 39 `Ok(())` stubs
once reported a vacuous "54 passed", and `test_pci_scan` was nearly given a body that
duplicated two other tests to empty a list. A fault-injection test that *fails to
provoke its fault* passes identically to one that provokes and survives it. So **every
test in this class must assert that the fault happened**, not merely that the node
lived — a counter the handler bumps, checked before and after. Mutation-test each by
removing the provocation and watching the test fail.

**Extend the 8.10 lint** to this class: its current shape looks for an aarch64-gated arm
whose body is `Ok(())`/`{}`. A fault-injection test whose provocation is `cfg`'d out on
one arch is the same cheat in a new costume.

---

### 9.4 — The benchmark harness (M2, part 1)

**Deliver** `cargo xtask bench --arch {amd64,arm64}` and an arch-neutral `bench` module
measuring: boot time to shell, context-switch latency, IPC round-trip throughput, frame
and heap allocation rate, container cold start.

**The measurement discipline is the hard part, and Phase 7 already learned it.** 7.3's
scheduler fairness test records that under TCG, loop iterations varied **4.5× between
identical boots** and "says nothing about the scheduler" — fairness had to be measured
in *ticks resident* instead. The same trap applies to every metric here, and worse:
**CI runs under TCG, which is not a performance environment at all.** A benchmark whose
number is dominated by the emulator measures the emulator.

So each metric must declare its time base and its noise floor, measured not assumed:

- Cycle-accurate where available (`rdtsc` / `CNTVCT_EL0`), tick-based where not.
- Each metric runs *n* times in one boot and reports median + spread, not one sample.
- **A metric whose run-to-run spread exceeds its regression band is not a metric** — it
  gets reported as unusable rather than tracked, because a band wider than the signal
  can only ever fire on noise.

**Acceptance:** `bench` runs on both arches and emits a stable machine-readable set.
Stability is the criterion, measured by running it ten times and reporting each metric's
spread — *before* any baseline is committed in 9.5.

**Open question for review, not a decision:** whether CI benchmarks are worth having at
all under TCG, or whether 9.5's gate should fire only on metrics whose TCG spread is
demonstrably tight (plausibly the counted ones — IPC round trips, allocations — and not
the wall-clock ones). Deciding this *before* 9.4 measures the spread would be the error
this project keeps making: asserting a number's quality before taking it.

---

### 9.5 — Baselines, history, and a regression gate (M2, part 2)

**Deliver** a committed baseline per architecture, a CI step comparing against it, and a
band per metric derived from 9.4's measured spread rather than chosen.

**The failure mode to design against is the one this repo has hit three times.**
`LIMINE_BRANCH` read as a pin and was a comment; eighteen skip reasons asserted
dependencies satisfied sub-phases earlier; `boot.rs` stated the tick-bound rule in one
place while two loops ignored it. A committed baseline is exactly that kind of
artifact — a file that keeps asserting a performance claim after it stops being true,
and whose natural "fix" when CI goes red is to regenerate it. So:

- The baseline records the **commit, architecture, QEMU version and accelerator** it was
  taken on. A comparison across a different accelerator is refused, not scaled.
- Regenerating it is a deliberate, reviewed diff, exactly as `verify-servers --update`
  is for the hash manifests — the precedent is in the tree and in `build.yml`'s comment.

**Acceptance (M2):** mutation-tested. Insert a deliberate slowdown on a measured path;
CI must go red naming the metric. A gate that has never fired is a gate that does not
work, and committing it green is committing an untested gate.

---

### 9.6 — The three gaps CI cannot see

- **An amd64 shell smoke**, the counterpart to `arm64-shell-smoke`. This closes a gap
  open since 8.7 and is how `run`-halts-the-machine would have been caught on amd64.
  `SHELL_DRIVE` is shared where the commands are identical.
- **An OVMF boot of the amd64 ISO** in CI, so `BOOTX64.EFI` is executed before it is
  published. Needs an OVMF install step; the arm64 side already does this with AAVMF.
- **`run` from the shell.** Two separable problems, both measured in 8.10: the demo
  image's `/init` is `embedded::LINUX_SMOKE`, a *test fixture* that reports by writing
  to a page only the test harness maps, so it faults immediately; and neither arch
  recovered from that fault — which **9.1 fixes**. What remains here is giving the demo
  image a payload that is a program. Then `run` joins both shell smokes.

**Why this is its own sub-phase and not spread across the others:** each of these is a
case where the suite reported green over inert or unexecuted code. That is the same
defect three times, and grouping them makes the pattern visible in one diff.

---

### 9.7 — Finalize

mdbook `testing.md` (the measurement discipline, the exit contracts per arch, how to
read a benchmark diff); trackers reconciled in the same commit as the code, per the
rule that has kept the status line true since 8.7; and the **Phase 10 prerequisite
list** written down — chiefly the live registry transport, resource limits, container
networking and `exec`, the four things 9's re-scoping moved out.

## Invariants

1. **amd64 stays green every sub-phase.** The suite is the gate, not a judgement.
2. **No test is retired, skipped or weakened to get green.** The 8.10 lint enforces the
   aarch64 half of this; 9.3 extends it to fault injection.
3. **Every new test must be able to fail.** Mutation-test it: remove the thing it
   asserts and watch it go red, by name. An untested test is a passing line carrying no
   information, and this repo has shipped 39 of those before.
4. **A claim gets checked before it gets written.** Nine of Phase 8's v1 plan claims and
   fourteen of its v2 claims were false. This file marks what it has not verified.
5. **A number is reported with its spread.** A single sample under TCG is not a
   measurement.
6. **Trackers change in the same commit as the code they describe.** Three sub-phases
   in a row left the status line stale when this was not enforced.
7. **A CI step lands with or after the code it invokes, never before.** 8.6 broke
   `main` for two runs this way.

## Risks and open questions — for adversarial review

1. **Is M1 achievable without a scheduler change?** Killing the current task from an
   abort vector means returning into the scheduler from an exception context that was
   not a timer tick or an SVC. Both arches have exactly one such path today and it is
   the tick. **UNVERIFIED.**
2. **Does the exception table need linker support?** Linux puts fixups in a dedicated
   section sorted at link time. Both `linker-aarch64.ld` and the amd64 script would need
   it. **UNVERIFIED** — and if so, 9.2 is larger than it reads.
3. **Are TCG benchmarks worth gating on?** See 9.4's open question. The honest answer
   may be "only the counted metrics", which would make 9.5's gate narrower than the
   roadmap implies. Worth settling with data before building the gate.
4. **Does fault recovery interact with the container runtime?** A container whose `/init`
   dies is a container that should report exit status, not one that silently loses a
   task. `container::registry` tracks containers; whether it learns of a task death is
   **UNVERIFIED**, and if it does not, 9.1 creates a zombie-container class that did not
   exist when faults were fatal.
5. **Is "boot time to shell" measurable at all in CI?** It includes QEMU and firmware
   startup. Possibly only the kernel-internal segment is meaningful, which changes what
   the metric means. **UNVERIFIED.**

## Scope statement

**In:** fault recovery, the uaccess fixup, the hostile-userspace suite, a benchmark
harness with baselines and a regression gate, the three invisible CI gaps, docs.

**Out, with the reason stated rather than deferred silently:** resource limits,
container networking, container `exec`, multi-container isolation (four features that do
not exist — Phase 10); cloud validation (no driver in the tree runs on any of the three
clouds — the unwritten hardware phase); real container images (needs the live registry
transport deferred in Phase 5 — Phase 10's largest prerequisite); GICv3 (retires nothing
and the reason it was once prioritised turned out to be false).
