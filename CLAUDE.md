# ThemeliOS

An experimental capability-based microkernel OS written in Rust, designed as a secure foundation for running container workloads in cloud environments. "Themelio" (θεμέλιο) is Greek for "foundation."

## Project Overview

ThemeliOS is a from-scratch kernel — it does not use or build on top of Linux. It implements its own scheduler, memory manager, IPC, and isolation primitives. The long-term goal is a minimal, immutable OS that boots, runs OCI-compatible containers, and serves as a Kubernetes/K3s worker node.

## Architecture

- **Microkernel**: minimal kernel providing memory management, scheduling, IPC, and capability enforcement. Everything else (drivers, filesystems, networking) runs in userspace.
- **Capability-based security**: all resource access is mediated by unforgeable capability tokens. No ambient authority — processes can only access resources they've been explicitly granted.
- **Immutable root**: the root filesystem is read-only. Nodes are cattle, not pets. Updates are whole-image swaps.
- **No SSH, no shell**: all management is via an external API. There is no interactive login.
- **Logging**: RAM-backed ring buffer with real-time streaming to external collectors. No persistent log storage on-node.

## Target Platforms

- **Primary**: x86_64 (amd64)
- **Secondary**: aarch64 (arm64)
- **Dev/test**: QEMU/KVM
- **Future**: bare metal (headless), AWS, GCP, Azure

## Tech Stack

- **Language**: Rust (nightly, `#![no_std]`)
- **Build system**: `cargo` workspace with `xtask` pattern (no Makefile)
- **Testing**: QEMU-based boot tests via `cargo xtask run`
- **Docs**: `rustdoc` for code, `mdbook` for architecture and usage documentation
- **CI**: GitHub Actions (future)

## Project Structure

```
themelios/
├── kernel/              # The kernel crate (no_std)
│   ├── src/
│   │   ├── main.rs      # Kernel entry point
│   │   ├── arch/        # Architecture-specific code (x86_64, aarch64)
│   │   ├── mm/          # Memory management (physical, virtual, allocator)
│   │   ├── sched/       # Scheduler
│   │   ├── cap/         # Capability system
│   │   ├── ipc/         # Inter-process communication
│   │   ├── drivers/     # VirtIO and platform drivers
│   │   ├── fs/          # Filesystem (read-only root, ephemeral layers)
│   │   └── net/         # Network stack
│   └── Cargo.toml
├── xtask/               # Build/run/test tooling (runs on host)
│   ├── src/
│   │   └── main.rs
│   └── Cargo.toml
├── docs/                # mdbook documentation
│   ├── book.toml
│   └── src/
│       ├── SUMMARY.md
│       └── ...
├── Cargo.toml           # Workspace root
├── rust-toolchain.toml  # Pins nightly toolchain
├── CLAUDE.md            # This file
├── LICENSE              # MIT
└── .cargo/
    └── config.toml      # Per-target build flags, linker scripts
```

## Code Style

### Comments and Documentation

**All code must be extensively commented.** This is a learning project and a complex system — comments are mandatory, not optional.

- Every public function, struct, enum, trait, and module gets a `///` doc comment explaining what it does, why it exists, and how it fits into the larger system.
- Non-obvious logic, Rust idioms, and OS/hardware concepts get inline `//` comments.
- Each module (`mod.rs` or top-level file) gets a `//!` module-level doc comment explaining the module's purpose and design.
- When implementing OS concepts (page tables, scheduling algorithms, capability systems), explain the concept, not just the code.

### Rust Style

- Follow standard Rust conventions (`rustfmt` defaults).
- Use `clippy` with default lints.
- Prefer safe Rust. Use `unsafe` only where hardware interaction or performance demands it, and always document why it's safe with a `// SAFETY:` comment.
- All `unsafe` blocks must have a corresponding safety comment.

## Build Commands

Architecture is selected by **one** flag, `--arch`, on every command that produces or runs
a kernel. It accepts `amd64` | `x86_64` | `x86-64` and `arm64` | `aarch64`. There is no
`--amd64` / `--arm64` shorthand: two spellings of one selector drift, and a silently
ignored flag builds the default architecture while reporting success. Omitting it selects
amd64, but prefer naming it on both sides so the two commands read as a pair.

```bash
# Build the kernel
cargo xtask build --arch amd64        # x86_64-unknown-none
cargo xtask build --arch arm64        # aarch64-unknown-none-softfloat

# Build kernel and create bootable ISO (without launching QEMU)
cargo xtask iso --arch amd64          # target/themelios-amd64.iso
cargo xtask iso --arch arm64          # target/themelios-arm64.iso

# Build, create ISO, and run in QEMU (headless, serial output to terminal;
# lands at the debug shell — Ctrl+A, X to quit QEMU)
cargo xtask run --arch amd64
cargo xtask run --arch arm64

# Same, but with a QEMU graphical window
cargo xtask run --arch amd64 --display

# Run the test suite (same 55 tests on both; unported subsystems report [SKIP])
cargo xtask test --arch amd64
cargo xtask test --arch arm64

# Both suites bind a fixed host TCP port, so two cannot run concurrently.
THEMELIOS_TEST_PORT=15107 cargo xtask test --arch amd64

# Build documentation
cargo xtask docs
```

## Development Setup

### Prerequisites

Host tools the build/test pipeline shells out to (Rust itself is managed by
rustup via `rust-toolchain.toml`, not the OS package manager):

- Rust nightly toolchain (pinned via `rust-toolchain.toml`)
- QEMU: `qemu-system-x86_64` and `qemu-system-aarch64`
- `xorriso` (bootable ISO creation)
- `mksquashfs` from `squashfs` / `squashfs-tools` (SquashFS root image, Phase 3)
- `mkfs.ext2` from `e2fsprogs` (ext2 data volume image, Phase 3; keg-only on
  macOS — `xtask` resolves the keg path automatically)
- mdbook (for documentation)

On macOS these are declared in the repo's `Brewfile` — run `brew bundle` to
install them all. See the [development setup guide](docs/src/dev-setup.md) in
the mdbook for per-OS instructions.

## Milestone Roadmap

**Important**: Milestone status is tracked in two places that must be kept in sync:
1. This table below
2. `docs/src/milestones.md` — both the summary table at the top and the inline status label on each phase heading

When starting or completing a phase, update all three locations (this table, the docs summary table, and the docs phase heading).

| Phase | Goal | Status |
|-------|------|--------|
| **0** | Boot on QEMU, serial output | Complete |
| **1** | Memory allocator, scheduler, interrupts (x86_64) | Complete |
| **2** | Capability system, process isolation, IPC, audit logging | Complete |
| **3** | VirtIO block driver, read-only FS, ephemeral layers | Complete |
| **4** | VirtIO net driver, TCP/IP stack | Complete |
| **5** | OCI containers, Linux syscall compat, exec, registries | Complete (core; real-image busybox, live registry transport, ring-3 oci-server deferred) |
| **6** | Docker-compatible management API | Complete (core; TLS/mTLS, exec/streaming, live docker CLI, networks/images deferred) |
| **7** | aarch64 port (boot, memory, scheduler, shell) | Complete (ring-0 core; EL0/storage/net/containers deferred) |
| **8** | aarch64 parity (EL0, storage, net, containers) | **Complete — parity reached** |
| **9** | Testing and benchmarks | **In progress — 9.1–9.3 done (harness verdict chain; userspace fault kills the task; the kill is reported)** |
| **10** | Kubernetes worker node (full parity) | Not started |
| **11** | GPU support across clouds | Not started |
| **12** | Production operations (observability, updates) | Not started |

## Branches

**Name new branches `rudimk/<topic>`, not `claude/<topic>`** (e.g.
`rudimk/phase-9.2-fault-kill`). Each sub-phase is a fresh branch + PR off the latest
`main`. Branches created before Phase 9.2 use the old `claude/` prefix; leave those names as
they are rather than renaming history.

## Current Status — resume here

_Single source of truth for "where are we / what's next". Update the relevant
line when finishing a sub-phase. Detailed per-sub-phase checklists live in
`.sisyphus/plans/` (tracked in git); the git commit history has the full
narrative per commit._

**Phase 9.3 — the fault-kill is reported outside the kernel: COMPLETE.** A container whose
`/init` faults now reads as **`exited`, code 139** through `SYS_MGMT` inspect and list, in
the same test (`test_container_fault_reports_exit`, the plan's acceptance). One hook,
`process::record_exit`, writes the process table *and* the container registry. The fault
reaper calls it (139 for a memory fault, 132 for an undefined instruction, via
`fault::exit_code_for`), and so does `exit_group`. That closes the **zombie-container
bug**: a container started through the management API used to sit at `running` forever
after a normal exit. `test_container_registry` had hidden it by calling `note_exit` by hand,
and now must reach `Exited` unaided. New `AuditOp::FaultKill` (the 14th variant), logged on
the kill path. **The stale-`TaskId` hazard was live, not latent.** A task killed while
blocked in `ipc_receive` stayed queued, and the next `ipc_send` delivered into its inbox and
returned `Ok`, so the message was lost. It was fixed (`ipc::forget_task`, called from
`kill_task`) rather than only pinned, and `alloc_id` now documents why ids must not be
reused before every stored `TaskId` is audited. The teardown inventory, with a decision per
row, is in `fault.rs`'s module docs: user data pages, endpoints, server-side fds and
sockets are leaked with reasons and owners. The shell's `run` waits on the registry row, so
`arm64-shell-smoke` now drives `run` and asserts `exited with code 139`. That command halted
the node from Phase 5 until 9.2. Suite **58**, `EXPECTED_FAULTS_RECOVERED` **3**, ratchet
58. **One change is untested:** `thread_exit` records the exit when the last thread calls
plain `exit`, but no payload does that, so disabling it leaves the suite green (owner 9.4).

**Phase 9.2 — a userspace fault kills the task, not the node: COMPLETE.** Both
architectures now recover from a fault raised by ring 3 / EL0 instead of halting. The
predicates are the plan's: amd64 `frame.cs & 3 == 3` gated by an enumerated
`USER_RECOVERABLE_VECTORS` list (`idt.rs`); aarch64 slot 8 checked before the class, gated by
`EL0_RECOVERABLE_ECS`, which includes `0x18` (trapped MSR/MRS) (`exceptions.rs`). Both call
`fault::kill_current_for_fault`. It marks the task `Dead` through the new
`sched::kill_current_from_exception`, records the fault and bumps `faults_recovered()` (a
plain static, not `PerCpu`, because of the user GS base). It then queues the process for a
new **reaper task**, calls `schedule()`, and panics if that returns. `run_tests` asserts
`passed + failed == TESTS.len()` and prints `[test] RAN: n RECOVERED: m`. 9.1's tripwire
fired as designed; the harness now requires `RECOVERED == EXPECTED_FAULTS_RECOVERED`, read
from `test_runner.rs`. Suite **56** (`test_userspace_fault_kills_task`: one memory fault and
one undefined instruction per architecture, each held to exactly +1 on the counter with
death read from the scheduler). Ratchet minimum raised to 56. amd64 also gets a lock-free
`sched::CURRENT_TASK_HINT` for the fatal reporter.

**A use-after-free the plan did not list, now closed for every caller.** Switching from a
dead user task to a kernel task never touches CR3 / `TTBR0_EL1`, so a process torn down
afterwards had its root freed *while installed*. That covers the reaper, and every test
that destroys an exited server. `AddressSpace::destroy` now moves the CPU off an
installed root first (`paging::release_user_root`). The fault test **could not see the bug**:
deleting the guard left the suite green, because freed table frames keep their contents
until reused. So it has its own direct check, `destroy_moves_off_installed_root`, which
fails on that mutation. The payloads are two `global_asm!` blobs loaded through
`spawn_server` as flat binaries, so 9.2 did not need 9.4's payload pipeline. Also fixed: a
pre-existing race in which `test_container_registry` and `test_container_run` read the exit
status before `exit_group` had run (plan D8).

**Phase 9.1 — the harness can see: COMPLETE (xtask only, no kernel change).** Both
`cmd_test` paths now decide a run in three steps, in order: (1) fail on any entry in
`FATAL_SIGNATURES` — one list, renamed from `AARCH64_BOOT_FAILURES`, now also carrying
amd64's `FATAL — halting CPU`; (2) fail unless the `Results:` line parses and adds up
(`passed + failed + skipped + arch_only == total == SUITE_SIZE`, each count matched against
the per-test lines, skips and arch-only within the ratchet, `failed == 0`); (3) only then
honour exit code 3 / the PASS sentinel. amd64 captures serial to
`target/amd64-test-serial.log` instead of inheriting stdout, and stops 2 s after a fatal
signature instead of waiting out 180 s. **The `RAN:` clause landed against the existing
`Results:` line (it is the same quantity); `RECOVERED:` is deferred to 9.2**, which owns
its producer — and the harness *fails* any log containing `[test] RAN:` or
`[test] RECOVERED:` until it is taught to check them, so 9.2 cannot forget. New `xtask`
unit tests: the suite ratchet (`SUITE_SIZE >= 55`, every `SKIPPED` arm empty, every
`ARCH_ONLY` arm `<= 1` — the skip bound is not in the plan, whose four-line version misses
"move a test to `SKIPPED`"), every workflow `cargo xtask <cmd>` is in the new `COMMANDS`
dispatch table, and every kernel self-test `[tag] … FAIL` literal is covered by a fatal
signature. All mutation-tested; see the 9.1 PR.

**Phase 9 — testing and benchmarks: IN PROGRESS. Plan v2 is written and reviewed;
9.1–9.3 are implemented; 9.4 (the fault-payload pipeline) is next.** Plan in `.sisyphus/plans/phase9-testing-benchmarks.md`, nine
sub-phases, after three adversarial review passes that returned REVISE unanimously and
falsified **eleven v1 claims** — including both architecture predicates 9.1 was built on,
the dependency arrow between the first two sub-phases, and the acceptance criterion of the
sub-phase that would have been written first, which passes against an unmodified kernel.
One v1 sub-phase is cut and one is split into four. Read **Corrections from v1** at the
foot of that file before trusting anything in it.

**The finding that orders the phase: nothing in ThemeliOS fails cleanly.** A fault raised
by ring 3 halts the machine on both architectures — `idt.rs:488-500` returns only for
`#BP` and otherwise does `loop { cli; halt }`, with the privilege level *printed* and
never tested in the decision; aarch64's EL0 aborts arrive at slot 8, fall through
`_ => {}` at `exceptions.rs:514` and reach `panic!`. So every isolation test in the suite
asserts a clamp that fires before the hardware would, and **cannot do otherwise**: the
only way to learn what happens when a clamp is bypassed is to let ring 3 touch memory it
does not own, which halts the node. `isolation-smoke` does probe from ring 3 and is
refused; what has never been observed is a **hardware fault** from userspace.

Three things it turned up that are true of `main` right now, independent of this phase:

  * **`AddressSpace::destroy` frees page *tables* only** — its innermost loop frees the
    leaf table and there is no loop over a PT's entries, so **the 4 KiB user data pages
    are never freed**, and nothing else frees them either. A hostile userspace is a
    memory-exhaustion attack today.
  * **Zombie containers already exist.** `mgmt::start` sets `Running`, only `stop` sets
    `Exited`, and `linux::thread::exit_group` never touches the registry — so a container
    started through the management API whose `/init` exits normally sits at `Running` in
    `docker ps` forever.
  * **A stale `TaskId` hazard is latent behind an apparently unreachable branch.** A task
    killed while blocked in `ipc_receive` stays in the endpoint's receiver queue, and a
    later send would write `DELIVERY_TABLE[stale]` and `wake_task(stale)`. Harmless only
    because `Scheduler::alloc_id`'s slot-reuse branch cannot be reached as written
    (`sched/mod.rs:123-134`), so ids are never recycled and the task `Vec` grows forever
    instead. **One well-intentioned fix to `alloc_id` turns that leak into cross-task
    message injection into an unrelated live task.**

**Phase 8 — aarch64 parity: COMPLETE. PARITY REACHED.**

```
amd64:   55 passed, 0 failed, 0 skipped, 0 arch-only, 55 total
aarch64: 54 passed, 0 failed, 0 skipped, 1 arch-only, 55 total
```

`test_runner`'s `SKIPPED` list is **empty on aarch64**, which is the measure this phase set
itself when it opened at 16/55. The single `ARCH_ONLY` entry is `test_pci_scan`, reported
as `[ARCH]` rather than `[SKIP]` with its reason: PCI config space and BARs do not exist on
QEMU `virt`, and the two assertions that would survive translation are already made on both
architectures by `test_virtio_discovery` and `test_virtio_transport`. See 8.10 below for
why inventing a body for it would have been the loophole rather than the fix.

**Phase 9 is now in progress — see above.** Real ARM server hardware remains deliberately
unplanned — see the Tier 5 note further down, which is now the phase that follows parity
rather than a hypothetical.

**History:** ✅ 8.spike (EL0 round trip proven), ✅ 8.1
(arch-neutral discovery seam + `PlatformInfo`), ✅ 8.2 (`VirtioTransport` trait + PCI impl
extracted), ✅ 8.3 (virtio-mmio — the first sub-phase to move the ratchet, retiring
**seven** skips, not the eight the plan projected), ✅ 8.4 (EL0: 8.4a–e — entry/exit,
syscall dispatch, address spaces, the EL0 soak, FPSIMD context), and 8.5 (userspace
servers on aarch64) — ✅ 8.5a (arch-partitioned server staging + the blob
hash manifest), ✅ 8.5b (the native syscall ABI on aarch64 — one number list shared by
kernel and `libthemelios`, the IPC dispatcher, and `libthemelios`' 25 wrappers collapsed to
three positional primitives per arch), ✅ 8.5c (**the userspace servers build for
aarch64**: all seven flat servers plus `elf-smoke`, staged and hashed as
`servers-arm64.sha256`), ✅ 8.5d (**the servers actually run**) — which completes 8.5 —
✅ **8.6 (storage)**, ✅ **8.7 (networking)**, ✅ **8.8 (arch-neutral Linux dispatcher,
amd64-only, 0 skips by design)**, ✅ **8.9 (the aarch64 Linux table, retires 4)** and
✅ **8.10 (containers + management API, retires 7 — the parity gate)**.

**GICv3 was never done**, at any point in the phase — it was scheduled after 8.5, then
deferred past 8.6, 8.7, 8.8, 8.9 and 8.10 in turn. It retires no skips, so it never moved
the parity measure, and the reason it was originally prioritised turned out to be false.
See the GICv3 note further down; it is hardware-phase work now, not Phase 8 work left
undone.

**8.10 — containers and the management API: COMPLETE. THE PARITY GATE.** Seven skips
retired — `test_container_run`, `test_container_isolation`, `test_container_confinement`,
`test_container_registry`, `test_container_logs`, `test_management_capability`,
`test_api_server` — taking aarch64 **46 → 54 of 55 with `SKIPPED` empty**. amd64 stays
55/55. All four arm64 smokes pass; both hash manifests match unchanged.

`mod container` and `mod mgmt` un-gated with **zero code changes** — the third time in four
sub-phases, after `mod fs` (8.6) and `net::socket` (8.7). So did `bring_up_ext2_mount`, the
seven tests, the four shell commands and the api-server spawn, that last exactly as 8.7
predicted when it extracted `boot_userspace`: one `cfg` deleted, no new code.

**`shell/mod.rs` is down from 20 `#[cfg]` sites to 2, and the plan's prose exception was
wrong.** Its acceptance criterion named three sites in `shell::init` as "legitimately
architecture-specific". One was not: the shell's `assign_task_to_kernel` call was gated on
"aarch64 has process *identity* but no process table to register with", which 8.5d
falsified — and the aarch64 boot path has registered tasks 0 and 1 ever since, so the table
was there and only the shell was missing from it. `procs` listed one fewer task under PID 0
on aarch64 for five sub-phases. **This is the lesson worth keeping from the whole plan:** a
prose exception is compiled against nothing. 8.10's own exception is machine-checked
instead.

**The two "reframed, not ported" entries needed different answers**, and the plan treated
them as one problem:

  * **`test_syscall` is genuinely portable** and runs on both now. The property — the
    syscall entry mechanism is configured and its dispatcher behaves — holds wherever there
    are syscalls; only the registers differ. The aarch64 body checks `VBAR_EL1` against the
    installed vector table and its 2 KiB alignment (which the register silently requires,
    ignoring the low 11 bits), then drives `dispatch` with a synthetic frame: `SYS_NULL` →
    0, an unimplemented number → `ENOSYS`. Its docs name the part of the x86 body it does
    **not** reproduce — the real ring-3 round trip — and where that coverage lives instead
    (`el0_ipc` and the EL0 soak, boot gates the CI smokes assert), rather than letting a
    green line imply equivalence.
  * **`test_pci_scan` cannot be reframed honestly.** It asserts that config space is
    readable, that a VirtIO-vendor device exists, and that one has a non-zero BAR. The first
    and third are facts *about PCI*. The two that would survive translation are already
    asserted on both arches by `test_virtio_discovery` (the exact device multiset through
    the discovery seam) and `test_virtio_transport` (opens the transport, negotiates
    features, sets up a virtqueue, sets `DRIVER_OK` — strictly more than "a BAR is
    non-zero"). An aarch64 body would assert what two other tests already assert, to make a
    list read empty: **the plan's own loophole in a different costume**, not an early
    `return Ok(())` but a passing line carrying no information.

Hence `ARCH_ONLY`, a category distinct from `SKIPPED`, counted in `run_tests`' opening
assertion (`TESTS + SKIPPED + ARCH_ONLY == SUITE_SIZE`) and reported as `[ARCH]`. A skip is
work outstanding; an arch-only entry is a decision carrying its reason.

**The loophole lint the plan asked for is implemented narrower than written, and
mutation-tested.** Banning `#[cfg]` in a ported test's body flags five tests and four are
honest — `test_interrupts`, `test_page_tables`, `test_shared_memory` and `test_syscall` each
assert a property both arches have through mechanisms that differ, so the per-arch arms
*are* the work; the fifth, `test_audit`, matches inside a comment. A lint that flags correct
code gets deleted, or pressures the next author to weaken a test to quiet it. So it looks
for the cheat's shape instead — an aarch64-gated arm whose body is `Ok(())`, `return
Ok(())` or `{}` — with comments stripped first. Zero hits across all 55 bodies, committed
while clean so the first thing it ever reports is a regression. Injecting the cheat into
`test_container_run` fails it by name.

**Three defects the trackers had predicted, each confirmed by measurement rather than taken
on trust:** `console_write`'s aarch64 arm reaching serial with no container capture buffer
(8.9 wrote that un-gating "deletes this split" and named the test; the first run failed
`test_container_logs` and nothing else), `SYS_MGMT` answering `ENOSYS` as the last entry in
the aarch64 dispatcher's explicit list, and the arm64 test path never spawning the host-side
TCP peer (8.7's Deliver list asked for it and CLAUDE.md said it moves with
`test_api_server`; it did).

**Four things the plan did not have:**

  * **The mgmt ABI had two unsynchronised copies of its nine verb selectors** — the
    kernel's and `libthemelios`', under a comment admitting "kept in sync by hand, like the
    other proto tables". They agreed, 9 for 9. Single-sourced into `arch/syscall_abi.rs`
    now. The hazard is not a wrong number but what one *does*: slot 0 selects the verb, so
    drift means the api-server asks for `list` and the kernel performs `create` — the call
    succeeds, doing something else. Both hash manifests matched unchanged afterwards, which
    is the evidence the move was value-preserving.
  * **`arg_native5`**, added with its first consumer exactly as `arg_native4`'s docs
    required. `libthemelios` passes `[op, cap, in_ptr, in_len, out_len, out_ptr]`, so the
    output *pointer* is native slot 5 and the *capacity* slot 4, crossed against the Linux
    `arg4`/`arg5`. Confusing them hands `emit` the capacity as an address — a wild kernel
    write into ring 3, amd64-only, invisible to an arm64 run. 8.7's
    `SYS_SENDTO`-to-port-0 bug one register over.
  * **The host peer's retry window was a hard-coded 85 s**, half the amd64 suite's budget
    and fine for its only caller. The arm64 budget is 1200 s and `test_api_server` runs near
    the end of a ~600 s suite, so the peer had long exited and the guest waited forever — a
    hang, not a failure, because nothing in the guest distinguishes "the host has not
    connected yet" from "the host never will". The same mis-sizing 8.6 and 8.7 made six
    times between them, so the deadline is now the caller's own suite budget through one
    named constant.
  * **The readiness gate broke silently when this sub-phase appended to `boot_userspace`.**
    8.7's gate keyed on the last line that function printed; 8.10 added the api-server spawn
    after it, so the gate fired mid-spawn again and 8.7's documented corruption returned —
    `cat /docs/readme.txt` failed in a run that had passed minutes earlier. Keying on a line
    that moves whenever a step is appended was the bug; `boot_userspace` now prints
    `Userspace bring-up complete.` and the gate keys on that.

**`run` from the shell halts the machine, on both architectures, and has since Phase 5.**
The demo image's `/init` is `embedded::LINUX_SMOKE` (`container::demo_bundle`) — a Phase 5.1
*test payload* that reports by writing to a page the kernel maps for it at `0x0600_0000`,
with `0x0600_0800` as its TLS base. `test_linux_exec` and `test_container_run` map a
`SharedRegion` there first; the shell's `run` does not, so `/init` faults at once. Measured:
`FAR_EL1 = 0x0600_0800`, translation fault, from `ELR_EL1 = 0x0021_01a4` inside the
payload's own `_start`.

It is then fatal on aarch64 under the 7.2 handler **and on amd64**, whose `idt.rs` treats
every exception but `#BP` as fatal *without testing whether the fault came from ring 3*. I
guessed amd64 would merely kill the task and checked rather than asserting it; it does not.
So `run` has been unusable from the shell on amd64 too, unnoticed because no amd64 shell
smoke exists — the gap recorded since 8.7.

Two separable problems, neither 8.10's and both now measured rather than suspected: the
demo image needs a payload that is a program rather than a test fixture, and **neither
architecture recovers from a userspace fault by killing the process.** The second is the
more serious and belongs to whichever phase takes robustness. The container runtime itself
is proven on ARM by `test_container_run`, the plan's acceptance criterion, which passes.

**`ps` now runs in `arm64-shell-smoke` (11 commands).** The suite structurally cannot cover
the shell — test mode never calls `boot_userspace` — and this is the third sub-phase running
to un-gate commands in it after 8.6 and 8.7 each left a set inert. `run` is deliberately not
driven, for the reason above.

**Now enforced in CI** (`385492d`, landed on the 8.10 branch before merge): `build.yml`
runs `cargo test -p xtask` as the amd64 job's first step, before any apt install, so the
lint and the three existing unit tests — including 8.9's guard against the smoke-ELF lists
diverging — execute on every push. Confirmed from the job log rather than the exit code:
`running 4 tests … 4 passed`.

Note what the step does *not* protect, because the gap is the next reader's trap. The
lint matches one syntactic shape in one file: an aarch64-gated arm whose body is
`Ok(())`/`{}`. It cannot see `SUITE_SIZE` being lowered, nor an entry moved from `TESTS`
to `SKIPPED` — the kernel's `TESTS + SKIPPED + ARCH_ONLY == SUITE_SIZE` assertion simply
**re-balances**, and it is an assertion about table sizes before anything runs, i.e.
about the source file rather than about execution. So Phase 8's result — 0 skipped, 1
arch-only — is defended by nothing but the number appearing in a log that no gate parses.
A four-line `xtask` ratchet (`SUITE_SIZE >= 55`, `ARCH_ONLY.len() <= 1`) would fix that
and is Phase 9 work. **Done in 9.1** (`suite_ratchet_holds`), with a third bound — every
`SKIPPED` arm empty — because the two named here do not catch a move to `SKIPPED`.

**8.9 — the aarch64 Linux table: COMPLETE.** The ratchet moves **42 → 46 of 55** (9 skips
left, 2 of them unretirable by porting); amd64 stays **55/55, 0 skipped**. Four skips
retired: `test_elf_exec`, `test_linux_exec`, `test_linux_fs`, `test_linux_threads`. All six
smoke ELFs now **build** on both architectures — `SERVER_ELFS_ARM64` went from one entry to
six, and the unit test that guarded against adding them early is inverted to guard against
the two lists diverging again.

**Four of the six are also *executed* on aarch64; two are not yet.** `isolation-smoke` and
`confine-smoke` are driven by `test_container_isolation` and `test_container_confinement`,
still skipped here for 8.10, so those two payloads are staged, embedded and hash-pinned
without having run once. That is exactly the position `elf-smoke` occupied from 8.5c to
8.8, and justified the same way — they cannot bit-rot silently, and their `e_machine`
assertions go live on both arches — but **"it builds" is not "it works"**, and 8.10 is where
they are first proven. Stated here because the alternative is 8.10 discovering it.

**The table was the smaller half of the work, and it was generated rather than typed.**
`include/uapi/asm-generic/unistd.h` was fetched from upstream and every name in
`nr/x86_64.rs` resolved out of it mechanically, including the `__NR3264_*` indirection that
`mmap`, `fstat` and `lseek` reach their values through: **36 of 38 resolved**, the two
absentees being `open` and `arch_prctl`. All 14 values the plan's grounding had checked by
hand agreed with the header, and they are now build-time assertions rather than a record
that a check once happened. `nr.rs` also carries the tables-differ assertion 8.8 asked for
— a copied file would be wrong in all 36 places and silent in each, since `fs.rs`'s
dispatcher ends in `_ => return None`.

**The `*at` enumeration the plan wanted is done and the answer is one.** Enumerating
`linux/fs.rs`'s path-taking entry points instead of discovering them one `ENOSYS` at a
time: `open`, `openat`, `newfstatat`, `readlinkat`, `chdir`, `getcwd`. Every one but `open`
exists in the generic table, and the rest the plan listed (`unlink`, `mkdir`, `readlink`,
`chmod`, `access`, `rename`, `link`, `select`, `poll`, `pipe`, `dup2`, `getdents`,
`epoll_*`) are **not implemented on either architecture**, so there was nothing to migrate.
`SYS_OPEN` and `SYS_ARCH_PRCTL` are `#[cfg]`'d rather than given sentinels: a sentinel that
cannot collide with a real number still leaves the arm *reachable*.

**Three latent bugs surfaced, every one of them because a test reached code that had never
run.** This is the sub-phase's actual lesson, and it is sharper than "un-gate and fix":

  * **`mod linux` compiled for aarch64 through all of 8.8 with the x86 ring-3 entry still
    in it.** `linux::elf_trampoline` is private and was reached only from the four skipped
    tests, so on aarch64 it was dead — never codegen'd, its `iretq` never handed to the
    assembler. Green build, wrong function. The only trace was `warning: function
    'elf_trampoline' is never used`, on one architecture and not the other. Worth
    generalising for 8.10, which un-gates two more modules: **on this port, a function dead
    on one arch and live on the other is a port not yet attempted, not one that
    succeeded.**
  * **Nothing routed aarch64's `svc` into the Linux dispatcher.** `arch::aarch64::syscall::
    dispatch` had no personality branch, so the module was compiled and unreachable. It has
    to come *before* `dispatch_native`, because the two ABIs' numbers collide and the
    process's personality — never the number — picks the table. The bare-EL0 self-tests are
    unaffected: they drop to EL0 with no process, and `process::personality` answers
    `Native` for a pid with no table entry.
  * **The Linux dispatcher's interrupt discipline was x86's**, and 7.2's SVC-exit assertion
    caught it on the first run — loudly, naming the invariant, which is that assertion
    earning its keep after three phases of asserting something nothing had tried to
    violate. `SYS_FUTEX` and `SYS_SCHED_YIELD` unmasked interrupts with a bare
    `irq::enable()` and never re-masked, because x86's `sysretq` restores `IF` from the
    saved `RFLAGS` and so does not care. On aarch64 the SVC vector arrives with `DAIF.I`
    set and `exceptions.rs` asserts it is still set at `eret`, since `ELR_EL1`/`SPSR_EL1`
    are single registers and the write-back before `eret` is only atomic while interrupts
    are masked. So `test_elf_exec` passed and then `linux-smoke`'s `sched_yield` panicked
    the kernel in the exit tail. Fixed with the same `blocking()` helper
    `dispatch_native` has had since 8.5b, for the same reason — **and the Linux
    filesystem arm needed it too**, which the panic did not show: those calls block on the
    ring-3 FS server, and the native dispatcher's equivalent arm was already wrapped. A
    task that blocks with `DAIF.I` set is never woken to be scheduled again.

**A fourth claimed bug was not one, and the correction is the most useful thing here.** I
read the context switch as restoring `TPIDR_EL0` without saving it and called that a real
ABI divergence: the register is RW at EL0, aarch64 has no `arch_prctl` because userspace
sets its own thread pointer with one `msr`, so an EL0 write should have been lost at the
first preemption and replaced by `Task::tpidr_el0` (0 for any task that never passed
`CLONE_SETTLS`). The reasoning was clean, the analogy to Linux's `tls_thread_switch` was
real, and the apparent tell was the adjacent FPSIMD block claiming TPIDR used "the same
ordering … for the same reason" when FPSIMD saved *and* restored.

**It is still false.** `arch::aarch64::exceptions`' entry stub does `mrs x3, TPIDR_EL0` and
its exit stub `msr TPIDR_EL0, x3`, so the register is carried across every exception in the
**interrupted task's own frame** and comes back on `eret` whatever the scheduler did in
between. `ExceptionFrame::tpidr_el0`'s own docs say precisely this — "this field and that
restore cover *different* transitions and both are needed" — and I edited the file next door
without reading them.

The save was written, documented with a confident rationale, and **mutation-tested: deleting
it again left the suite at 46/55 with `test_linux_exec` passing.** It is removed. What
survives is the payload's `sched_yield` between the TLS write and the read-back, which does
exercise the frame path and the scheduler's restore interacting across a real reschedule —
more than the x86 payload does — and which is now documented as that rather than as pinning
a save. Two things to carry into 8.10: a mutation test that *fails to fail* is a result, not
a flat tyre; and the FPSIMD/TPIDR asymmetry that looked like a bug is a correct design, so
the next reader should not re-discover it as one.

**The fourth real one is worth reading twice: `test_linux_threads` never exercised the futex
join it is named for.** `threads-smoke`'s old timing meant the child always exited before
the parent's first read of the join word, so the parent took the already-cleared branch and
`sys_futex`'s **blocking path had never run** — on either architecture, since 5.3. Its
comment asserted "on single-core this check + enqueue + block is non-preemptible, so no
wakeup is lost", which is false: the dispatcher's `SYS_FUTEX` arm calls `irq::enable()`
before it, exactly so the park can be preempted. A tick in that window loses the wakeup two
ways — before the `push`, the waker's scan finds nobody; after the `push` but before
`block_current_task`, `wake_task` sees a task that is not `Blocked` yet and does nothing.
Fixed by masking interrupts across re-check → enqueue → block. **It was found by making the
test stricter, not by reading the code**: the new gate forces the parent to park first,
which turned a dormant race into a deterministic hang of the amd64 suite.

**The `clone` falsifiability requirement is met, and meeting it needed something the plan
did not anticipate.** `threads-smoke` now asserts that `CLONE_CHILD_SETTID` wrote the TID
`clone` returned, at the address passed as `child_tid` — fail code 3, the check the
`CLONE_BACKWARDS` argument swap fails. But on a *correct* kernel that assertion is racy
unless the child is stopped from exiting first, since `CLONE_CHILD_CLEARTID` zeroes the same
word. Hence the **start gate**: the child waits (bounded, by `sched_yield`, so a parent that
has already failed cannot hang the suite) until the parent opens it, and the parent opens it
only after reading the TID. Added on **both** architectures, because `sys_clone` carries the
position difference as a `#[cfg]` and an assertion on one side leaves the other side's
branch unchecked — which is also why one amd64 artifact's hash changed.

**Mutation-tested, and the mutation did more than fail its own test.** Swapping the x86
bindings gives `[FAIL] test_linux_threads: threads-smoke: CLONE_CHILD_SETTID wrote the TID
elsewhere (clone arg 3/4 order)` — the predicted failure, written down before the run. It
*also* fails `test_container_registry` with "name lookup resolved to the wrong container",
a test that never calls `clone`. That is the "it compiles, it runs, and it corrupts" claim
made concrete rather than asserted: a kernel store through a pointer userspace meant as
its TLS base does not stay inside the test that provoked it.

Note what the plan got right and in what way it was sharper than written: the join alone
would not have caught the swap, and the reason is not that it is weak. Under the swap the
join word is never written, the parent's first read finds 0, it concludes the child already
exited, and the verdict then depends on scheduling order. The failure mode is not "the test
passes" but "the test's answer is a coin flip".

**The payloads' aarch64 numbers come from the kernel's own table** as `global_asm!` `const`
operands (`nr::SYS_*`), so a payload cannot disagree with the kernel that dispatches it —
the 8.5b lesson, which `elf-smoke` already followed. The x86 blocks keep their literals and
were otherwise left alone: this is an aarch64 sub-phase, and those literals are not
unchecked anyway, since the amd64 suite runs the same payloads and a wrong number there
fails a test. Every aarch64 block was disassembled and its syscall numbers read back against
the table rather than trusted to have assembled as intended.

**Nothing new in CI.** 8.9 adds no `xtask` command, so the workflow is unchanged — which is
the first sub-phase since 8.5 where that is true, and worth stating because the 8.6 note
below records what happens when a CI step lands ahead of the code it invokes.

**But it did break `arm64-shell-smoke`, latently, in the order CI does not use.**
`test_linux_fs` stages `/hello.txt` with `THEMELIOS_FS_OK\n` on the ext2 volume, which is
the very file the smoke's `cat /data/hello.txt` step asserts holds `Hello from ext2!`. The
smoke deliberately did **not** regenerate the image, on a stated and then-correct argument:
nothing in `SHELL_DRIVE` mutates it, so the run is idempotent against a persistent disk and
rebuilding 16 MiB each time buys nothing. What that missed is that **idempotency is not a
property of one command** — `ensure_images` reuses whatever is on disk, so the smoke
inherits the writes of whatever ran last. Suite-then-smoke fails; smoke-then-suite passes;
CI uses the passing order, which is the worst case, because the breakage is real and would
surface on a warm runner whose cached `target/` carries the previous run's image. Same shape
as `LIMINE_BRANCH` reading as a pin while being a comment. The smoke now deletes the image
first, as the test path has since Phase 3. Found by running all four smokes after the suite
rather than before it, which is not the order CI uses and is the only reason it was caught.

**8.8 — the Linux personality stops naming an architecture: COMPLETE.** Retires nothing by
design; amd64 stayed **55/55, 0 skipped** and aarch64 was unchanged at **42/55** (`mod
linux` was still x86-gated at the time; 8.9 un-gated it). `linux/` now contains zero `r`-prefixed register names, zero
bare numeric syscall arms, zero local syscall constants and zero
`crate::arch::{x86_64,aarch64}::` references.

**The plan's largest item for 8.8 was already done.** It asked for "the 76
`frame.r{ax,di,si,dx,10,8}` references across `linux/` renamed to `arg0..arg5`" — 8.4c's
`arch::syscall` facade did that three sub-phases early, as a side effect rather than a
listed deliverable. Worth knowing before trusting a plan's scope estimate: what remained
was a third of what was written down, plus one thing that was not.

  * **The syscall numbers are one named per-arch table** (`linux::nr` + `nr/x86_64.rs`, 38
    constants). They had been 27 named constants in `linux/syscall.rs` *and* **twelve bare
    literals** as match arms in `linux/fs.rs`, identified only by trailing comments. The
    literals were the hazardous half: `fs.rs`'s dispatcher ends in `_ => return None`
    meaning "not a filesystem syscall, try the next one", so a wrong number there does not
    fail — the call silently stops being a filesystem call. The table was therefore
    **generated from the old definitions, not retyped**, then cross-checked against an
    independently written copy of `syscall_64.tbl` (38/38, both directions). Diffing my own
    extraction against itself would only have proven I copied consistently.
  * **Mutation-tested**, because 55/55 alone says nothing about an extraction: setting
    `SYS_WRITE` to 999 fails with `test_container_logs: container stdout was not captured`
    — exactly the silent-misroute shape described above.
  * **`EM_X86_64` parameterized** to `EXPECTED_MACHINE`; it was the loader's one genuinely
    arch-specific value, since `ELFCLASS64`/`ELFDATA2LSB`/`ET_EXEC` hold on both. The
    `ElfError::NotX86_64` variant is now `WrongMachine`, the old name being false on one of
    the two architectures it compiles for.
  * **The thing the plan missed, and it would have cost 8.9 its own invariant.**
    `linux/thread.rs` called `arch::x86_64::cpu::swapgs` directly from two no-return paths
    (`thread_exit`, `exit_group`), undoing the syscall entry's GS swap by hand because the
    exit stub never runs — the same family as the Phase 4.5 stale-GS bug. Now
    `arch::syscall::unwind_entry_state()`, whose **aarch64 implementation is deliberately
    empty with the reason stated**: `TPIDR_EL1` is rewritten on every context switch (7.3
    chose that as the structural form of the 4.5 fix), so nothing is ever left for an exit
    path to restore. Left alone, 8.9 would have had to modify amd64 inside an
    aarch64-only sub-phase, which is what invariant 8 exists to prevent.

**Two notes were recorded in `nr.rs` for 8.9, and 8.9 acted on both — one of them was also
wrong, which is the part to carry forward.** First, add a check that the two tables
*differ*: nothing would catch `nr/aarch64.rs` being a copy of the x86 file, silently, for
the `_ => return None` reason. Done — `nr.rs` asserts it at build time on six anchors, and
the anchors suffice because **none** of the 36 shared calls agrees between the tables, so a
copied file fails on the first one. Second, **`SYS_ARCH_PRCTL` has no aarch64 counterpart**
(it is the x86 TLS mechanism; aarch64 keeps TLS in `TPIDR_EL0`), so that arm needed a `cfg`
or a sentinel. Done, as a `cfg`: a sentinel leaves the arm reachable.

**The error:** 8.9's note claimed `open`, `fstat` *and* `lseek` were all "absent from the
generic table". Only `open` is. It conflated this file's own accurate statement that the
generic table has no bare `stat` (only `fstat`=80 and `fstatat`=79) with "no `fstat`", and
acting on it would have dropped two *implemented* calls from the aarch64 table — silently,
for the `_ => return None` reason the same sentence was warning about. Caught by the fetched
header, and corrected in `nr.rs` as three pinned assertions (`SYS_FSTAT == 80`,
`SYS_LSEEK == 62`, `SYS_NEWFSTATAT == 79`) rather than as prose, so the claim is checked
rather than restated. A note written for a future sub-phase is an unverified assertion like
any other; the fix is to arrive with the primary source, not to trust the note.

**8.7 — networking on aarch64: COMPLETE.** **35 → 42 of 55** (13 skips left, 2 of them
unretirable by porting); amd64 stays **55/55, 0 skipped**. Seven retired:
`test_net_server_stack`, `test_net_icmp_echo`, `test_dhcp`, `test_socket_capability`,
`test_socket_list`, `test_udp_echo`, `test_tcp_client`. Shell **19 → 24 of 28**.
`arm64-fs-smoke` is now `arm64-shell-smoke` (old name aliased, so no workflow edit).

`net::socket` and `boot_net`'s body un-gated with **zero code changes**, as `mod fs` was in
8.6. The socket dispatcher is arch-neutral in `net::syscall`. Four things are worth a
reviewer's attention:

  * **`boot_userspace` — the structural half, and it matters more than the un-gating.** The
    aarch64 interactive path did not call `net::boot_net()`, so all five network shell
    commands would have been inert while the suite read 42/42. That is the **second
    sub-phase running** with that exact defect: 8.6 un-gated the filesystem commands and
    the same path was missing `fs::boot_storage()`. It was also still missing
    `process::init::start()` from 8.5d. The cause is structural — aarch64 reconstructed
    `kmain`'s tail by hand, so each bring-up step had to be remembered twice — so that
    sequence is now **one arch-neutral function both paths call**. 8.10 gets the
    api-server on aarch64 by deleting one `cfg` inside it. **The suite structurally cannot
    catch this**: test mode never runs `boot_userspace`, and every storage and socket test
    drives the servers from kernel code inside the harness, touching neither the mount
    registry, the socket router registration, nor the shell.
  * **`SyscallFrame::arg_native4`.** 8.6 warned that "any native syscall that needs
    positions 4 or 5 must get its own accessors first": on x86_64 the native ABI carries
    slot 4 in `r9` and slot 5 in `r8`, crossed against the Linux ABI `arg4()`/`arg5()`
    implement. `SYS_SENDTO` takes its port in slot 4. Through `arg4()` it reads `r8`, which
    `libthemelios::sendto` leaves as slot 5's zero — **every UDP datagram to port 0**, on
    amd64 only, invisible to an arm64-only run. `test_udp_echo` covers it on both. No
    `arg_native5` yet: nothing reads native slot 5 through the positional API until
    `SYS_MGMT` in 8.10, and an accessor no test can distinguish from `arg5` is the
    inert-accessor mistake again.
  * **The arm64 suite needs ~340 s under TCG now**, not a bug: each of the seven net tests
    spawns a fresh ring-3 net server (smoltcp plus an 8 MiB heap, mapped a page at a time
    with TLB maintenance), and a single such spawn is silent for ~20 s. The harness budget
    is 600 s against that measurement, and #52's quiet-threshold is 60 s for the same
    reason — silence has to clear the slowest *single operation*, not the average rate. A
    10 s threshold reported a healthy suite as a probable hang.
  * **`ENOSYS_PROBE_NR` now names `SYS_MGMT`, the last number in that arm**, so 8.10
    deletes the probe rather than moving it. The 8.6 arrangement worked: the constant sits
    beside the list, so this was a one-line edit while wiring the socket arm instead of a
    hash mismatch in `el0_ipc` discovered afterwards.

**Acceptance was the shell again.** `cargo xtask arm64-shell-smoke` drives ten commands
over serial with asserted output: the storage six, plus `ifconfig` showing a
**DHCP-assigned gateway**, `ping 10.0.2.2 2` reporting **2 transmitted, 2 received**, and a
TCP handshake to a host listener returning 22 bytes. Two corrections came out of writing
it. The plan asks that "a guest answers a host ping" — **not available on either arch**,
since slirp has no host→guest ICMP route and amd64 does not do it either, so the ping is
outbound. And the first TCP target was slirp's DNS at 10.0.2.3:53, which **speaks UDP only
and answers a SYN with a RST**; the suite's `test_tcp_client` tolerates that (it accepts
established *or* refused), which is fine for plumbing but cannot show a round trip, so the
smoke dials a host listener through slirp's gateway instead.

**One mid-diagnosis claim of mine was wrong and is worth recording.** Filesystem commands
came back wrong under the smoke — `cat /version` printing nothing, `stat` reporting 0 bytes
— and I concluded `boot_net` had permanently broken the FS read path. It had not: the smoke
was typing into a *half-booted* machine, because its readiness gate was the mount line,
which prints before `boot_net` spawns its server. Gating on the end of bring-up makes every
step pass repeatably. A corruption window during a concurrent ring-3 spawn is real and
deserves its own look, but it is far narrower than I claimed.

Two reassignments: **`test_api_server` moved from 8.7 to 8.10** (it drives the api-server,
so it needs `mod container` and `mod mgmt`; networking is a prerequisite it already has),
and 8.7's Deliver list asked for the amd64 host-peer thread, which serves that same test
and moves with it.

**Still covered by nothing automated: the amd64 *interactive* path.** `boot_userspace`
moves that code without reordering it, but no amd64 shell smoke exists, so the x86 side of
the function this sub-phase added is unverified by CI. That gap predates 8.7 and closing it
wants an amd64 counterpart to `arm64-shell-smoke`.

**8.6 — storage on aarch64: COMPLETE.** The ratchet moves **29 → 35 of 55** (20 skips left,
3 of them unretirable by porting); amd64 stays **55/55, 0 skipped**. Six skips retired:
`test_squashfs_server`, `test_overlay_server`, `test_ext2_read`, `test_ext2_write`,
`test_vfs_capability`, `test_fs_syscalls`. The shell goes **13 → 19 of 28** (`mount`, `ls`,
`cat`, `stat`, `write`, `mkdir`). New command: `cargo xtask arm64-fs-smoke`.

`mod fs` un-gated with **zero code changes** — it built for aarch64 on the first try. The
plan budgeted porting work for it; the real dependency was never the filesystem code but
`mod process` and ring 3, which 8.5d delivered. Five of the six storage tests passed on
that alone. Four things were actually needed, and a reviewer should look at each:

  * **The FS syscalls were `ENOSYS` on aarch64**, from a list 8.5b wrote to be deleted:
    *"deleting a number from this list is how it becomes implemented, and a list is
    something you can read to see what is missing."* That is how `[FAIL] test_fs_syscalls:
    SYS_STAT failed` was diagnosed — one grep. `dispatch_fs_syscall` moved out of
    `arch::x86_64::syscall` (where it named `frame.rdi`/`rsi`/`rdx`/`r10`) into
    arch-neutral `fs::syscall`, read through the frame's positional accessors, so both
    arches call one function instead of two that can drift.
  * **The user-memory chokepoint was merged, and this is the part that mattered.** There
    were two `user_range_ok`/`copy_from_user`/`copy_to_user` triples sharing three names:
    x86's walked the page tables, aarch64's was a bounds check only. Routing `SYS_STAT` at
    the weaker one **would have handed ring 3 a one-syscall node halt** — an
    in-range-but-unmapped pointer passes a bounds check and the resulting data abort is
    fatal under the 7.2 handler. `arch::uaccess` is now one implementation with x86's walk
    and aarch64's volatile byte-wise copies (the better half: a `&[u8]` over user memory
    asserts bytes another task may write will not change). What `arch::syscall`'s docs had
    said for two phases is what prevented it — that the two "are unrelated functions that
    happen to share a spelling", and that unification "wants a live consumer to design
    against". **Still missing on both arches: the fixup.** No exception table, so a user
    copy that faults is fatal; both now have the *check*, neither the *recovery*. The
    TOCTOU window between walk and copy is likewise open, as it has been on x86 since
    Phase 3. What survives as `arch::aarch64::uaccess::*_bounds_only` cannot be deleted:
    the strong check resolves through the process table, and the bare-EL0 self-tests drop
    to EL0 with no process on purpose, so for them it is not stricter but wrong.
  * **The aarch64 boot path never called `fs::boot_storage()`**, so all six new shell
    commands were inert *while the suite read 35/35*. Every storage test calls the servers
    from kernel code inside the harness, so none of them touches `boot_storage`, the mount
    registry, `resolve_mount`, the shell dispatcher or the console. And the failure is
    silent in the worst way: `root_mount()` returns `None`, so `ls /` prints "no filesystem
    mounted" rather than failing, which reads as "the port is incomplete". Attaching the
    real images to the `run` path was necessary and not sufficient.
  * **`test_ext2_write` is not idempotent against a persistent disk** — it creates
    `/wdir`, `/wbig`, `/wtest2` and unlinks only `/wtest`. It passed on the first arm64 run
    and failed on the second *from the same binary*. The amd64 test path has deleted the
    data image before every run since Phase 3 with a comment saying why; I attached the
    images and did not read the four lines above the attach site that already solved this.

**Acceptance was the shell, not the suite.** `cargo xtask arm64-fs-smoke` boots with the
real SquashFS root and ext2 volume, types seven commands over the serial console and
asserts their output — the plan's criterion, as against reporting that `ls` and `cat` "work
interactively", which is the unfalsifiable form this file has a track record of accepting.
**Mutation-tested**: remove the `boot_storage()` call and it exits 1 naming that function,
with `/ : not mounted` in the captured log, while the suite stays green. Two marker rules
in `FS_DRIVE` are load-bearing and non-obvious: the shell **echoes what is typed**, so a
marker occurring in the typed line passes against the echo alone (hence the `ls` markers
carry `cmd_ls`'s two-space indent), and the write is asserted through `ls` rather than
`cat /ovl.txt` for exactly that reason.

**Eighteen stale skip reasons corrected** — same class as the `LIMINE_BRANCH` pin: a string
that keeps asserting a dependency after it is satisfied, compiled against nothing. Eight
blamed "VirtIO-PCI" for a TCP/IP stack, on an arch with virtio-mmio since 8.3 that passes
`test_virtio_net`; four blamed ring 3 two sub-phases after EL0 landed; six listed "ring-3
and the storage stack" as missing when 8.5 delivered the first and 8.6 the second — i.e.
they read as ready-to-un-gate while blocked on `mod linux`. **8.7's only remaining blocker
is `net::socket`**, the last `#[cfg]`'d part of `mod net`; its own gate comment still says
it waits for "the EL0 port … in 8.4/8.5", which landed.

**CI is updated** (`9db4e8e`): the arm64 job carries `squashfs-tools e2fsprogs` on its apt
line and runs `arm64-fs-smoke` between the GICv3 smoke and the suite.

**One claim made while asking for that change was wrong, and the correction is the useful
part.** I said the apt line was a *hard blocker* — that the arm64 job would fail in
`ensure_images` on a missing `mksquashfs` until it landed. It would not have: PR #50's CI
ran the full arm64 suite with real SquashFS and ext2 images on the **old** workflow and
passed, because GitHub's `ubuntu-latest` image already ships both tools. The claim was
asserted without checking the runner image.

Keep the apt line regardless — an implicit runner package is exactly the unstated
dependency that breaks on an image refresh, and naming it is the point. But note the
sequencing lesson, because 8.7 adds QEMU plumbing of its own and will face the same
question: **a CI step that invokes a new `xtask` command must land with or after the code,
never before it.** Landing the `arm64-fs-smoke` step on `main` ahead of the merge broke
`main`'s own build for two runs — `xtask` exits 1 on an unknown command — and the two
changes were handed over as one block without flagging that only one of them was safe to
land early.

**8.5d — the process table and EL0 servers on aarch64.** `mod process` is un-gated on both
architectures, `embedded.rs` picks its staging directory through a `#[cfg]`'d
`server_blob!` macro (`concat!` needs literals, so a `const SERVER_ARCH` does not compose
with `include_bytes!`), and `spawn_server`'s ring-3 entry is arch-split: x86 keeps its
hand-built `iretq` frame, aarch64 calls `arch::aarch64::syscall::enter_el0`. The plan's
acceptance — "echo-server runs at EL0 and completes an IPC round trip" — is met and is now
a suite entry on both arches rather than a one-off: `test_server_spawn` passes on aarch64.

Three things were needed beyond un-gating, and each is where a reviewer should look:

  * **The scheduler resolves a task's address space differently per architecture.** x86
    looks `process_id` up in the process table; aarch64 reads `Task::ttbr0_root` directly,
    because 8.4d needed per-task EL0 spaces two sub-phases before `mod process` existed
    here. So `spawn_in_process` copies the process's root+ASID into the task — **outside**
    the scheduler lock, because taking `PROCESS_TABLE` under `SCHEDULER` inverts the order
    `create_process` → `spawn_server` → `spawn_in_process` already establishes. Mutation-
    tested: skip the copy and the arm64 boot dies with an instruction abort from a lower EL
    at `FAR_EL1 = 0x400000`, the init code page, because nothing installed `TTBR0_EL1`.
  * **`process::init()` had to join the aarch64 boot path**, right after `sched::init()`
    as on x86. Everything above it — `user_selftest`, `el0_ipc`, the soak — deliberately
    builds bare `AddressSpace`s and drops to EL0 with no process at all, and must keep
    doing so, so that a fault in `mod process` cannot masquerade as an EL0 fault.
  * **`process::init`'s payload is assembled, not hand-encoded, on aarch64.** The x86 blob
    is hand-assembled bytes with the endpoint patched in as a `mov r13, imm64`; the A64
    equivalent would need a `movz`/`movk` quartet with the value split across four
    instructions' bit 20:5 fields, and a slip there yields a blob that runs, sends to the
    wrong endpoint, and hangs. So it is a `global_asm!` blob (the `el0_ipc` mechanism) and
    the endpoint arrives in `x0` via `enter_el0_with_args`. Mutation-tested: read it from
    `x1` instead and the suite reports `[FAIL] test_userspace_init: init server never
    received a message from userspace` — a failure, not a hang.

Four skips retired, as planned: `test_process`, `test_userspace_init`, `test_server_spawn`,
`test_registry_pull`. The last needed no porting at all — it was x86-gated only because its
mock layer payload was `LINUX_SMOKE`, staged for amd64 alone; it is `ELF_SMOKE` now, which
both arches stage, and the test never executed the payload in the first place. The shell
also gained `procs` and `caps` (11 → **13 of 28** commands), since there is finally a
process table to list.

The a–d split is this session's decomposition of the plan's single 8.5 entry, not something
the plan names. **One scope change is recorded in the plan**: 8.5 was to rewrite all six
`global_asm!` `_start` routines, and only `elf-smoke`'s was. The other five issued Linux
personality syscalls by their x86_64 numbers, and `mod linux` — which holds both the
personality *and* the ELF loader — was x86-gated until **8.9**, which wrote them. Writing
them in 8.5 would have been assembly that could not execute against a table that did not
exist; written in 8.9, they take their numbers from that table as assembler constants. Plan in
`.sisyphus/plans/phase8-aarch64-parity.md` (v2, after five adversarial review passes — nine
v1 claims and fourteen v2 claims were false, and the sub-phase order is reversed from v1).
**Ten sub-phases plus a spike**, taking aarch64 from the Phase 7 ring-0 core to full amd64
parity: VirtIO transport (8.1–8.3), EL0 (8.4–8.5), storage and networking (8.6–8.7), the
Linux personality (8.8–8.9), containers and the management API (8.10).

**GICv3 is NOT supported.** The aarch64 `PlatformInfo` (`platform.rs`) is a hard-coded
QEMU `virt` GICv2 descriptor; 8.1 delivered a discovery *seam*, not discovery. Every
aarch64 QEMU invocation in `xtask` pinned `gic-version=2`, so CI had never once run any
other configuration. Asked for `gic-version=3` explicitly, the kernel wrote `GICC_PMR` at
an address GICv3 does not implement and took a synchronous external abort. That is real and
is fixed: the kernel reads `ID_AA64PFR0_EL1.GIC` before touching any GIC MMIO and halts
with a diagnosis, pinned by `cargo xtask arm64-gicv3-smoke` — the "cheap genericity test"
this file had recommended for two phases without wiring anything to it. **Actually
supporting GICv3** (system-register CPU interface + redistributors) is its own sub-phase,
scheduled after 8.5 rather than deferred to the unplanned hardware phase. **That ordering
did not survive: 8.6 went first and GICv3 is still not done.** It retires zero skips, so it
moves the parity measure not at all, and the reason it was prioritised turned out to be
false (see below). Treat it as unscheduled hardware-phase work unless someone makes a fresh
case for it.

**But read the GICv3 note further down before acting on that ordering.** It was placed next
partly on the belief that it was the Apple Silicon unblocker, and a boot log from a real Mac
disproved that: `ID_AA64PFR0_EL1.GIC == 0` there, so that CPU has no GICv3 system-register
interface and GICv3 support would not help it at all. The sub-phase is still worth doing for
QEMU and server-class parity; the *reason* it was prioritised is gone. Whether it still
precedes 8.6 (storage) is an open call, not a settled one.

**Two claims that sat here were wrong — both measured false on 2026-09-24.** First, this
paragraph said `-M virt` *defaults* to GICv3. It does not, on QEMU 8.2.2 under TCG: `-M
virt` with `cortex-a72`, `max` and `neoverse-n1` all came up **GICv2** (the detection never
fired; `[gic] GICv2 up:` in every log). The default is "newest available", which depends on
QEMU version, CPU and accelerator — `cmd_arm64_gicv3_smoke`'s own comment says exactly
that, and this paragraph contradicted it.

Second, and the reason it matters: this was written as the diagnosis of a **UTM** boot
failure, and it is not that. UTM still fails on an ISO built from `719453b`, which contains
the fix. EDK2's `Synchronous Exception at 0x…` prints `ELR` — the faulting PC — and theirs
is `0x47529074`, low physical RAM. ThemeliOS executes at `0xffffffff8…`, so the fault is
**not in ThemeliOS at all**; it is in Limine or the firmware, before the kernel's first
instruction. It reproduces at the same address across two different kernel builds, which is
what one expects if the faulting code is one of the two parts that did not change.

**That conclusion is specific to UTM and does not generalise** — see the Apple Silicon
entries below. On the same Mac, under plain QEMU + HVF, the kernel boots all the way; the
"kernel never runs" inference was drawn from the UTM console alone and was wrong there.

**Limine is pinned to v10.x (was v8.x), and the pin is now enforced.** Two separate
things, both landed 2026-09-24 while investigating the UTM boot failure.

*The bump.* We shipped v8.7.0; upstream is v11.4.1. v10.8.5 accepts the boot-protocol base
revision the `limine` crate (0.5) asks for, needs no kernel change, and passes both suites
and all three arm64 boot smokes (`arm64-smoke`, `arm64-iso-smoke`, `arm64-gicv3-smoke`),
plus a by-hand OVMF boot of the amd64 ISO. v11 refuses outright — `Base revision 3 is no longer supported
for aarch64 (minimum: 6)` — so going further means bumping the crate too and reading what
revisions 4-6 changed about the aarch64 handoff. That is the blocker, and it is the
bootloader's minimum rather than a crate build error.

*The pin.* `ensure_limine` returned early the moment `target/limine/limine` existed, which
made `LIMINE_BRANCH` a comment: editing it changed nothing wherever a checkout already sat.
CI caches `target/limine` under a key of `hashFiles('**/Cargo.lock', 'rust-toolchain.toml')`
— the branch is not in the key, and `restore-keys` falls back to any earlier entry — so the
bump would have been silently ignored on every warm runner and the published ISO would have
kept shipping v8 while the source said v10. The checkout is stamped with its branch now and
re-cloned on a mismatch.

**CI now boots the aarch64 ISO with a framebuffer** (`-device ramfb` in `arm64-iso-smoke`)
and Limine runs with `verbose: yes`. Every aarch64 QEMU invocation in `xtask` had been
display-less, so the project had never once run the configuration a desktop VM gives you —
and it is not cosmetic. Limine probes each framebuffer with `AT S1E1W`, reads its attribute
out of `PAR_EL1`, and installs it as **MAIR_EL1 index 1**: headless, MAIR arrives `0x…00ff`
and Device-nGnRnE is index 1; with a framebuffer it arrives `0x…ffff` and Device moves to
**index 2**. `paging::device_attr_index` searches rather than assumes, so it was already
right — but nothing had demonstrated that, and the hard-coded index its comment records as
the tempting shortcut would have mapped the PL011 **Normal write-back** for every desktop
user: speculative register reads and coalesced writes, no fault, no message. Measured:
`ramfb` exercises this path, `virtio-gpu-pci` does not (MAIR stays at the headless value
under this firmware). Note Limine writes its own output to the framebuffer when one exists,
so `verbose: yes` shows up on a desktop VM's display, not in a serial capture.

**Still untested in CI: the amd64 ISO's UEFI path.** `cargo xtask test --arch amd64` boots
the ISO, but with `-cdrom` and no pflash — that is SeaBIOS, so `BOOTX64.EFI` is published
without ever being executed. It was verified by hand under OVMF for the Limine bump (boots
to the shell), which is not the same as covered. Adding the smoke needs an OVMF install
step in `build.yml`.

**The UTM failure is FIXED, and the Limine bump is what fixed it.** Confirmed on the
machine that failed: the arm64 ISO from `e77a480` boots to the ThemeliOS console in UTM on
Apple Silicon. It had previously died with EDK2's `Synchronous Exception at 0x47529074` and
no kernel output at all, across two different kernel builds.

The attribution is sound by elimination rather than by guess. The fault was *before the
kernel's first instruction* — the faulting PC was low physical RAM while ThemeliOS executes
at `0xffffffff8…` — so only something running before the kernel could be responsible, and
the only such thing that changed is the bootloader: **Limine v8.7.0 → v10.8.5**. The kernel
changes in the same ISO cannot explain it, because the old ISO never reached kernel code.

**How it was found matters more than the fix, because the fix was a guess that happened to
be right.** Eighteen QEMU configurations were tried and **none reproduced it** — GICv2 and
v3, `cortex-a72`/`max`/`neoverse-n1`, 512M/4G/8G, 1 and 4 CPUs, virtio-blk and USB CD,
headless and two framebuffers, `virtualization=on`, Limine v8 and v10. Apple Silicon under
HVF with UTM's own EDK2 build was simply not reachable from this environment. So the bump
shipped explicitly labelled *"the best-supported candidate, not a confirmed fix"*, and was
only confirmed when the user booted it. Had it not worked, that labelling is what would
have kept the search honest instead of closing the issue on a plausible story.

Two earlier diagnoses of this same symptom were **wrong**, and both are worth remembering:
GICv3 (the ISO under test already contained that fix and still failed), and "the kernel
never runs" generalised from the UTM console to all of Apple Silicon (a plain QEMU + HVF
boot log showed the kernel running fine).

**But GICv3 is NOT the Apple Silicon unblocker, and it was queued partly on the belief
that it was.** A boot log from a real Mac (QEMU + HVF, `-cpu host`) shows our GICv3
detector **not firing** — so `ID_AA64PFR0_EL1.GIC == 0` and that CPU exposes no GICv3
system-register interface at all. GICv2 comes up and reads back sanely there. Whatever is
wrong on Apple Silicon, adding GICv3 support would not touch it. Re-prioritise on that
basis rather than on the earlier assumption.

**Apple Silicon under HVF delivers no timer interrupts, and that used to hang the boot.**
Measured on the same log: GIC up (`1024 INTIDs, TYPER=0x0478001f` — our QEMU reports
`288 / 0x00000008`), `CNTVCT_EL0` advancing at 24 MHz, and `timer: FAIL — 0 IRQs, 0
spurious`. Everything downstream needs the tick, so the scheduler self-test scored
`slices [0, 0, 0]`, and then boot **hung forever** at `Spawned task 6 ("el0-payload")`.

The hang was ours and is fixed. `boot.rs` already states the principle — *"if delivery is
broken the tick never moves and a loop waiting on it would hang the boot rather than fail
it"* — and `sched_selftest`/`timer_selftest` pair every tick bound with a `CNTVCT_EL0`
one. **Two loops did not**: the 8.4b EL0 wait and `el0_ipc`'s, each carrying a comment
asserting the tick "is actually running", which is an assumption about the hardware rather
than something the code establishes. Both now carry the counter bound, slack at 2x the
tick bound so a healthy machine is unaffected. Reproduced locally by disabling the timer
PPI: without the fix the last line is `Spawned task 6 ("el0-payload")`, matching the Mac
exactly; with it, boot reports 8.4b/8.4d/8.5b FAILED and reaches the shell.

**They were two problems, and one is now closed.** UTM's firmware-level exception is fixed
by the Limine bump (above). The no-timer-IRQ behaviour under plain QEMU + HVF is a separate
issue and is **still open**: the hang it caused is gone, but nothing has been done about
delivery itself.

Still unknown, and worth stating as unknown rather than inferred:

  * **Why HVF delivers no timer IRQ.** The next datum is the same QEMU one-liner with
    `-accel tcg` in place of `-accel hvf` — if the timer works under TCG and not HVF, it is
    interrupt injection rather than our GIC or timer setup.
  * **Whether the timer works in UTM.** UTM now reaches the console, but the boot output
    was not captured, so we do not know whether `timer: FAIL — 0 IRQs` appeared there or
    whether the tick is live. Both are consistent with reaching a prompt: a dead tick now
    *reports and continues* rather than hanging. Reading one line of that boot log would
    settle it, and until someone does, do not assume preemption works on Apple Silicon.

**Real ARM server hardware is deliberately NOT planned.** The roadmap's Phase 8 label
originally read "hyperscaler"; that work — platform discovery, GICv3 + ITS, PCIe ECAM +
MSI-X, SMP, cloud NICs and NVMe, secure boot, measured boot — gets its own phase, written
when parity lands. It was cut because review found the error density concentrated exactly
there, and a plan that is wrong is worse than a stub saying "not planned". What survived
verification is kept as a seed list in the plan's Tier 5 stub — including that **none of
the three clouds runs virtio** (AWS is ENA, GCP gVNIC, Azure MANA, all with NVMe), so none
of Phase 8's virtio work runs on any of them, and that `qemu-system-aarch64 -M sbsa-ref` is
the cheap genericity test.

**Filed for that phase, and wired so it cannot be missed: the virtio drivers trust the
device.** `Virtqueue::poll_used` returns the used ring's `id` and `len` unvalidated, and
the async RX path (`virtio/net.rs::receive`) feeds `id` into pointer arithmetic *and* into
`write_desc(id, …)` — an out-of-bounds **write** past the descriptor table for any
`id >= size` — while clamping the frame length only against the caller's buffer, never
against `RX_BUF_SIZE - VIRTIO_NET_HDR_LEN`. The **synchronous** path already validates
(`submit_and_wait` rejects a completion id that is not the chain it submitted), so this is
an asymmetry between two paths rather than a policy.

Not a vulnerability today: the device is the hypervisor, which a guest necessarily trusts.
It becomes one with passthrough, SR-IOV or a real NIC — i.e. in this phase. Same class as
**CVE-2026-99999** (Linux `skb_checksum_help`, CWE-20, CVSS 9.3), whose own text argues for
the check anyway: *"as a defence in depth measure, let's also check."*

The reason it is not merely written here: this file has a track record of recording a
precaution and never wiring it to anything — `-M sbsa-ref` sat in this very paragraph for
two phases unconnected to any test, `LIMINE_BRANCH` read as a pin and was a comment, and
`boot.rs` stated the tick-bound rule in one place while two loops ignored it. So the
obligation is attached to the thing that changes: `virtio::DEVICE_IN_TCB` is `true` with a
`const _: () = assert!(…)` beside it, and setting it to `false` — which is what declaring
a device untrusted *means* — fails the build with a message naming both fixes.
Mutation-tested: flipping it produces `error[E0080]` carrying those instructions.

Parity had one measurable definition — `test_runner`'s `SKIPPED` list empty on aarch64 —
and **it is met**: 54 running / 0 skipped / 1 arch-only. The progression was 16/39 before
8.3, 23/32 after it, 25/30 after 8.4c, 29/26 after 8.5d, 35/20 after 8.6, 42/13 after 8.7,
46/9 after 8.9, and 54/0 after 8.10.

**All three "cannot be retired by porting" entries were settled by the sub-phase that owned
them, and two of the three turned out to be portable after all.**

  * `test_linux_exec`'s TLS assertion (8.9). The x86 assertion named the *mechanism*
    (`arch_prctl`), but the property — the thread pointer is established and survives
    scheduling — holds on both. The aarch64 payload writes `TPIDR_EL0` directly and earns
    the second half with a `sched_yield` the x86 payload never did.
  * `test_syscall` (8.10). Same shape: half the x86 body verifies MSRs, but "the syscall
    entry mechanism is configured and its dispatcher behaves" is architecture-independent.
    Each side now asserts its own registers.
  * `test_pci_scan` (8.10) is the one that was not portable, and is `ARCH_ONLY` rather than
    skipped. Writing an aarch64 body would have duplicated `test_virtio_discovery` and
    `test_virtio_transport` to empty a list — the loophole, not the fix.

The lesson across the three: "this cannot be ported" was asserted three times and was true
once. Each time the reframing turned out to be available because the *property* under test
was architecture-independent even where its mechanism was not — so the question to ask of a
permanently-skipped test is what it is really asserting, not which registers it names.

**Correcting the skip *reasons* was part of retiring skips** — 8.6 found eighteen asserting
dependencies satisfied sub-phases earlier, and 8.9 found five more naming the Linux
personality it had just delivered. Worse than a vague reason, because it sends the next
reader to the wrong module.

Note the denominator, and note that this line went stale silently throughout. It had read
"54/54" and "16 running / 38 skipped", wrong on both counts — `SUITE_SIZE` has been 55, and
16 + 38 does not reach it — and then sat at "23 running / 32 skipped" through 8.4c, which
had un-gated two. The suite itself asserts `TESTS.len() + SKIPPED.len() == SUITE_SIZE`
before running anything, so the *kernel* cannot drift; this sentence can, and only reading
it against a run catches that. (It then sat at "29 running / 26 skipped" through 8.6, which
retired six. Three for three — and 8.7, 8.8 and 8.9 each updated it in the same commit as
the code, which is the only thing that has ever kept it true.)

**Phase 7 — aarch64 port: COMPLETE (ring-0 core).** A ring-0 kernel-core port to QEMU `virt`
(ARM64); EL0/userspace, storage, networking and containers on ARM are a separate,
deferred ABI surface. amd64 stays green every sub-phase — the QEMU suite is the gate.
Detailed plan in `.sisyphus/plans/phase7-aarch64.md`. **Phase 8 continues this work to
parity — see above.**

- ✅ **7.0a** Arch-neutral `arch::{irq,time}` facade; all tick reads and interrupt
  sites routed through it, x86 impls re-exported unchanged.
- ✅ **7.0b** Boot to banner on QEMU `virt`: `linker-aarch64.ld`, aarch64 arch module
  (`boot`/`serial`/`irq`/`time`), per-arch `kmain` dispatch, `CPACR_EL1.FPEN` enabled
  in early boot (hardfloat target — compiler-emitted SIMD traps otherwise; **reversed
  in 7.3**, which targets softfloat and *clears* FPEN so stray SIMD traps), and the
  PL011 mapped by editing Limine's live TTBR1 tables (its HHDM maps RAM, not MMIO).
- ✅ **7.0c** Separate `themelios-{amd64,arm64}.iso` (amd64 hybrid BIOS+UEFI, arm64
  UEFI-only with `BOOTAA64.EFI`); `arm64-iso-smoke` boots the shipped image in CI.
- ✅ **7.1** **MMU/paging on kernel-owned tables.** `mm` is now arch-neutral: the
  4-level walker drives per-arch descriptor formats through a new `arch::paging`
  facade (`arch/{x86_64,aarch64}/paging.rs`). aarch64 clones Limine's kernel-half L0
  entries into its own root and loads **`TTBR1_EL1`** (not TTBR0 — at EL1 with no
  userspace TTBR0 translates nothing, so switching it would prove nothing);
  `TTBR0_EL1` is parked at 0. Barrier discipline at every map/unmap
  (`DSB ISHST` → `TLBI` → `DSB ISH` + `ISB`). **`MAIR_EL1` and `TCR_EL1` are adopted
  and *verified*, never rewritten** — the cloned entries carry Limine's `AttrIndx`
  values, so installing our own MAIR would silently reinterpret the cacheability of
  every inherited mapping. Proven by an arch-neutral
  `mm::page_table::selftest()` (map → translate → write/read → verify the physical
  frame via HHDM → unmap → translate-is-None) whose sentinel the CI arm64 smokes now
  assert. Bootloader memory is deliberately **not** reclaimed on aarch64 until 7.2
  provides fault reporting.
- ✅ **7.2** **Exceptions + GIC + timer tick.** `VBAR_EL1` vector table (16 slots of
  *code*, not pointers — the CPU branches into them, so all sixteen are populated and
  each stub is small enough to fit 128 bytes); `ESR_EL1.EC` decoding with `FAR_EL1` and
  the fault-status code broken out; `BRK` trapped and resumed (`ELR` points *at* the
  trapping instruction, unlike `int3`). Early boot now **switches to `SP_EL1`**
  (`use_sp_el1`) — Limine hands off with `SPSel = 0`, which routes exceptions to the
  `0x000` vector group *and* lands them on an uninitialised `SP_EL1`, so the entry stub
  faults, nests, and reports the nested syndrome instead of the real one. GICv2
  (GICD+GICC) mapped via `mm::mmio`, which is the first real exercise of the
  Device-`nGnRnE` `AttrIndx` path 7.1 could only verify by inspecting a descriptor.
  `CNTV` virtual timer (trap-free under EL2, unlike `CNTP`) at 100 Hz on PPI 27 driving
  `arch::time::tick_count`. Self-tests assert a `brk` is caught and that **five** ticks
  arrive — one tick would pass even if the timer were never re-armed or the GIC never
  EOI'd, which are the two failure modes here. Verified in CI: `tick 0 -> 5, 5 IRQs, 0
  spurious`, `CNTFRQ = 62.5 MHz`, `GICD TYPER` reads 288 INTIDs.
- ✅ **7.3** **Scheduler context switch + preemption.** `sched` is now arch-neutral: the
  ready queue, task lifecycle and round-robin policy are shared, with context switching
  behind a new `arch::context` facade (`arch/{x86_64,aarch64}/context.rs`). aarch64
  saves the AAPCS64 callee-saved set (x19-x30, 96 bytes — **no FP save area**, sound
  only because the kernel is softfloat) and `ret`s through the restored **`x30`**, not
  off the stack as x86 does, so a new task's initial frame puts `task_bootstrap` in the
  `x30` slot and the entry fn in `x19`. The timer IRQ calls `schedule()` **after**
  `GICC_EOIR` — a GICv2 CPU interface delivers nothing while an interrupt is active, so
  scheduling first would stop the next tick ever arriving. What is *not* ported is the
  ring-3 machinery `sched` also carries (`kernel_stack_top`→TSS.RSP0, `fs_base`,
  `clone_entry`, CR3 swaps): each is EL0-era state whose aarch64 analog (`SP_EL1`,
  `TPIDR_EL0`, `TTBR0_EL1`) has nothing to hold in a ring-0-only kernel, so it is
  `#[cfg]`'d off rather than guessed at. **`TPIDR_EL1` *is* plumbed** as the GS-base
  analog: a `PerCpu` block rewritten on **every** switch (the structural form of the
  4.5 stale-GS fix), read back *through the register* so it cannot be decorative, and
  used by the fatal-exception reporter to name the faulting task — which must not take
  the scheduler lock, since `schedule()` holds it. Also fixed `arch::irq` calls in
  `sched` that 7.0a had left `#[cfg]`-gated to x86 — live on aarch64, they would have
  entered `schedule()` with interrupts unmasked; `schedule()` now `debug_assert!`s that
  contract. Proven by boot self-tests the CI smokes assert: three non-yielding workers
  score **13 tick-slices each** (equal share is 12 across 4 runnable tasks) inside a
  band of [6, 24] — a floor alone would pass `[60,6,6]`, the monopoly it claims to
  reject — and all three return through `task_exit`. Fairness is measured in *ticks
  resident*, not loop iterations: under TCG the latter varied 4.5x between identical
  boots and says nothing about the scheduler.
  Two defects the adversarial review caught, both silent: `task_bootstrap` cleared only
  `DAIF.I`, so every spawned task inherited **masked SError** for life (a new task is
  entered by `ret` out of the IRQ handler, not `eret`, and the mask then propagated
  through `SPSR`) — disabling 7.2's abort vector and misattributing any pending SError
  to a later task; and `CPACR_EL1.FPEN` was **`0b11`** — Limine leaves FP enabled, so
  the "stray SIMD traps loudly" backstop justifying the absent `v8`-`v15` save area had
  never existed. FPEN was then cleared *and verified* at boot and the kernel passed
  every self-test with FP trapping. **Superseded by 8.4e**, which had to enable FP again
  for userspace's sake — `FPEN` has no encoding permitting EL0 while trapping EL1 — and
  replaced the trap with a build-time softfloat assertion plus a per-task FPSIMD save
  area; `verify_fp_trapped` no longer exists.
- ✅ **7.4** **Shell, portable tests, CI, finalize.** `mod shell` and `mod test_runner`
  un-gated; `cap`/`audit`/`ipc`/`http`/`oci`/`mm::shared` un-gated for aarch64 (all
  `alloc`-only; `cap`+`audit` needed only `ProcessId`, so aarch64 gets the 41-line
  identity newtype without the 712-line process table and `current_process_id` answers
  `ProcessId::KERNEL`). **aarch64 suite at the close of 7.4: 16 passed / 0 failed /
  39 skipped of 55** —
  skipped tests name the deferred subsystem, and all 39 `Ok(())` stubs — which would
  have reported a vacuous "54 passed" — are deleted (Momus caught three still live: the
  `TESTS` entry un-gated but the impl still x86-gated, so the table bound the stub). **Exit contract** (the plan's riskiest
  unknown): no `isa-debug-exit` on `virt`, so a serial sentinel carries the verdict and
  **PSCI `SYSTEM_OFF`** (HVC conduit) stops the machine — which is what distinguishes
  "died mid-suite" from "hung"; all four rows verified by hand during development, by injecting the matching fault. **Shell**:
  PL011 RX via `IMSC` `RXIM`+`RTIM` (the timeout matters on real parts; QEMU hard-codes
  `read_trigger=1` and never raises `INT_RT`, so `RXIM` alone carries it there), acked
  **before** draining — the reverse order can wedge the console permanently, since QEMU
  raises RX only on the FIFO's 0→1 transition, UART on **SPI 1 = INTID 33**, and 8 of the
  then-25 shell commands available, with the rest `#[cfg]`'d out of dispatcher, impls
  *and* help text. (Now **13 of 28** — `shutdown`, `reboot` and `exit` were portable at
  7.4; `procs` and `caps` joined at 8.5d with the process table.) Three defects the tests
  caught: `test_page_tables` assumed 1 MiB is RAM (true on a PC, an unbacked hole on
  `virt`); the suite ran with interrupts in whatever state boot left them, enabled only
  as a side effect of the first `yield_now` (an order-dependent environment — real, but
  **not** the cause of the `test_ipc` flake I attributed to it: that was `ipc`'s
  lost-wakeup guard, `#[cfg]`'d to x86 by the same 7.0a sweep 7.3 fixed in `sched`,
  reproducing at 2-in-10 until un-gated); and the boot self-tests left dead-task stacks for
  `cleanup_dead_tasks` to reclaim mid-test, breaking `test_frame_allocator`'s exact
  frame-count equality 5 runs of 5. Plus one in the shell: the RX handler buffered
  bytes but never called `wake_shell`, so every register read correctly and the console
  was silent. mdbook `aarch64.md` documents the port.

**Phase 6 — Management API: COMPLETE (core).** The node is driven entirely
through an external HTTP API (no SSH, no shell). A ring-3 **`api-server`** holds a
`Management` **sentinel capability**, opens an inbound-TCP listener via a
**kernel-accept shim**, and serves a Docker Engine API subset behind **two
authorization layers**: the kernel cap (which *process* may drive the ABI) + an
app-layer **bearer token** (which *client* may call the API). Untrusted HTTP/JSON
parsing stays in ring 3, **fail-closed against a node-halting fault**; every
container mutation crosses into the kernel through the capability-checked, audited
**`SYS_MGMT`** ABI. Full design in mdbook `management-api.md`. `cargo xtask test`
before pushing. **Phase 7 (aarch64 port) is now in progress — see above.**

- ✅ **6.0** HTTP/1.1 request parser + minimal JSON serializer (`http`, `oci::json`),
  `alloc`-only, fail-closed (bounded sizes, `checked_add`, `None`-on-malformed), lifted
  unchanged into ring 3. `test_http_*`.
- ✅ **6.1b** Container **rootfs confinement** — each container confined to a `/c/<id>`
  subtree via a single `host_path` choke point; `create_confined`. Isolation probe +
  `test_container_confinement`.
- ✅ **6.3** Kernel **management ABI** (`mgmt`) + `CapType::Management` sentinel cap —
  cap-checked, audited (`ApiAccess`) list/inspect/create/start/stop/logs/node_info/
  listen ops returning owned JSON. `test_management_capability`.
- ✅ **6.4** Ring-3 **inbound TCP** + sentinel-cap grant — `ServerConfig::grant_management`
  mints the cap into a kernel-spawned server; the kernel-accept shim (`mgmt::listen`
  mints a listener `Socket` cap) + fail-closed control. Host-coordinated echo test.
- ✅ **6.5** api-server **read pipeline** — `SYS_MGMT` JSON read verbs + wrappers;
  `http`+`json` single-sourced into ring 3 via `#[path]`; GET routing (`_ping`/`version`/
  `info`/`containers/json`/`{id}/json`).
- ✅ **6.5b** **Write verbs** — `SYS_MGMT` create/start/stop/logs; `POST /containers/create`
  (untrusted body JSON → `Image` extraction → NUL-join), start/stop → 204/404/409.
  Deterministic in-process **self-test** (routing + JSON content, no flaky wire path) +
  a single live inbound smoke.
- ✅ **6.6** **Bearer-token auth** — token provisioned via boot-info to the api-server
  only; all routes except `/_ping`/`/version` require `Authorization: Bearer`; missing/
  wrong → **401 before any op** (incl. unknown paths); auth outcomes audited
  (`ApiAccess` / `ApiAuthReject`). Self-test asserts `[200,401,401,200,400,500,409]`.
- ✅ **6.7** Finalize — mdbook `management-api.md`; trackers reconciled; **Momus
  hardening audit** of the untrusted-input surface: **no reachable kernel panic, no
  auth bypass** (fail-closed confirmed end-to-end); landed the F1 empty-token guard;
  F2 (dev secret→Phase 8), F3 (bounded slowloris), F4 (container-count cap), F5 (json
  permissiveness — NUL guard load-bearing) tracked.

Per-milestone branches: each Phase 6 sub-phase was a fresh branch + PR off the
latest `main` (6.3 #17 … 6.6 #21); 6.7 lives on `claude/phase-6.7-finalize`.
**Deferred (documented):** TLS/mTLS, interactive `exec`/websocket streaming, a live
`docker` CLI / multi-request `curl` mutation sequence (net-server RX recycling +
`/data`-at-boot), and broader Engine API breadth (networks, volumes, images).
**Phases 4 (Networking) and 5 (Containers) are complete** — design + sub-phase detail
in mdbook `networking.md` / `containers.md`.

Notable — three long-standing concurrency bugs in the syscall/IPC core were
root-caused and fixed during Phase 4.5 (they grew from rare to majority-of-runs
as the suite added tasks/syscalls; `b1b7cea` had only partially masked the
first):
- **Syscall-exit double-fault.** `PerCpu.user_rsp_scratch` (`gs:0x8`) is a single
  shared slot; the syscall exit re-stashed the user RSP there and read it back
  with interrupts *enabled*, so a preempting syscall clobbered it and the task
  `sysretq`'d onto another task's stack. Fixed by making the exit tail atomic
  (`cli`; `sysretq` restores IF).
- **Stale GS base.** GS base is a global register not saved per task, and the
  interrupt stubs never `swapgs`, so an interrupt in ring 3 could context-switch
  with the user GS base. Fixed by writing `IA32_GS_BASE = &PER_CPU` on every
  context switch (not just `KERNEL_GS_BASE`).
- **Spurious IPC "call failed".** `ipc_receive` woke a popped caller-sender
  before its reply was delivered (when `ipc_call` raced ahead of the server
  parking). Fixed by only waking plain sends (`reply_token == 0`); callers wait
  for `ipc_reply`. Same guard as `ipc_try_receive`.

## License

MIT — Copyright (c) 2026 Rudi MK
