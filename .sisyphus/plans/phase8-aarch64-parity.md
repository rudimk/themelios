# Phase 8 — aarch64 parity (plan, Momus-reviewed)

**Deliverable:** bring aarch64 from a *ring-0 kernel core* (where Phase 7 left it) to
**full feature parity with amd64** — EL0 userspace, storage, networking, containers, the
management API — and then onto **real ARM server hardware**, targeting a conformance
class rather than a vendor.

The single measurable definition of "parity" is already in the tree and already
checked by CI:

> `kernel/src/test_runner.rs` runs a **55-test** suite. On amd64, `SKIPPED` is empty and
> all 55 run. On aarch64, **16 run and 39 are skipped**, each with a written reason.
> **Parity is `SKIPPED.is_empty()` on both architectures.**

Every sub-phase below states how many `SKIPPED` entries it retires, and *which ones*.
A sub-phase that lands without shrinking `SKIPPED` (or without a stated reason why it
can't yet — three of them legitimately can't) has not delivered.

> ### Revision note — v2, after three adversarial review passes
>
> v1 of this plan was reviewed along three lenses (architectural claims, codebase
> grounding, ARM genericity + sequencing + falsifiability). All three returned REVISE.
> **Nine v1 claims were false**, including two that were the stated justification for
> *not* auditing the hardest part of the EL0 work, and one that would have made the
> aarch64 CI job reject every device QEMU hands it. The order of the whole phase is
> reversed from v1. Everything corrected is recorded in "Corrections from v1" at the
> foot of this file rather than quietly overwritten — the plan's own invariant 6 says
> claims get checked before they get written, and a plan that silently repairs itself
> teaches nobody which kind of claim to distrust.

## Scope note — the target is a conformance class, not a vendor

v1 said "Graviton first — it is the most constrained and therefore the most
informative." That is backwards. Graviton is the *least* informative single ARM64
target: UEFI + ACPI + GICv3 + PCIe, the textbook conformant case, with exactly one
vendor's device set. The genuinely constrained targets are the ones *without* ACPI,
*without* UEFI, or *without* PSCI.

**The target class is a SystemReady SR / SBBR-conformant ARM64 node:** UEFI + ACPI
static tables + GICv3 + PCIe + PSCI. AWS Graviton, Ampere Altra/AmpereOne, NVIDIA
Grace, and the Arm VM offerings of GCP and Azure are all *instances* of that class.
The plan is written against the class. **Any sub-phase that names a vendor must say
which class property it is exercising.** SystemReady **IR** (UEFI + devicetree) is a
second, explicitly scoped class. Non-UEFI device-tree boot — stock Raspberry Pi
firmware, raw U-Boot `booti` — is **out of scope by name** (see the Tier 5 stub).

Genericity is not asserted in prose here. It is a CI matrix and a boot line — see
**decision 9** and the Tier 5 stub.

### How this relates to the roadmap's "Phase 8"

`CLAUDE.md` labels Phase 8 **"Hyperscaler support (AWS, GCP, Azure), secure boot."**
This plan **re-scopes** that entry rather than renumbering the roadmap: 8.1–8.10 are
aarch64 parity; the real-hardware work the label names is **not planned here** and gets
its own phase when parity lands. Parity is not a
detour — the hyperscaler items are dead weight until an ARM node can run a container.

## Grounding (verified against the tree at `4dcaa74`, plus primary sources)

Every claim here was read out of the source or fetched from a primary reference. Claims
that could not be verified are marked **UNVERIFIED** and written as checks the kernel
should perform, not assumptions the plan may make.

### The seam

- **The `#[cfg(target_arch = "x86_64")]` gate appears in 14 files — but that is a count
  of gate *sites*, not of gated *code*, and it is the wrong size signal.** `main.rs:155-236`
  is a module ladder gating out `process`, `drivers`, `fs`, `net`, `linux`, `container`,
  `mgmt`: **24 files, ~8,314 lines, 26% of the 31,670-line kernel**, almost none carrying a
  `cfg` of its own — the three exceptions are `drivers/mod.rs:46,55` (gating `pub mod pci`
  and `pub mod virtio`) and `net/mod.rs:81` (gating the body of `boot_net`), which matter
  because they are the seams 8.3 widens. Size estimates must be against the 8.4 kLoC, not the 14 files.
- **There is no `arch::syscall` and no `arch::cpu` facade.** `arch/` contains exactly
  `context.rs, irq.rs, mod.rs, paging.rs, serial.rs, time.rs`. `linux/thread.rs:24` is an
  *unconditional* `use crate::arch::x86_64::syscall::{copy_from_user, copy_to_user,
  SyscallFrame}`, and `:184`/`:204` call `arch::x86_64::cpu::swapgs()` directly — same in
  `linux/fs.rs` and `linux/syscall.rs`. **These are not `cfg`'d; there is nothing to
  un-gate.** A facade of ~15 items across **7** consumer files must be *created* —
  `sched/mod.rs`, `linux/{fs,thread,syscall}.rs`, `test_runner.rs`, `drivers/pci/mod.rs`,
  `main.rs` — covering
  (`SyscallFrame`, `copy_from_user`, `copy_to_user`, `user_range_ok`, `write_fs_base`,
  `set_kernel_stack`, `refresh_kernel_gs_base`, `swapgs`, `write_cr3`, `set_tss_rsp0`,
  `int3`, `exit_qemu`, `SYS_MGMT`, `init`, `test_syscall_round_trip`).

### Ring-3

- **The ring-3 surface is 53 `syscall` sites across 7 files, not 25 across 1.**
  `servers/libthemelios/src/lib.rs` holds 25 in `asm!` blocks. Six *more* files hold 28
  in `global_asm!` blocks of hand-written x86-64 assembly — entire `_start` routines:
  `isolation-smoke` (7), `linux-smoke` (6), `fs-smoke` (5), `threads-smoke` (5),
  `confine-smoke` (4), `elf-smoke` (1). `elf-smoke/src/main.rs:37-53` is representative:
  `mov r8, [rsp]` / `movzx r10, byte ptr [r9]` / a magic result value, with an argc/argv
  stack-ABI contract and a fixed result-page address. **These must be rewritten in
  aarch64 assembly, not rebuilt with `--target`.**
- There are **27 kernel syscall numbers** (`SYS_NULL`=0 … `SYS_MGMT`=26,
  `arch/x86_64/syscall.rs:112-238`).
- **`.cargo/config.toml` has no entry for the servers' target at all.** Whether EL0 is
  softfloat or hardfloat is an unmade decision, not a plumbing detail — and decision 8
  settles it.

### Memory

- **`AddressSpace::new_user` is broken on aarch64 — but not for the reason v1 gave.**
  `paging::KERNEL_ROOT_START` is 0 (`arch/aarch64/paging.rs:82`), so the clear loop
  `for i in 0..KERNEL_ROOT_START` (`page_table.rs:340`) is empty — **but fixing it is a
  no-op**, because the next loop (`:345`) is `for i in KERNEL_ROOT_START..512` and
  overwrites all 512 entries anyway. **The defect is in the copy loop.** And the tree
  copied is the kernel's **TTBR1** tree (`new_kernel` clones `paging::current_root()`,
  which is `read_ttbr1() & ADDR_MASK`, `paging.rs:601-603`) — a TTBR1 tree has no low
  half. What actually happens: a TTBR1-rooted tree loaded into TTBR0 re-presents the
  HHDM's 1 GiB blocks at low VAs, because L0/L1 index arithmetic is identical across the
  two translation regimes. HHDM base `0xffff_0000_0000_0000` + RAM base `0x4000_0000`
  lands at L0[0]/L1[1] — exactly where user VA `0x4000_0000` lands, which is precisely
  where `test_shared_memory` maps (`test_runner.rs:1709`). Mapping a 4 KiB page beneath a
  block then panics `ensure_table` (`page_table.rs:702`).
- **The teardown loop is the mirror-image bug and nothing has ever mentioned it.**
  `page_table.rs:594-597` walks `for l0_idx in 0..KERNEL_ROOT_START` to free user frames.
  On aarch64 that is empty, so once TTBR0 trees own frames, **a user address space frees
  nothing** — a silent per-process frame leak.
- **`USER_ADDR_LIMIT = 0x0000_8000_0000_0000` (`syscall.rs:723`) is wrong for aarch64 by
  a factor of two** — v1 called it "numerically correct for the wrong reason". T0SZ=16 ⟹
  48-bit TTBR0 input ⟹ TTBR0 owns `0x0` … `0x0000_FFFF_FFFF_FFFF`, exclusive limit
  **2^48**. The constant is 2^47, correct on x86 only because a *single* address space is
  split by the canonical hole. aarch64 has no hole: TTBR0 owns the low 2^48 and TTBR1 the
  top 2^48. Linux agrees (`TASK_SIZE_64 = 1 << vabits_actual` = 1<<48). Safe (conservative)
  but wrong, and it bites: Linux arm64 places high anonymous mmaps near 2^48, so a
  container binary mmapping high gets valid addresses rejected.
- **`verify_tcr` checks `T1SZ` only** (`paging.rs:331`) — "T0SZ = 16" is an assumption,
  not a verified fact. And Phase 7.1 disabled the low half via **`TCR_EL1.EPD0`**
  (`paging.rs:551-578`), which must be cleared when TTBR0 gets a real tree.
- **v1's claim that "aarch64 inverts x86's sense on both AP[2] and the XN bits" is half
  wrong, and the tree says so.** Only `AP[2]` is inverted: `DESC_AP_RO = 1 << 7`
  (read-only *when set*, vs x86's positive `WRITABLE`). But `DESC_AP_EL0 = 1 << 6` is
  *positive* (EL0 permitted when set), same polarity as x86's `USER`; and
  `DESC_PXN = 1 << 53` / `DESC_UXN = 1 << 54` are execute-never-when-set — **the same
  polarity as x86's `NO_EXECUTE`**. Inverting XN produces a silently executable user page.

### VirtIO

- **`VirtioTransport` already exists** — `drivers/virtio/mod.rs:616`, a concrete struct.
  The work is turning it into a trait with two impls, not inventing an abstraction.
- **Driver-level PCI entanglement is shallow: 3 sites, 2 types.** `virtio/blk.rs:35,101`
  and `virtio/net.rs:33,105` (`use pci::PciDevice`, `init_from_pci`), `virtio/mod.rs:642,651`.
  After `VirtioTransport::init`, both drivers are fully transport-agnostic.
- **The blast radius is the callers, and the figure needs its derivation shown:**
  **18 `pci::devices_by_vendor` call sites** — 16 in `test_runner.rs`, plus `net/mod.rs:90`
  and `fs/mod.rs:430` — together with **15 class-code filters** (all in `test_runner.rs`)
  and **18 `init_from_pci` calls**. Within `test_runner.rs` the idiom is 16 calls + 15
  filters = **31 lines spread over 15 test bodies** — "31" counts *sites*, not tests; the
  total call-site count across the tree is 36. `main.rs:497` calls `pci::scan()` separately. **virtio-mmio has
  no PCI vendor/device pair and no class code** — it has a `DeviceID` register at offset
  `0x008` (and a `VendorID` at `0x00C`, which QEMU answers for populated *and* empty slots,
  so it is a sanity check rather than a filter) — so the discovery
  *predicate* changes, not just the enumeration. Mapping those test bodies to sub-phases:
  six belong to tests **8.3** retires, six to **8.6**, one to **8.7** (`test_dhcp`), one to
  **8.9** (`test_linux_fs`), plus the `bring_up_ext2_mount` helper — **8.10 retires none
  of them.**
- **`notify` is not a transport method.** It lives in `Virtqueue` (`mod.rs:263` field,
  write sites `:365`, `:483`) as a PCI-shaped per-queue doorbell computed at `:802-808`
  from `notify_base + notify_off * multiplier`. virtio-mmio has one shared `QueueNotify`.
- **`mod.rs:84-97` defines 14 `COMMON_*` offsets** — the virtio-PCI modern common-config
  layout. Every one of `status`/`set_status`/`read_device_features`/`write_driver_features`/
  `num_queues`/`setup_queue` is written against them. This is the bulk of the port.
- **The virtio stack has no interrupt path at all — it polls.** `mod.rs:817` writes
  `COMMON_QUEUE_MSIX_VECTOR = 0xFFFF` (NO_VECTOR) with the comment "we poll";
  `net/net_service.rs:33-34` confirms it. `VirtioTransport.isr` is `#[allow(dead_code)]`
  (`mod.rs:624`). **v1 invented GIC/SPI work for 8.4 that is not needed.**

### QEMU `virt` (verified against `hw/arm/virt.c`, `include/hw/arm/virt.h`, `hw/virtio/virtio-mmio.c`)

- virtio-mmio geometry: **`[VIRT_MMIO] = { 0x0a000000, 0x00000200 }`**,
  **`NUM_VIRTIO_TRANSPORTS 32`**, irqmap `[VIRT_MMIO] = 16` → SPI 16-47 → **INTID 48-79**.
  All four numbers correct. GICD `0x0800_0000`, GICC `0x0801_0000`, PL011 `0x0900_0000`,
  ECAM `[VIRT_PCIE_ECAM] = { 0x3f000000, 0x01000000 }`, redistributors
  `[VIRT_GIC_REDIST] = { 0x080A0000, 0x00F60000 }`.
- **QEMU `virt` defaults virtio-mmio to LEGACY (version 1), not modern.**
  `hw/virtio/virtio-mmio.c`: `DEFINE_PROP_BOOL("force-legacy", VirtIOMMIOProxy, legacy,
  **true**)`, and `hw/arm/virt.c`'s `create_virtio_devices` never overrides it. Known open
  issue (qemu-project/qemu #1342). **v1 had this exactly inverted and would have shipped a
  kernel that rejects every device QEMU offers.** The invocation needs
  `-global virtio-mmio.force-legacy=false`.
- **Device→slot mapping is REVERSED.** Verbatim from `create_virtio_devices`:
  *"qbus_realize() prepends (not appends) new child buses … `-device` options in
  increasing command line order are mapped to virtio-mmio buses with **decreasing** base
  addresses."* So the port **must scan all 32 slots and dispatch on `DeviceID`
  (0 = unpopulated)**, never on slot index.
- **The `virt` GIC version flips silently at 8 CPUs.** `finalize_gic_version_do` with no
  explicit `gic-version=`: GICv2 if `max_cpus <= 8`, else GICv3. Graviton instances are
  16-64 vCPU, so GICv3 is on the critical path, not an alternative.

### Linux personality

- `linux/syscall.rs:32-61` pins the x86_64 table: `SYS_EXIT`=60 (:51), `SYS_CLONE`=56
  (:48), `SYS_FUTEX`=202 (:49), `SYS_ARCH_PRCTL`=158 (:56). 27 constants, 22 match arms.
- **There is a SECOND, undeclared syscall table** at `linux/fs.rs:126-141`, written in
  **bare numeric literals** with only trailing comments: `0=>read, 1=>write, 2=>open,
  3=>close, 5=>fstat, 8=>lseek, 79=>getcwd, 80=>chdir, 217=>getdents64, 257=>openat,
  262=>newfstatat, 267=>readlinkat`. Twelve more hard-coded x86_64 numbers, 12 more arms.
  Magic numbers are strictly worse than named constants here — aarch64 `openat`=56 collides
  with x86 `SYS_CLONE`=56, and a missed arm falls through to `_ => return None`.
- **The dispatcher is written in x86 register names**: **76** `frame.r{ax,di,si,dx,10,8}`
  references across `linux/` (77 if `frame.rcx` is counted).
- `linux/elf.rs:173` rejects anything but `EM_X86_64` (0x3e, defined at `:40`). `EM_AARCH64` = 183 = **0xB7**
  (`include/uapi/linux/elf-em.h`).
- **aarch64 Linux syscall numbers verified** against `include/uapi/asm-generic/unistd.h`:
  exit=93, exit_group=94, clone=220, futex=98, openat=56, write=64, writev=66, mmap=222
  (`__NR3264_mmap`), brk=214, ioctl=29, clock_gettime=113, getrandom=278,
  set_tid_address=96, gettid=178. All 14 correct; `open`/`fork`/`arch_prctl` absent, and
  there is no bare `stat` (only `fstat`=80, `fstatat`=79).
- **The absence list is much longer than open/stat/fork**, and every one is a
  path-clamping entry point: no `select`, `poll`, `pipe`, `dup2`, `rename`, `link`,
  `unlink`, `mkdir`, `readlink`, `chmod`, `access`, `getdents`, `epoll_create`,
  `epoll_wait` — only `pselect6`, `ppoll`, `pipe2`, `dup3`, `renameat2`, `linkat`,
  `unlinkat`, `mkdirat`, `readlinkat`, `fchmodat`, `faccessat`, `getdents64`,
  `epoll_create1`, `epoll_pwait`.
- **`clone`'s argument order differs, and the mechanism is invisible in the headers.**
  `arch/arm64/Kconfig` selects **`CLONE_BACKWARDS`**, which means "tls is the 4th argument
  of clone(2), not the 5th"; x86_64 does not select it. So aarch64 is
  `clone(flags, stack, parent_tid, tls, child_tid)` and x86_64 is
  `clone(flags, stack, parent_tid, child_tid, tls)`. **It is not the syscall number (220
  either way) and not anything in the asm-generic table** — it is a Kconfig symbol
  consumed by `kernel/fork.c`'s `SYSCALL_DEFINE5`.
  **The risk is worse than "garbage TLS pointer."** musl and glibc both set
  `CLONE_CHILD_SETTID`/`CLONE_PARENT_SETTID`, so the kernel *writes* the child TID through
  the `child_tid` pointer. Swap the arguments and the kernel performs **an
  attacker-influenced store into user memory** — a memory-corruption bug with a
  capability-kernel blast radius.

### The exception path

- **`ESR_EL1.EC = 0x15` is SVC-from-AArch64 — but it is not EL0-specific.** The encoding
  names the *instruction and execution state*, not the originating EL. An `svc` executed
  at **EL1** is also `EC = 0x15`, taken through the **`0x200`** (current EL, SP_ELx) group.
  A dispatcher keyed on EC alone in a shared common body would service a kernel-originated
  `svc` as a user syscall. Key on the **slot first**, then EC; keep `EC=0x15` fatal at 0x200.
- Phase 7 populates all 16 `VBAR_EL1` slots (`arch/aarch64/exceptions.rs`), 128 bytes each,
  CPU branching *into* the slot. Slot geometry is a hard constraint on the SVC entry.

## Cross-cutting invariants (non-negotiable, carried from Phase 7)

1. **amd64 stays fully green, every sub-phase.** The amd64 QEMU suite is the regression
   gate. Phase 7 shipped an aarch64 fix that regressed x86's `mem` command; only the suite
   caught it.
2. **The aarch64 suite is a gate too** (`cargo xtask test --arch aarch64`, live since
   `fd65f0a`), and **`SUITE_SIZE = 55` is asserted at the top of `run_tests()`** so gate
   drift is a loud failure, not a wrong total.
3. **`SKIPPED` shrinks monotonically**, per the accounting table below.
4. **Fresh branch + PR per sub-phase off latest `main`. Adversarial Momus review to
   APPROVE. CI green. Never auto-merge.**
5. **Every new test must be demonstrated falsifiable — mechanically, not by promise.**
   See decision 10. Phase 7's recurring failure was CI green on every broken version:
   vacuous `Ok(())` stubs, a console-wedging RX race, a 20%-flaky IPC race, and a
   timestamp-less audit log all passed.
6. **Claims are checked before they are written.** Phase 7's other failure was branches
   making false claims about themselves in code comments, `CLAUDE.md`, docs and PR bodies,
   three separate times. **v1 of this plan then did it nine more times, and v2 shipped a
   pointer here to a decision that did not cover this invariant — the miniature form of the
   same failure.** Decision 13 makes the *tracker* half mechanical (generated, `--check`ed
   in CI), which is where all three Phase 7 instances landed. The rest — claims in code
   comments, plan prose and PR bodies — has **no gate and cannot be given one**; it is a
   review-time discipline, and naming it as such is more honest than pointing at a
   mechanism that does not reach it.
7. **Atomic commits.** One idea per commit.
8. **Amd64-only refactors land alone.** Three sub-phases (8.1, 8.2, 8.8) change *working
   amd64 code* with zero intended behavior change. Each ships by itself so "amd64 green"
   is a checkable claim about that change and nothing else.

## Pinned decisions

1. **Syscall ABI on aarch64 = the kernel's own ABI, transliterated.** Number in **`x8`**,
   arguments in **`x0`-`x5`**, return in **`x0`**. *Not* because AAPCS64 leaves `x8` free —
   it does not; AAPCS64 gives `x8` the **indirect result location register** role, and
   `x9`-`x15` are equally free. The actual reason: **`x8` is what Linux and `asm-generic`
   use for the syscall number on aarch64**, so every toolchain, debugger, strace and libc
   already agrees. The Linux personality is a separate table layered on top.
2. **`svc #0`; the `ESR_EL1.ISS` immediate is ignored.** The number lives in `x8`,
   uniformly. Dispatch keys on the **vector slot** first, then `EC`.
3. **VirtIO transport = virtio-mmio first, PCIe ECAM later.** mmio needs no config-space
   enumeration, no BAR programming, no MSI-X — and MSI-X on real hardware needs the GICv3
   ITS, which belongs to the unplanned hardware phase. **The QEMU invocation must pass
   `-global virtio-mmio.force-legacy=false`**; without it QEMU offers version 1.
   Implement modern (v2) and reject v1 with a named message *that points at the missing
   flag*, so the failure is self-diagnosing.
4. **`copy_from_user`/`copy_to_user` bound = `2^(64 - T0SZ)`, computed once at paging init
   and *verified* against `TCR_EL1`,** not a hard-coded constant. `verify_tcr` grows a
   T0SZ check in the same style as its existing T1SZ one.
5. **EL0 gets its own `TTBR0_EL1` tree with a nonzero ASID; `TTBR1_EL1` is untouched.**
   Nothing is copied, so `new_user`'s bug cannot recur by construction. `TCR_EL1.EPD0` is
   cleared as part of this. `new_user`'s `kernel: &AddressSpace` parameter is `#[cfg]`'d
   away on aarch64 rather than left present-and-ignored — an unused kernel-root argument is
   exactly how this bug class returns.
6. **TLS = `TPIDR_EL0`, saved and restored per task.** No `arch_prctl` analog is invented.
7. **`SP_EL0`, `TPIDR_EL0`, `SPSR_EL1` and `ELR_EL1` are per-task context saved in the
   exception frame.** See 8.4 — this replaces v1's false "structurally absent" claim.
8. **EL0 is hardfloat; the kernel stays `-mgeneral-regs-only`; `v0`-`v31` + `FPCR`/`FPSR`
   are saved per task (520 bytes).** v1 recommended keeping FP trapped and making
   userspace softfloat. **That is unworkable and would have deleted the deliverable:**
   there is no soft-float aarch64 A-profile ABI (AAPCS64 defines one only for Armv8-**R**);
   glibc's *base* `sysdeps/aarch64/strlen.S` opens with `ld1 {v0.16b}, [src]`; musl ships
   SIMD `memcpy.S`/`memset.S`; and `sysdeps/aarch64/dl-trampoline.S` unconditionally
   saves `q0`-`q7`, so **the first lazy PLT binding in any dynamically-linked aarch64
   binary executes SIMD**. This is Linux's own design (kernel general-regs-only, userspace
   hardfloat, per-thread FPSIMD save) and it is a normal-sized piece of 8.4, not a research
   problem. **Do not advertise `HWCAP_SVE`, and leave `CPACR_EL1.ZEN` trapping** — Neoverse
   V1/V2 (Graviton 3/4) implement SVE, and a glibc ifunc resolver that selects SVE string
   routines would use register state we do not save.
9. **Genericity is a CI matrix and a boot line, not a prose claim.** Every boot prints one
   `platform:` line — firmware source (ACPI|DT), GIC version, UART type + base, CPU count,
   PA bits, timer frequency. CI boots the **same unmodified image** across the matrix in
   the hardware phase and asserts both that the sentinel matches *and* that the `platform:` lines from
   different machines **differ**. A kernel still secretly using hard-coded constants prints
   identical lines on two different machines, and that check catches it.
10. **Falsifiability is mechanical.** A `--features mutate` table in `test_runner.rs`, one
    entry per test un-skipped during Phase 8, each naming the mutation and the test it must
    break; `MUTATIONS.len() == MUTATIONS_REQUIRED` asserted at startup exactly as
    `SUITE_SIZE` is; and a CI job that runs each mutation and **fails if the run is green**.
    "Demonstrated falsifiable" becomes a compile-time count plus a CI matrix. Scoped to
    Phase 8 un-skips; not retrofitted.
11. **Device *discovery* is deferred to the hardware phase; device *description* is not.** v1's decision
    was "hard-code until 8.8, the constants are stable and known." **The constants were
    never the debt — the shape is.** Discovery yields `(compatible, base, size, irq)` tuples
    and a device *list*; hard-coded init functions take no arguments and know their own
    IRQ. Deferring the shape means the hardware phase rewrites every driver signature *after* 19+ tests
    have frozen it. So: **8.1 lands `PlatformInfo { uart, gic, virtio_slots: &[PlatformDevice] }`
    with one hard-coded provider per architecture, and every driver takes its base and IRQ
    from it**; 8.3 populates the aarch64 provider with the QEMU-`virt` table. The hardware
    phase then adds
    real providers instead of performing a cross-cutting refactor. Cost today: one struct
    and one call site per driver.
12. **Virtqueue rings and buffers are Normal memory; only the MMIO register window is
    Device.** v1 said "Normal Non-cacheable **or Device** for the rings." **Device is wrong
    and would be a bug TCG also hides:** Device memory permits only naturally-aligned
    accesses (unaligned → Alignment fault) and has no defined exclusives/atomics, while
    rings are ordinary Rust structs touched by `ldp`/`stp`, `memcpy`, unaligned field
    access, and potentially LSE atomics on the avail/used indices. The pinned answer:
    **Device-`nGnRnE` for the MMIO registers only** (7.2's established path), **Normal
    Cacheable Inner-Shareable** for rings and buffers when the device is declared coherent,
    **Normal Non-Cacheable Inner-Shareable** when it is not. The coherent flag is
    *discoverable* — QEMU emits DT `dma-coherent` on every `virtio_mmio@` node, and ACPI
    `_CCA` carries it on real hardware — so it is a value to read once discovery exists,
    not a decision
    to guess, and 8.3 states its interim assumption explicitly.
13. **Tracker claims are generated, not typed.** Invariant 6 says claims get checked before
    they are written; decision 10 makes that mechanical for *tests*, but nothing made it
    mechanical for the *trackers* — which is where all three Phase 7 false claims actually
    landed. So: `cargo xtask status` writes a fenced block into `CLAUDE.md`,
    `docs/src/milestones.md` and `docs/src/aarch64.md` from the two CI runs' sentinel and
    `platform:` lines (running/skipped per arch, GIC version, firmware source), and CI runs
    `xtask status --check`, failing if regenerating changes a byte. Then "aarch64 is a
    first-class target" cannot be written before it is true, because the number beside it is
    produced by the run rather than typed by the author. Lands with the parity gate (8.10),
    which is the first claim it would have to defend.

## Sub-phases

Ten sub-phases plus a spike, ending at parity. **The order is reversed from v1**: the
VirtIO transport work goes first, EL0 second. Rationale in the sequencing section.

---

### 8.spike — throwaway EL0 round-trip spike — **DONE ✅**

Ran on QEMU 8.2.2 `virt` (`-cpu cortex-a72`, AAVMF, Limine). Throwaway code, not committed.
**All seven goals retired; every one answered as hoped, and the run surfaced three things
the plan had wrong or unstated.** Findings below; sub-phase 8.4 is updated accordingly.

**Results — the round trip works, first try.**

| Goal | Result |
|---|---|
| (a) `eret` into EL0 executes | **✅** first-trap `x0 = 0x5000_0001`, the payload's magic |
| (b) slot + syndrome | **✅** vector tag **8**, `ESR_EL1.EC = 0x15`, `SPSR_EL1.M[3:0] = 0x0` (EL0t), `SP_EL0 = 0x411000` |
| (c) full round trip | **✅** 2 `svc` traps taken and resumed |
| (d) `TPIDR_EL0` | **✅** seeded `0x2200` at EL1, EL0 read/modified/wrote it, EL1 read back `0x2211` |
| (e) vector-slot budget | **✅ not a constraint** — see below |
| (f1) `SPSR_EL1.M` escalation | **✅ confirmed** — one field redirects `eret` from EL0 to EL1 |
| (f2) reserved `M` → `PSTATE.IL` | **✅ confirmed** — node halts, exactly as predicted |
| (g) PAN | **✅ absent on this CPU** — EL1 may read user VAs |

**(e) is retired, not merely measured — the slot budget was never the risk.** The plan
inherited "the SVC path needs a fuller register save … in 128 bytes of slot" from v1, but
Phase 7.2 already solved this: each slot holds a **4-instruction, 16-byte trampoline**
(`sub sp`, `stp x0/x1`, `mov x1, #tag`, `b aarch64_exc_common`) and the frame is built in
the *shared body*. Verified by disassembly: all 16 slots at exact 128-byte spacing, tags
0-15 in order, slot 8 at `+0x400`, **112 bytes spare per slot**. What SVC adds (`SP_EL0`,
`TPIDR_EL0`) costs *frame* bytes, not slot bytes — the frame is 288 with ~8 spare, so it
grows to 304. **The plan's stated riskiest unknown for this spike does not exist.**

**(f2) confirms the mechanism precisely, including a number the review could not verify.**
`eret` with `SPSR_EL1.M = 0b0001` produced:
`ESR_EL1 = 0x3a00_0000` → **`EC = 0x0E`**, taken through **slot 4** (current EL, SP_ELx —
i.e. **EL1 → EL1**), with `SPSR = 0x0010_03c5`: `M = 0b0101` (EL1h) and **bit 20,
`PSTATE.IL`, set**. The PE stayed at EL1 on `SP_EL1` and the *next instruction fetch*
faulted — which is exactly the mechanism the plan described from the ARM ARM pseudocode.
The cold-read reviewer flagged `EC = 0x0E` as the one number they could not independently
confirm; it is now confirmed empirically.
*Small follow-on:* the kernel's `slot_name`/EC decoder prints `EC=0x0e (unclassified)`.
8.4 should name it — an illegal-return bug is hard enough to reason about without the
reporter shrugging at it.

**(g) PAN is not implemented on `cortex-a72`** (`ID_AA64MMFR1_EL1.PAN = 0`, and
`SCTLR_EL1.SPAN = 1`). An EL1 read through the *user* VA returned the same word as the HHDM
read of the same frame. **So 8.4's alias test may run its checks from EL1.** Note this is a
property of the *emulated CPU*, not of the port: PAN is armv8.1 and real server parts
implement it, so anything that depends on EL1-touches-user-VA must be revisited when the
hardware phase picks a real target. The kernel reaches user frames through the HHDM anyway,
so nothing in the design depends on it.

**Three findings the plan did not have:**

1. **`ELR_EL1` points *after* the `svc`, not at it — measured delta = 4.** `brk` is the
   opposite (`exceptions.rs` advances `frame.elr += 4` precisely because `ELR` points *at*
   the trapping instruction). **The SVC path must NOT advance `ELR`**, and a copy-paste
   from the `brk` arm would silently skip the instruction after every syscall. This is the
   single most likely implementation slip in 8.4 and nothing in the plan warned about it.
2. **The exception exit stub restores *all* of `x0`-`x30` from the frame — and on a
   lower-EL exception that frame holds EL0's register values.** So control arriving back at
   EL1 by `eret` comes with userspace's registers in every GPR, callee-saved included. The
   spike's `enter_el0` had to be hand-written `naked` for this reason: a compiler-generated
   frame cannot survive it, and `clobber_abi("C")` is insufficient because it covers only
   caller-saved registers. **8.4's kernel-side syscall context must live somewhere other
   than the GPRs** — which is the same conclusion the `SP_EL0`/`TPIDR_EL0` analysis reached
   from a different direction, and is worth stating once as a general rule.
3. **A genuinely empty `TTBR0_EL1` tree works, and `EPD0` is the live switch.** Building an
   L0 from a zeroed frame (copying nothing, per decision 5) and clearing `TCR_EL1.EPD0`
   moved TCR from `0x…2590` to `0x…2510` with the kernel continuing to run normally off
   `TTBR1_EL1`. Confirms both halves of decision 5 and that the `EPD0` clear is not
   disruptive to the live kernel regime.

**Unchanged assumptions the spike did *not* test**, and which therefore remain open into
8.4: ASID allocation and rollover (the spike used a single space and never switched),
preemption during a syscall (DAIF was fully masked throughout — deliberately, since the
scheduler knows nothing about EL0 yet), and FPSIMD state across the boundary.

---

### Tier 1 — VirtIO transport (first, not fifth)

#### 8.1 — Arch-neutral device discovery + `PlatformInfo` — **DONE ✅**

Amd64 call sites plus aarch64 constant plumbing; no behaviour change on either. (Not
"amd64-only", as this entry first claimed — four aarch64 files changed, all of them
no-ops.) Delivered:

- **`drivers::virtio::discovery`** — `VirtioKind`, an opaque `VirtioDevice`, and cached
  `devices()` / `devices_of_kind()` / `first_of_kind()`, populated by `discovery::init()`
  from `kmain`. `VirtioKind` is keyed on the **VirtIO device type** (spec §5), the one
  numbering both transports carry.
- **Transport-neutral driver entry points** — `VirtioBlk::init`, `VirtioNet::init`,
  `VirtioTransport::init_for`. **Seventeen** call sites rewritten (15 in `test_runner.rs`,
  plus `net/mod.rs` and `fs/mod.rs`); the only remaining `devices_by_vendor` caller is
  `test_pci_scan`, which legitimately tests the PCI walk and is the one site reading
  `dev.bars`.
- **`crate::platform`** — `PlatformInfo` with one provider per architecture. The aarch64
  UART base, GICD/GICC bases, UART INTID and timer PPI, **and x86's COM1 port**, are all
  read from it. `[platform] …` printed at boot on both arches.
- **`test_virtio_discovery`** — the committed baseline, plus `open_scratch_disk` in the
  test suite.

**Retires (0).** Suite 54 → 55.
**Acceptance — met.** amd64 **55/0/0**; aarch64 **16 passed, 39 skipped, 55 total**; arm64
smoke green.

**Falsifiability — two demonstrations.** Breaking `devices_of_kind`'s filter reddens
`test_virtio_discovery` alone, with "devices_of_kind(Block) disagrees with devices()".
And reversing discovery order now leaves **all 55 green**, which is the point: see below.

**Review found four defects in the first cut, all fixed here.** Recording them because
two were the sub-phase's own claims about itself:

1. **A latent data-corruption coupling, and a false claim about it.** The destructive
   block tests took `first_of_kind(Block)` and relied on `xtask` attaching the scratch
   image first. On aarch64 that inverts — QEMU `virt` maps `-device` arguments to
   *decreasing* mmio slot addresses — so a kernel scanning upward would have written
   `0xA5` into the ext2 volume's bitmaps, surfacing in 8.6/8.9/8.10 as ext2 bugs. Fixed by
   signing sector 0 of the scratch image and probing for it, as the ext2 and SquashFS
   tests already do. **And the original falsifiability write-up was wrong:** reversing
   `devices()` reddened five tests, which this entry called proof that "the ordering is
   load-bearing rather than incidental". Those tests select by content probe and are
   order-independent; they failed because the reversal aimed a destructive write at the
   wrong disk. Ordering was never a contract — it was a bug wearing one.
2. **`test_virtio_discovery` asserted the sequence**, which is satisfiable on both arches
   only by scanning slots *downward* — a QEMU-specific hack, and directly contrary to
   8.3's instruction to treat slot index as meaningless. The assertion would have rewarded
   the wrong implementation. Weakened to the multiset plus helper agreement, which is what
   the seam actually owes its callers.
3. **`VirtioKind` was keyed on the PCI class code.** Lossy (class `0x01` is *mass storage*,
   so virtio-scsi and virtio-blk are indistinguishable — a live misclassification, since
   `VirtioBlk::init` would have driven a SCSI device with its `debug_assert` passing) and
   unportable (class and mmio `DeviceID` are unrelated schemes running opposite ways, so
   `Other(n)` meant different devices per arch). Re-keyed on the device type.
4. **`devices()` was uncached**, a contract only PCI can satisfy. On aarch64 it would map
   32 MMIO windows per call through a bump allocator with no unmap.

**Two shape corrections:** `PlatformInfo` gained `UartKind` (ACPI's SPCR names it, and it
decides which driver binds), and `VirtioMmioWindow` was replaced by a `const fn`-built
`&'static [PlatformDevice]` — restoring decision 11. The window's justification ("the form
firmware actually reports it") was refuted by **this plan's own decision 12**: QEMU emits
32 individual `virtio_mmio@` nodes, which is why it can set `dma-coherent` on every one.

**The stated riskiest unknown resolved cleanly.** Exactly one call site depends on a
PCI-specific field beyond identity (`test_pci_scan` reads `dev.bars`) — the test already
earmarked for reframing in 8.3.

**Two review passes, both REVISE, both applied.** One verified the zero-behaviour-change
claim empirically — it diffed the amd64 guest serial output line by line against `main`
and found the only differences are the three intended additions, with the PCI scan and
every storage/net line byte-identical. It also counted every numeric claim and found them
true. The other attacked whether the seam survives 8.3, and found the four defects above
plus the shape corrections. Residue cleanup (13 dead `pci` imports, four sliced doc
comments, two stale error strings, `pci()` narrowed from `pub(crate)` — which in a binary
crate is effectively public — to `pub(in crate::drivers::virtio)`) landed with them.

Two pieces of test infrastructure came out of it: the arm64 smoke now **asserts** the
`[platform]` line rather than merely printing it, and the suite's hostfwd port is
overridable with `THEMELIOS_TEST_PORT`. The fixed port made two concurrent runs collide
and report as a test failure with no failing test — it cost time in this sub-phase twice
and consumed most of one reviewer's verification budget.

**Notes for 8.3:** discovery order is deliberately *not* asserted, so an ascending slot
scan is free to differ from amd64's PCI order. `platform::info().virtio_mmio` is the
aarch64 slot list, already populated. `discovery::init()` needs an aarch64 body.

#### 8.2 — `VirtioTransport` → trait, PCI impl extracted — **DONE ✅**

Amd64-only, zero behaviour change. Delivered:

- **`virtio::transport`** — the `VirtioTransport` trait plus `Notifier`. The trait carries
  *primitives* (status, features, `num_queues`, `queue_max_size`, `configure_queue`,
  `queue_notifier`, `device_config`); the spec sequencing built on them
  (`negotiate_features`, `setup_queue`, `set_driver_ok`, `add_status`) is identical on
  every transport and lives once as provided methods. `negotiate_features` keeps the
  original body exactly, `STATUS_FAILED` on both error paths included.
- **`virtio::pci_transport`** — `PciTransport`, the `virtio_pci_common_cfg` offsets and the
  capability-layout constants, all moved out of `mod.rs`. Those offsets described one
  transport's register layout while sitting at module scope where they read as shared
  vocabulary; keeping them beside the only code entitled to use them is what stops 8.3
  inheriting them by accident. `mod.rs` drops ~900 → 594 lines and now holds the virtqueue
  and the shared MMIO helpers, which *is* what every transport has in common.
- **`notify` hoisted out of `Virtqueue`** — the stated riskiest unknown. `Virtqueue` held a
  raw doorbell address computed the PCI way; it now holds a `Notifier` the transport
  resolved. Both transports write the queue index to an MMIO register and differ only in
  *which* address, so `Notifier` is a resolved address plus the act of ringing it.
  Deliberately not a trait — there is no third behaviour to abstract over.
- **`VirtioDevice::open_transport()`** — the seam 8.3 extends. Discovery is the only place
  that knows how a device was found, so it is the only place that can say which transport
  speaks to it. Drivers get a `Box<dyn VirtioTransport>` and never learn which.

**Interrupt acknowledgement is deliberately not in the trait.** The stack polls, and the
PCI transport's ISR byte has never been read by anything. An `ack_interrupt` would be an
interface with no callers on either side, and 8.3 would have to implement it for mmio to
satisfy a contract nothing exercises.

**Retires (0).**
**Acceptance — met.** amd64 **55/0/0**; aarch64 **16 passed, 39 skipped, 55 total**; arm64
smoke green. **`blk.rs` and `net.rs` contain zero occurrences of `pci`/`Pci`** — the stated
criterion, and not reachable while the drivers still constructed their own transport, which
is why `init_from_pci` was folded into `init` and `open_transport` introduced.
**Falsifiability — two demonstrations.** Stubbing the queue-size read to 8 reddens
`test_virtio_net` and `test_net_service` (the run then aborts during `test_api_server`
rather than reporting it as a clean failure — the earlier claim of "exactly three tests"
described a tally that does not occur). Storage passes throughout, which is itself
informative: the block path's bounce buffer means it needs few descriptors. Separately,
making `config_generation` never settle fails *every* block device's initialisation with
`ConfigUnstable`, which shows the new generation check is on the live path and rejects.

**One defect found and fixed en route**, in 8.1's own work: `ensure_scratch_disk` wrote the
new signature only when the image was *absent*, so a scratch image created before 8.1 was
never signed, and any tree that had run the suite earlier failed the two destructive block
tests with "no scratch disk found" — a confusing failure whose cause is a stale file. The
guard now checks for the signature rather than for existence.

**Two review passes, both REVISE, both applied.** One verified the zero-behaviour-change
claim by comparing the *MMIO access trace* — order and value — between `main` and the
branch, diffing all 37 constants, checking both doorbell sites and the `Send` bounds, and
running both suites independently. It found no behaviour change. The other asked whether
8.3 could actually implement the trait, and found four places where the surface was a PCI
shape under a neutral name:

1. **`Notifier` wrote 16 bits.** virtio-mmio's `QueueNotify` is 32-bit, and QEMU rejects
   any access below `0x100` whose size is not 4 — it logs and *drops the write*. Every
   kick would have been a silent no-op. Verified against `hw/virtio/virtio-mmio.c`.
2. **`num_queues` had no mmio register.** Verified against `virtio_mmio.h`: there is no
   NumQueues; `QueueNumMax` is per selected queue. Now a provided method that probes.
3. **`device_config` returned a raw pointer** with neither length nor generation counter,
   through which drivers read a 64-bit capacity and a 6-byte MAC.
4. **"We poll" was encoded in MSI-X NO_VECTOR**, a register mmio lacks, while the avail
   ring's flags said "interrupt me on every used buffer".

Plus the ignored `index` parameters, now a `SelectedQueue` token: the ordering contract
was prose, and an mmio implementation would plausibly *use* its index, giving the two
impls different sensitivity to call order.

**The method failure matters more than the defects.** The trait's surface was derived by
reading the PCI implementation instead of writing the mmio one — the same technique
8.spike used successfully, not repeated here until review said so. The revised surface was
then validated by drafting a throwaway `MmioTransport` and compiling it: every method
landed on a real register (`status` → `Status` 0x070 as a 32-bit access, `configure_queue`
→ split low/high ring pairs + `QueueNum`/`QueueReady`, `queue_notifier` → the shared
`QueueNotify` at 32 bits, `num_queues` → no register, hence the probe). **The draft needed
no change to the trait**, which is the evidence the shape is now right. It was deleted
rather than shipped — 8.2 is amd64-only and untested mmio code has no business in it.

**Three claims this entry made about itself were wrong** and are corrected: "zero
occurrences of `pci`/`Pci`" held only case-sensitively (both files still said "never name
PCI"; now true either way); "the last PCI reference in either file" was false; and
"`mod.rs` drops ~900 → 594" — `main` is **858**, and it is now 619.

**Notes for 8.3:** implement `VirtioTransport` for an `MmioTransport` in a new
`mmio_transport.rs`, and extend `open_transport()` to return it on aarch64. Nothing above
the transport should need to change — `blk.rs`, `net.rs`, `Virtqueue` and
`test_virtio_transport` are all transport-agnostic as of this sub-phase.

#### 8.3 — virtio-mmio on aarch64

Deliver: **the module un-gating this sub-phase depends on, which must be scoped here rather
than assumed** — `mod drivers` un-gated for aarch64 (`main.rs:191`), and `mod net`
un-gated *partially*: `net::device` (`net/mod.rs:38`) and `net::net_service` (`:42`) are
ring-0 (`net_service.rs:224` is a `sched::spawn` task), while **`net::socket` (`:46`) stays
x86-gated until 8.7** because it is the one submodule pulling in `crate::process`
(`socket.rs:34`). Without this split, two of the seven tests below reference `crate::net`
(`test_runner.rs:2915`, `:3000-3001`) and cannot compile — a dependency on 8.7, four
sub-phases later.

Then: the mmio transport implementation (modern/v2 register layout); MMIO mapping via
`mm::mmio` (Device-`nGnRnE`, the 7.2 path); **scan all 32 slots, dispatch on `DeviceID`,
never on slot index** — QEMU maps `-device` options to *decreasing* base addresses;
`-global virtio-mmio.force-legacy=false` added to the aarch64 invocation, with v1 rejected
by a message naming the missing flag; the aarch64 `PlatformInfo` provider populated with
the `virt` table; **the disk and NIC that the aarch64 QEMU invocation does not currently
have** (see 8.6's xtask note — `virtio-blk-device`/`virtio-net-device`, not the `-pci`
variants the amd64 path uses).

Also: **memory attributes for rings and buffers, per decision 12.** Rings are
**Normal** memory — Normal Cacheable Inner-Shareable if the device is declared coherent,
Normal **Non-Cacheable** Inner-Shareable if not. **Never Device.** Device memory permits
only naturally-aligned accesses and has no defined exclusives/atomics; rings are ordinary
Rust structs touched by `ldp`/`stp` and unaligned field access. Under TCG the wrong choice
appears to work.

And: **explicit barriers at the four virtqueue publish/consume points.** A missing
`dmb ishst` before publishing `avail->idx` or before the MMIO `QueueNotify` is invisible
under TCG (effectively sequentially consistent) and is a classic silent corruptor on
out-of-order Neoverse. This is a larger TCG blind spot than coherence and v1 did not
mention it at all.

**Retires (8):** `test_virtio_discovery`, `test_virtio_transport`,
`test_virtio_queue_failure`, `test_virtio_blk`, `test_block_server_ipc`, `test_virtio_net`,
`test_net_service`, `test_pci_scan` (reframed). `test_virtio_discovery` is 8.1's baseline
and comes back the moment the seam has an aarch64 provider.
The first six need **no EL0 whatsoever** — `drivers::block_server` is an in-kernel
`sched::spawn` task (`block_server.rs:120,138`), not a ring-3 server, and none of the six
references `spawn_server`/`embedded::`.
**`test_pci_scan` cannot be ported** (no port I/O on aarch64) and is retired by
*reframing*: an arch-neutral transport-discovery test with per-arch bodies. Its existing skip
reason is *"PCI enumeration is x86-only (aarch64 uses MMIO ECAM)"* — whose parenthetical
already makes the right point, so it needs sharpening rather than replacing: it is the
`0xCF8`/`0xCFC` **port-I/O mechanism** that is x86-only. aarch64 does have config space, via
ECAM at `0x3f000000`, which the hardware phase would implement.
**Acceptance:** the eight run and pass on aarch64. Plus, per the Phase 7.2 lesson that one
tick would pass a dead timer: **(a)** a test reads back the leaf descriptor covering the
virtqueue region and asserts `AttrIndx` equals the intended MAIR index, printing both —
this fails the moment the attribute drifts, TCG or not; **(b)** boot emits a
`dma: coherent|maintained` line so the hardware phase has something to grep rather than
rediscover.
Falsifiability: *not* "one slot off" — **every one of the 32 slots returns valid magic**,
populated or not (`virtio-mmio.c:95-114` answers `VIRT_MAGIC` with `DeviceID == 0` for empty
slots), so that mutation lands on a readable slot and proves nothing. Point the base instead
at an **unmapped address** and assert the run goes red. Note what that actually produces:
`virt` does not set `ignore_memory_transaction_failures`, so a Device-`nGnRnE` read of a hole
raises a synchronous external abort, which 7.2's reporter treats as fatal. The run fails —
satisfying decision 10 — but **via a fatal abort, not the named assertion**, so the mutation
entry must say so, or the address must be mapped-but-empty to exercise the reporting path.
Separately assert the magic/version/device-id triple is genuinely checked, by counting the
empty slots traversed during a normal boot.
**Riskiest unknown:** the coherence attribute is decided here but the flag that determines
it (DT `dma-coherent`, which QEMU *does* emit on every `virtio_mmio@` node; ACPI `_CCA` on
real hardware) is not read until discovery exists, which Phase 8 does not build. Either
pull a minimal coherency probe forward, or state the hard-coded assumption **and** record it
in the Tier 5 stub as work that replaces it. Do not let it
be a silent guess.

---

### Tier 2 — EL0 / ring-3

#### 8.4 — User address spaces, SVC entry, and the drop to EL0

v1 split this into 8.0 (address spaces) and 8.1 (SVC). **They merge**, because ASID
allocation and `TTBR0_EL1` activation cannot be *exercised* until something installs a
user address space — `test_shared_memory` calls `translate()` and `core::mem::forget`s
both spaces without ever loading `TTBR0`. A sub-phase whose central deliverable cannot be
tested is not a sub-phase.

Deliver: `AddressSpace::new_user` for aarch64 per decision 5 (empty low half by
construction; **fix the copy loop, not the clear loop**; `#[cfg]` the kernel-root
parameter away); **the teardown loop** (`page_table.rs:594-597`) so user spaces free their
frames instead of leaking them; user leaf encoding (`AP[2]` inverted, `AP[1]` positive,
`PXN`/`UXN` **same polarity as x86** — see grounding); ASID allocation, `TTBR0_EL1`
activation, `TCR_EL1.EPD0` cleared, `TLBI ASIDE1IS` with the 7.1 barrier discipline;
`verify_tcr` extended to T0SZ; the `arch::syscall` / `arch::cpu` **facades that do not
exist** (~15 items, 7 consumers); an aarch64 `SyscallFrame`; `copy_from_user`/`copy_to_user`
bounded by `2^(64 - T0SZ)` per decision 4; the `0x400` sync slot decoding `EC = 0x15` into
syscall dispatch, **keyed on slot first** so an EL1-originated `svc` stays fatal, and
**without advancing `ELR_EL1`** — 8.spike measured the delta as 4, i.e. `ELR` already
points past the `svc`, the opposite of `brk`, whose arm in the same `match` does
`frame.elr += 4`. Copying that line into the SVC arm would skip one instruction after
every syscall. Also name `EC = 0x0E` (Illegal Execution State) in the decoder, which
currently prints "unclassified" for the exact syndrome an illegal return produces;
`TPIDR_EL0` TLS; the `v0`-`v31` + `FPCR`/`FPSR` save area per decision 8; `sched`'s ring-3
fields un-`cfg`'d with aarch64 meanings.

**The four race classes, audited — v1's reasoning here was wrong twice:**

- **`SP_EL0` — the hazard is PRESENT and RELOCATED, not absent.** v1 claimed the x86
  shared-scratch-slot bug was "structurally absent" because `SP_EL0` is a banked register
  rather than a memory slot. The premise is true (`AArch64_TakeException` sets
  `PSTATE.SP = '1'` and does not write `SP_EL0`) and the conclusion is false: **`SP_EL0` is
  banked by exception level, not by task.** It is exactly as CPU-global as `gs:0x8` was.
  The 4.5 bug was never about EL transitions — it was about *preemption*. Leave the user SP
  live in `SP_EL0` across a syscall and: task A takes `svc`; timer IRQ; `schedule()` to
  task B, also mid-syscall; B's exit writes `msr SP_EL0, <B's user SP>` and `eret`s; A is
  rescheduled, reaches its exit tail, and `eret`s onto **B's user stack**. Byte-for-byte
  the same bug, one register substituted for one memory slot.
  **The invariant:** `SP_EL0` is per-task context, saved into the task's exception frame on
  entry and restored from it with interrupts masked immediately before `eret`, never read
  back live after any window where preemption could occur. The tree already reasons this
  way about neighbouring registers — `exceptions.rs:204` says of `ELR_EL1`/`SPSR_EL1` that
  they are *"single system registers, not per-task storage."* The identical logic applies
  to `SP_EL0`, `ESR_EL1` and `FAR_EL1`.
- **No kernel state may live in a GPR across the boundary — the general form of the two
  bullets above.** 8.spike found that the exception exit stub restores *all* of `x0`-`x30`
  from the frame, and on a lower-EL exception that frame holds **EL0's** values. So any
  path that arrives back at EL1 through `eret` does so with userspace's registers in every
  GPR, callee-saved included; `clobber_abi("C")` cannot express it (it covers only
  caller-saved), and the spike's entry helper had to be hand-written `naked` as a result.
  Kernel-side syscall context belongs in the task structure or the frame, never in a
  register the exit path will overwrite.
- **`TPIDR_EL0`** — the same fix applied to a second register. `TPIDR_EL1` was already
  structurally fixed in 7.3 (rewritten on every switch); `TPIDR_EL0` needs the same, and
  the current context switch (`context.rs`) saves x19-x30 only, 96 bytes, with neither
  register in it.
- **Exception-return atomicity, and it is a *stronger* requirement than x86's.** v1 said
  the `sysretq` non-canonical-RCX hazard "gets deleted, not ported." **False.** The narrow
  point about a bad `ELR` faulting in EL0 is fine, but two hazards reach EL1 through a
  corrupted `SPSR_EL1` — the register the tree already calls CPU-global:
  **(a) privilege escalation.** `M[3:0]` = `0b0000` is EL0t, `0b0100` is EL1t.
  `IllegalExceptionReturn` rejects only returns to a *higher* EL, so EL1→EL1 is **legal**.
  **One bit** makes `eret` return to EL1 at whatever `ELR_EL1` holds. On x86, `sysretq`
  forces ring 3 by construction; on aarch64 the target EL is a **data field in a
  clobberable system register**. `eret` is *more* dangerous here, not less.
  **(b) a user-reachable node halt.** `M = 0b0001` is Reserved; `SetPSTATEFromPSR` takes
  the `illegal_psr_state` branch, setting `PSTATE.IL = 1` and **skipping** the assignment
  of `PSTATE.EL`/`PSTATE.SP`. The PE stays at **EL1 on `SP_EL1`**, and the next fetch
  raises Illegal Execution State from EL1 to EL1 — the `0x200` group, which ThemeliOS
  treats as fatal. That is the exact shape `syscall.rs:468` exists to prevent on x86.
  **Requirement:** construct `SPSR_EL1` from a constant for the EL0 drop, **validate
  `M == 0b0000` immediately before `eret`**, and restore `SPSR_EL1`/`ELR_EL1`/`SP_EL0`
  under masked interrupts.
- **SError in the exit window.** `exceptions.rs:491` clears `DAIF.A` at boot and 7.3 made
  every task inherit unmasked SError deliberately. Today that is safe because an SError at
  EL1 is fatal, so clobbered `ELR`/`SPSR` never matter. Once this sub-phase makes the
  lower-EL sync path *resumable*, an SError between restoring the three registers and the
  `eret` clobbers all three. Either mask the full set (`msr DAIFSet, #0xf`) across the exit
  tail, or state explicitly that SError-at-EL1 stays fatal by design so the clobber is
  unreachable. Decide it here, with the other three.

**Retires (3):** `test_shared_memory`, `test_syscall`, `test_path_resolve`.
**`test_syscall` is the second test that cannot be retired by porting**, and v1 did not
notice. Its body (`arch/x86_64/syscall.rs:1406-1446`, called from `test_runner.rs:770`) is
entirely x86 MSR verification — `EFER.SCE`, `STAR[47:32]`, `STAR[63:48]`, `LSTAR`,
`FMASK & RFLAGS_IF` — then an in-kernel `syscall_dispatch`. **It never enters ring 3.**
There is no aarch64 counterpart to any of it. Retiring it means writing a *different test
under the same name* (`VBAR_EL1` installed, `ESR_EL1.EC == 0x15` decoded, dispatch on an
aarch64 `SyscallFrame`), which needs its own mutation entry per decision 10.
`test_path_resolve` (`test_runner.rs:3860-3883`) is pure string logic over
`linux::fs::resolve_path` with a 10-case table — no ring-3, no ELF, no storage. It is *not*
a one-line `#[cfg]` split, though: `linux/fs.rs:13` unconditionally imports
`arch::x86_64::syscall::{copy_from_user, copy_to_user, user_range_ok, SyscallFrame}`, so
either `resolve_path` lifts out of that file or the facade lands first — and this sub-phase
lands the facade, which is why the test belongs here. Since it is a *container-escape*
test, having it green from the first EL0 sub-phase has real value.
**Acceptance — v1's was impossible to perform.** v1 said "corrupt the ASID and show the
test fails", but `test_shared_memory` never loads `TTBR0_EL1`, so no ASID is on that path
and the mutation cannot fail. Instead: **install the user space in `TTBR0_EL1`; write a
sentinel through user VA `A`; read it back through user VA `B` (same frame, different VA)
and through the HHDM — three views, one frame, all agreeing. Then install a second space
with a different frame at VA `A` and prove the read changes.** Falsifiability: (i) omit the
`TLBI ASIDE1IS` on switch **while reusing the previous ASID** — omitting the TLBI alone is
architecturally harmless when the two spaces have *distinct* ASIDs (decision 5 pins nonzero
per-space ASIDs, so the new ASID simply misses and the walker runs, and the test passes);
(ii) force an ASID rollover so a recycled ASID is reused without invalidation and show the
second read returns the stale frame. Only ASID *reuse* exercises the invalidation, which is
the whole point of tagging. Per 8.spike(g), if PAN blocks EL1 from touching
EL0 pages, this runs from EL0.
Plus: an EL0 blob performing `SYS_DEBUG_PRINT` and `SYS_EXIT`; and a **soak with a
predicate** — v1 said "≥1000 syscalls under preemption is clean", which 1000 syscalls with
interrupts accidentally masked throughout would satisfy, the exact opposite of the point.
Instead: **N syscalls each returning a value derived from its arguments, every return
asserted; the tick count must advance by ≥K across the soak; per-task residency must be
non-degenerate** — proving preemption actually happened. Name which assertion goes red for
each injected fault.
**Riskiest unknown:** the exception-return race class. The x86 versions of these were
2-in-10 flakes that grew from rare to majority-of-runs as the suite added tasks. A soak with
a real predicate is mandatory.

#### 8.5 — `libthemelios`, six hand-written `_start`s, and the server toolchain

**v1 scoped this as "one file plus a linker script plus xtask plumbing." It is seven files
and 53 syscall sites.** Deliver: aarch64 counterparts for the 25 `asm!` blocks in
`servers/libthemelios/src/lib.rs` (`svc #0`, `x8`/`x0`-`x5`); **aarch64 rewrites of the six
`global_asm!` `_start` routines** in `elf-smoke`, `linux-smoke`, `fs-smoke`,
`threads-smoke`, `isolation-smoke`, `confine-smoke` (28 more sites), including their
argc/argv stack-ABI contracts, fixed result-page addresses and kernel-side result-code
mappings; a `.cargo/config.toml` entry for the servers' aarch64 target (hardfloat, per
decision 8); `xtask` target parameterization — noting v1's line references were wrong:
`x86_64-unknown-none` appears at `main.rs:235,247` (in `build_servers`), `:288,298` (in
`build_detached_elf`), and `:1759` (in `cmd_docs`, unrelated to servers).

**And the thing that will silently produce a broken kernel if missed:** `build_servers`
stages to `target/servers/*.bin` and `build_detached_elf` to `target/servers/*.elf` —
**not arch-qualified** — and `kernel/src/process/embedded.rs:18-73` does **14 unconditional
`include_bytes!`** against those fixed paths. Parameterize the target without partitioning
the staging directory and an arm64 kernel built after an amd64 build embeds **x86 blobs**,
failing as an undefined-instruction abort at EL0, arbitrarily far from the cause. Deliver
per-arch staging dirs, `#[cfg]`'d `include_bytes!`, **and a build-time assertion that the
staged blob's ELF machine matches the kernel's target.**
Also: `cmd_build` calls `build_servers` unconditionally even for `--arch aarch64`
(`main.rs:1394-1403`), and `cmd_test --arch aarch64` never builds servers at all
(`the early return is at `:1581-1584`, before the `build_servers` call at `:1589`). Both need restructuring.

**Retires (4):** `test_process`, `test_userspace_init`, `test_server_spawn`,
`test_registry_pull`. v1 put `test_registry_pull` in the container sub-phase; it belongs
here. `test_runner.rs:4540-4589` uses `crate::oci::{registry, sha256}` (`mod oci` is
already un-gated), an in-process `MockConn`, and `process::embedded::LINUX_SMOKE` (`:4548`)
purely as **tar payload bytes, never executed**. Its only blocker is `mod process`/`embedded`
existing on aarch64 — no container runtime, no storage, no network, no management ABI.
**Acceptance:** `echo-server` runs at EL0 on aarch64 and completes an IPC round trip; the
four tests pass; **amd64 server binaries byte-identical to before** — and the `.bin` hashes
are **committed and checked in CI**, not diffed once by hand. (This was v1's strongest
acceptance line and it was squandered as a manual check.)
**Riskiest unknown:** the flat-binary link — but aimed correctly. `servers/linker.ld`
contains **no `OUTPUT_FORMAT`, no `OUTPUT_ARCH`, nothing arch-specific**: just
`ENTRY(_start)`, `. = 0x200000`, four section placements and a `/DISCARD/`. It is very
likely arch-neutral as-is, so try it before writing a sibling. The real hazard is
`--oformat=binary` + aarch64 relocations + `.rodata`/GOT placement under
`-Crelocation-model=static`, which the script does not control. Budget link-map reading for
the relocation behavior.

**Resolved in 8.5c, and the hedge was right.** All seven flat servers linked for aarch64
with no change to the script and no change to their crates — `libthemelios`' wrappers from
8.5b were sufficient. A review verified by link map that `_start` sits at `0x200000` on both
architectures, that every image has **zero relocations**, and that the GOT concern runs the
*opposite* way from the one budgeted for: **x86_64** emits a `.got` orphan (landing inside
the image, below `__bss_start`, which is why amd64 has always worked) and aarch64 emits
none. The link-map budget was not needed.

**Closed in 8.5d. Acceptance met: `echo-server` runs at EL0 and completes an IPC round
trip**, as a suite entry (`test_server_spawn`) rather than a one-off, and all four listed
skips are retired. amd64 stayed byte-identical throughout — `verify-servers` reports 13/13
against `servers-amd64.sha256` and 8/8 against `servers-arm64.sha256`, unchanged, because
8.5d touched only the kernel side.

Three notes for whoever reads this next:

  * **The plan's "`#[cfg]`'d `include_bytes!`" is a `#[cfg]`'d *macro*, not a `#[cfg]`'d
    call.** `concat!` operates on literals, so a `const SERVER_ARCH: &str` spliced into the
    path fails with "expected a literal" at every call site. Two `#[cfg]`'d `macro_rules!`
    arms wrapping `include_bytes!(concat!(…))` keep the choice in one place. The
    build-time `e_machine` assertion the plan asked for is live on aarch64 through
    `ELF_SMOKE`, the one ELF an arm64 kernel carries; mutating the macro's aarch64 arm to
    point at `amd64` fails the kernel build with `assertion failed: elf_machine(ELF_SMOKE)
    == EXPECTED_E_MACHINE`.
  * **The `.cargo/config.toml` entry for the servers' aarch64 target was deliberately not
    added.** The servers are a separate workspace built by `xtask` with its own
    `RUSTFLAGS`; a config entry would let a bare `cargo build` in `servers/` pick up the
    *kernel's* linker script and produce a plausible, wrong artifact. The single build path
    is the property worth keeping.
  * **What the plan did not anticipate: the scheduler's two different ways of finding a
    task's address space.** x86 resolves `process_id` → `process_pml4`; aarch64 reads
    `Task::ttbr0_root`, because 8.4d needed per-task EL0 spaces before `mod process`
    existed here. `spawn_in_process` therefore copies root+ASID into the task, outside the
    scheduler lock — `PROCESS_TABLE` under `SCHEDULER` would invert the order
    `create_process` → `spawn_server` → `spawn_in_process` already sets. Neither the
    unification nor the lock order is hard; not noticing it is, and the symptom is an
    instruction abort at the user entry address with nothing naming the cause.

---

### Tier 3 — un-gate the arch-neutral stack

#### 8.6 — Storage on aarch64

Un-gate `mod fs`. Deliver: `squashfs-server`, `overlay-server`, `ext2-server` at EL0; the
VFS capability path; the shell's `ls`/`cat`/`mount`/`stat`/`write`/`mkdir`.

**And the xtask/CI work v1 asserted was already done.** v1 said xtask "already produces the
SquashFS + ext2 images for the aarch64 boot — the images are arch-neutral data." The
*content* is arch-neutral; **the plumbing does not exist.** `ensure_images` is called at
`main.rs:1528` and `:1661` only, both inside amd64-only paths; `run_aarch64` (`:869-890`)
and `cmd_test_aarch64` (`:381-484`) call neither it nor `ensure_scratch_disk` nor any disk
`-drive`. `qemu_aarch64_base` (`:933-941`) attaches two `pflash` drives and one ESP.
Also: **the arm64 CI job installs `qemu-system-arm qemu-efi-aarch64 xorriso`
(`build.yml:101-104`) but not `squashfs-tools e2fsprogs`** (which the amd64 job does,
`:48-51`) — the moment `ensure_images` runs on the aarch64 path, the job dies on a missing
binary.
Note also that the ESP is already on the virtio-mmio bus (`if=virtio` binds to mmio on
`virt`, `main.rs:938`), so one slot of the window 8.3 enumerates is already the boot FAT
image before any test disk is added. **It is the *highest* slot, not slot 0** — the ESP is
the first (and currently only) virtio drive on the aarch64 command line, and per the
reversal quoted in the grounding section, the first `-device`/`-drive` lands on the
highest-addressed transport: `0x0a00_0000 + 31 * 0x200 = 0x0a003e00`, **slot 31**. This
matters twice over: discovery must survive it, and the amd64 path's documented "order fixes
PCI slot assignment" idiom (`:1523-1530`) has no mmio equivalent — on `virt` the ordering
runs the other way, so a disk-ordering assumption ported from the amd64 path is inverted.

**Retires (6):** `test_squashfs_server`, `test_overlay_server`, `test_ext2_read`,
`test_ext2_write`, `test_vfs_capability`, `test_fs_syscalls`.
**Acceptance:** the six pass; **`ls /` and `cat` driven from `cmd_test` over the serial
path with asserted output** — v1 said the shell commands "work interactively," which is
precisely the shape of claim invariant 6 forbids, since nothing checks it.
**Riskiest unknown:** the memory-ordering half. 8.3 got the attributes right; the barrier
discipline is only *exercised* here, under load, and TCG will not expose a missing one.

---

**OUTCOME — 8.6 COMPLETE.** All six retired; **35 running / 20 skipped** on aarch64, which
is exactly what the ratchet table predicted. amd64 stays 55/55, 0 skipped. Acceptance met
by a new command, `cargo xtask arm64-fs-smoke`, which drives seven shell commands over the
serial console with asserted output — the plan asked for this against `cmd_test`, and a
dedicated smoke was used instead because `cmd_test` runs the `feature = "test"` build,
which never starts a shell at all.

Where the plan was right, wrong, and silent:

* **Right about the xtask plumbing**, in full detail: no `ensure_images`, no
  `ensure_scratch_disk`, no disk `-drive` on either aarch64 path, and the arm64 CI job
  missing `squashfs-tools e2fsprogs`. All as described.
* **Wrong about the size of the kernel work.** `mod fs` un-gated with **zero code changes**
  and five of the six tests passed immediately. The plan budgeted a port; the dependency
  was `mod process` and ring 3, delivered in 8.5d.
* **The riskiest unknown did not materialise, and this is not evidence that it was not a
  risk.** No ordering defect appeared. The plan said TCG would not expose a missing
  barrier, so a clean run here is *consistent with* a latent bug and does not refute one.
  Recorded as unresolved rather than closed; the hardware phase is where it gets tested.
* **Silent on the two things that actually took the work**, both found by running it:
  1. The FS **syscalls** were `ENOSYS` on aarch64. `dispatch_fs_syscall` is now
     arch-neutral in `fs::syscall`.
  2. The **user-copy chokepoint** differed in its *security guarantee* between
     architectures — x86 walked the page tables, aarch64 bounds-checked only. Porting the
     dispatcher onto the weaker one would have given ring 3 a one-syscall node halt.
     Merged into `arch::uaccess`. This is the item to carry into 8.9/8.10, because every
     Linux path syscall uses it: both arches now have the *check* and neither has the
     *fixup*, so a faulting user copy is still fatal on aarch64.
* **Also silent on the acceptance gap that mattered most.** The aarch64 boot path never
  called `fs::boot_storage()`, so the six shell commands this sub-phase un-gated were inert
  while the suite read 35/35 — the storage tests all call the servers from kernel code
  inside the harness and touch neither the mount registry nor the shell. Invariant 6 earned
  its keep here: the suite was green, the feature did not work, and only the asserted-output
  requirement caught it.

**For 8.7, from this sub-phase:** `test_ext2_write` mutates the ext2 image and does not
clean up, so any new QEMU path attaching it must delete and regenerate it per run as the
amd64 test path has since Phase 3 — it passed on the first arm64 run and failed on the
second from the same binary. And when retiring a skip, **correct the reasons of the ones
left behind**: eighteen were asserting dependencies satisfied sub-phases earlier, eight of
them blaming "VirtIO-PCI" for a TCP/IP stack on an architecture that has had virtio-mmio
since 8.3.

#### 8.7 — Networking on aarch64

Un-gate the rest of `mod net` — 8.3 already took `net::device` and `net::net_service`, so
what lands here is **`net::socket`** (`net/mod.rs:46`), the submodule that needs
`crate::process`. Deliver: `net-server` at EL0 (smoltcp is already portable —
`servers/smoltcp-gate` has compile-gated it since **Phase 4.7**, `ab26daf` — not 7.0c, which
only fixed it for softfloat); the socket syscalls; DHCP; the
shell's `ping`/`ifconfig`/`sockets`/`udpsend`/`tcpconnect`; the `virtio-net-device` and
`hostfwd` plumbing on the aarch64 QEMU path plus the host-side peer thread the amd64 path
has (`main.rs:1659-1672`).

**Retires (7):** `test_net_server_stack`, `test_net_icmp_echo`, `test_dhcp`,
`test_socket_capability`, `test_socket_list`, `test_udp_echo`, `test_tcp_client`.
**Acceptance:** the seven pass; an aarch64 guest answers a host `ping` and completes a TCP
round trip.
**Riskiest unknown:** the RX-recycling issue already documented as a Phase 6 deferral. It is
a latent *amd64* defect, and a second architecture exercising the path is a plausible way to
finally surface it. That would be a good outcome; budget for it landing here.

---

**OUTCOME — 8.7 COMPLETE.** All seven retired; **42 running / 13 skipped**, exactly as the
ratchet projected. amd64 stays 55/55, 0 skipped.

* **Right about the blocker**: `net::socket` was the only `#[cfg]`'d part left, and it
  un-gated with zero code changes, as did `boot_net`'s body.
* **The riskiest unknown did not materialise.** No RX-recycling defect surfaced. As with
  8.6's memory-ordering unknown, that is recorded as *unresolved rather than cleared* —
  the shell smoke opens one connection and the suite's tests are sequential, so nothing
  here exercised the multi-connection path the Phase 6 deferral describes.
* **Wrong about the host peer.** This Deliver list asks for "the host-side peer thread the
  amd64 path has". That thread serves `test_api_server`, which is 8.10 work, and
  `test_tcp_client` needs no host cooperation. A host peer *was* written, but for the
  shell smoke's TCP step and for a different reason — see below.
* **Wrong about the acceptance, in two ways.** "An aarch64 guest answers a host `ping`" is
  not available on either architecture: slirp has no host→guest ICMP route, and the amd64
  path does not do it either. The ping is outbound. And the obvious TCP peer — slirp's DNS
  at 10.0.2.3:53, which `test_tcp_client` uses — **speaks UDP only and answers a SYN with a
  RST**. The suite's test tolerates that (established *or* refused), which is fine for a
  plumbing check and cannot demonstrate a round trip, so the smoke dials a host listener
  through slirp's gateway and asserts bytes coming back.
* **Silent on the thing that would have shipped broken**, and this is the second
  consecutive sub-phase for it: the aarch64 interactive boot path was not calling
  `net::boot_net()`, exactly as 8.6 was not calling `fs::boot_storage()`. Five shell
  commands would have been inert with the suite at 42/42. Fixed structurally rather than
  per-instance — the bring-up sequence is now one arch-neutral `boot_userspace()` both
  paths call, so **8.10 should expect to edit that function rather than two boot paths**,
  and gets the api-server spawn on aarch64 by deleting one `cfg` inside it.

**For 8.8/8.9/8.10, from this sub-phase:**

1. **`arg_native5` does not exist yet, and `SYS_MGMT` needs it.** It passes an out-pointer
   in native slot 5, which is `r8` on x86 while the frame's `arg5()` is `r9`. 8.7 added
   only `arg_native4` (for `SYS_SENDTO`) deliberately, because an accessor no test can
   distinguish from `arg5` on either architecture is the inert-accessor mistake this plan
   has already caught six instances of. 8.10 adds it *with* `SYS_MGMT` to exercise it.
2. **`ENOSYS_PROBE_NR` names `SYS_MGMT`, the last number in the `ENOSYS` arm.** 8.10
   deletes the probe and `el0_ipc`'s `nr_unimpl` fold rather than re-pointing it: there
   will be no unimplemented native number left, and pointing it at an implemented one
   turns a real check into a tautology.
3. **The arm64 suite now needs ~340 s under TCG** (budget 600 s). Each net test spawns a
   fresh ring-3 net server — smoltcp plus an 8 MiB heap, mapped a page at a time with TLB
   maintenance — and one such spawn is silent for ~20 s. Sub-phases that add more ring-3
   servers should expect to move that budget again, and to check the harness's
   quiet-threshold (60 s) still clears the slowest single operation.
4. **A corruption window during concurrent ring-3 spawns is open and uninvestigated.**
   Filesystem commands typed *while* `boot_net` was spawning its server returned wrong
   results intermittently and silently — `cat` printing nothing, `stat` reporting 0 bytes,
   no error from either. Gating the smoke on the end of bring-up makes it reproducibly
   clean, so nothing depends on this, and my first diagnosis of it (that `boot_net`
   permanently broke the FS read path) was wrong. It is still a real window and worth a
   look before anything starts spawning servers on demand at runtime.

---

### Tier 4 — Linux personality and containers

#### 8.8 — Arch-neutral Linux dispatcher

Amd64-only, **zero intended behavior change**, landing alone per invariant 8. Deliver: the
the 76 `frame.r{ax,di,si,dx,10,8}` references across `linux/` (77 with `frame.rcx`)
renamed to `arg0..arg5`/`ret`;
**both** syscall tables extracted — the 22 named constants in `linux/syscall.rs:32-61` and
the **12 bare numeric literals in `linux/fs.rs:126-141`** that v1 did not know existed;
`linux/elf.rs`'s machine check parameterized.

**Retires (0).**
**Acceptance:** amd64 suite green; the extracted x86_64 table is provably identical to the
constants it replaced (diff the list); `linux/` contains zero `r`-prefixed register names.
**Riskiest unknown:** the `fs.rs` table's magic numbers. A missed arm falls through to
`_ => return None` rather than failing loudly, so extraction must be mechanical and
reviewed against the trailing comments, not retyped.

---

**OUTCOME — 8.8 COMPLETE.** Retires nothing, as designed. amd64 55/55, 0 skipped; aarch64
unchanged at 42/55.

* **Right about the riskiest unknown, and the mitigation it prescribed was the right one.**
  The `fs.rs` literals were the dangerous half for exactly the stated reason. Extraction was
  mechanical (generated from the old definitions, never retyped) and then cross-checked
  against an independently written copy of `syscall_64.tbl` — 38/38, both directions. The
  external check matters: diffing an extraction against its own source proves only
  consistent copying.
* **Mutation-tested** rather than trusted: `SYS_WRITE = 999` fails the suite with
  `test_container_logs: container stdout was not captured`, which is the silent-misroute
  failure this entry predicted, observed.
* **Badly wrong about the size.** The headline item — 76 register references renamed — was
  **already done** by 8.4c's `arch::syscall` facade, three sub-phases early and not as a
  listed deliverable. Roughly a third of what this entry describes remained. Two lessons:
  a sub-phase that delivers something another sub-phase had planned should strike it from
  the later entry, and an estimate written before the intervening work is not evidence.
* **Silent on the one thing that would have broken invariant 8.** `linux/thread.rs` called
  `arch::x86_64::cpu::swapgs` directly, from two no-return paths. Un-gating `mod linux`
  without first abstracting that would have forced 8.9 — an aarch64-only sub-phase — to
  modify amd64 code. It is now `arch::syscall::unwind_entry_state()`, with the aarch64 side
  an explained no-op (`TPIDR_EL1` is rewritten every context switch, so nothing needs
  undoing).
* The counts in this entry were close but not exact: 27 named constants (as written), **12**
  `fs.rs` literals (as written), **38** after merging — `close` appeared in both lists.

**For 8.9, recorded in `linux/nr.rs` so it is read where the work happens:** assert the two
tables differ (nothing catches a copied file, and the failure is silent); and
`SYS_ARCH_PRCTL` has no aarch64 counterpart, so its `syscall.rs` arm will not compile
against the generic table and needs a `cfg` or a sentinel that cannot collide with a real
number.

#### 8.9 — The aarch64 Linux table

Deliver: the `asm-generic/unistd.h` numbers (verified list in grounding); **the full `*at`
migration** — no `open`/`select`/`poll`/`pipe`/`dup2`/`rename`/`link`/`unlink`/`mkdir`/
`readlink`/`chmod`/`access`/`getdents`/`epoll_create`/`epoll_wait`, only the `*at`/`*2`/`*1`
forms, and **every one is a path-clamping entry point**, so enumerate them rather than
discovering them one `ENOSYS` at a time; `arch_prctl` has no analog and TLS is set directly
via `TPIDR_EL0` (8.4 plumbed it); `EM_AARCH64` (0xB7) accepted, checked against the build
target; the `clone` argument order per `CLONE_BACKWARDS`.

**Plus the five `_start` routines 8.5c deferred here.** `linux-smoke`, `fs-smoke`,
`threads-smoke`, `isolation-smoke` and `confine-smoke` still have x86-only `global_asm!`
entry points issuing `arch_prctl`, `brk`, `mmap`, `write` and `exit_group` by their
**x86_64** Linux numbers. 8.5 was scoped to rewrite all six; only `elf-smoke` was, because
it speaks the native ABI. The other five target a table that does not exist until this
sub-phase, so writing them in 8.5 would have been assembly that could not execute and that
8.9 would rewrite once the `asm-generic` numbers were settled. They are listed in
`xtask`'s `SERVER_ELFS_ARM64` (currently `["elf-smoke"]`), guarded by a unit test that fails
if one is added early; un-gating them is a line of that list plus their `_start` routines.
Note `arch_prctl` has no analog, so `linux-smoke`'s aarch64 `_start` sets TLS via
`TPIDR_EL0` directly — which is the same asymmetry the result-mapping note below describes.

**Retires (4):** `test_elf_exec`, `test_linux_exec`, `test_linux_fs`, `test_linux_threads`.
Note `test_linux_exec`'s result mapping (`test_runner.rs:3850`) asserts
`"linux-smoke: arch_prctl(SET_FS)/TLS check failed"` — a check with **no aarch64 analog**.
The aarch64 `linux-smoke` needs a different assertion set and the kernel-side mapping must
change with it.
**Acceptance:** the aarch64 `linux-smoke`/`fs-smoke`/`threads-smoke` binaries run to
completion; the four tests pass; the amd64 table is provably unchanged.
Falsifiability for `clone`: **assert the child TID landed at the address the caller passed
as `child_tid`** — not merely that a thread started. With the arguments swapped and
`CLONE_CHILD_SETTID` set (musl and glibc both set it), the kernel writes a TID through
whatever was passed as `tls`: an attacker-influenced kernel store into user memory. The test
must fail on the swap, and a test that only checks "a thread ran" will not.
**Riskiest unknown:** the `clone` order, precisely because the mechanism is invisible in
every header the implementation will consult — it is a Kconfig symbol, not a number.

##### 8.9 — OUTCOME: COMPLETE. 4 retired, **42 → 46 of 55**; amd64 stays 55/55.

The numbers were generated, not typed: `include/uapi/asm-generic/unistd.h` was fetched from
upstream and every name in `nr/x86_64.rs` resolved out of it mechanically, including the
`__NR3264_*` indirection `mmap`, `fstat` and `lseek` reach their values through. **36 of 38
resolved; the two that did not are `open` and `arch_prctl`.** All 14 values this plan's
grounding section had verified by hand agreed with the header, and they are pinned as
build-time assertions rather than recorded as having once been checked.

**The `*at` enumeration the Deliver list asked for is done, and the answer is smaller than
the list feared.** Enumerating `linux/fs.rs`'s path-taking entry points rather than
discovering them one `ENOSYS` at a time: `open`, `openat`, `newfstatat`, `readlinkat`,
`chdir`, `getcwd`. Every one but `open` exists in the generic table. The others the list
names — `unlink`, `mkdir`, `readlink`, `chmod`, `access`, `rename`, `link`, `select`,
`poll`, `pipe`, `dup2`, `getdents`, `epoll_*` — are **not implemented on either
architecture**, so there was nothing to migrate, only one arm to `cfg`. A `cfg` rather than
a sentinel: a sentinel that cannot collide with a real number still leaves the arm
*reachable*.

**Four things the plan did not have, each of which was load-bearing:**

  * **`mod linux` compiled for aarch64 for all of 8.8 with the x86 ring-3 entry still in
    it.** `linux::elf_trampoline` is private and was reached only from the four skipped
    tests, so on aarch64 it was dead — never codegen'd, its `iretq` never handed to the
    assembler. The build was green and the function was wrong. The only trace was
    `warning: function 'elf_trampoline' is never used` on one architecture and not the
    other. Worth generalising: on this port, a function dead on one arch and live on the
    other is a port not yet attempted, not one that succeeded.
  * **Nothing routed aarch64's `svc` into the Linux dispatcher.** `arch::aarch64::syscall::
    dispatch` had no personality branch, so `mod linux` was compiled and unreachable. It
    has to come *before* `dispatch_native`, because the two ABIs' numbers collide and the
    process's personality — never the number — chooses the table. Same shape as the x86
    dispatcher since 5.1.
  * **The Linux dispatcher's interrupt discipline was x86's.** `SYS_FUTEX` and
    `SYS_SCHED_YIELD` unmasked with a bare `irq::enable()` and never re-masked — fine on
    x86, where `sysretq` restores `IF` from the saved `RFLAGS`; fatal here, where the SVC
    vector arrives with `DAIF.I` set and `exceptions.rs` asserts it is still set at `eret`.
    7.2's assertion caught it on the first run and named the invariant, which is that
    assertion earning its keep three phases after it was written. Fixed with the same
    `blocking()` helper `dispatch_native` has had since 8.5b — **and the Linux filesystem
    arm needed it too**, which the panic did not reveal: those calls block on the ring-3 FS
    server and the native dispatcher's equivalent arm was already wrapped.
  * **`test_linux_threads` never exercised the futex join it is named for, and the join
    path had a lost-wakeup race.** The smoke's old timing meant the child always exited
    before the parent's first read of the join word, so the parent took the
    already-cleared branch and `sys_futex`'s blocking path had never run. Its comment
    asserted "on single-core this check + enqueue + block is non-preemptible, so no wakeup
    is lost" — false, because the dispatcher's `SYS_FUTEX` arm calls `irq::enable()` before
    it, exactly so the park can be preempted. The gate below forced the parent to park
    first, which turned the dormant race into a deterministic hang of the amd64 suite, and
    then into a fix (interrupts masked across re-check → enqueue → block).

**One claimed finding was wrong, and recording it is worth more than the four above.** I
read the context switch as restoring `TPIDR_EL0` without saving it and wrote that up as a
real ABI divergence — the register is RW at EL0, aarch64 has no `arch_prctl` because
userspace sets its own thread pointer with one `msr`, so an EL0 write should be lost at the
first preemption. The reasoning was coherent, Linux's `tls_thread_switch` really does save
it, and the apparent tell was the adjacent FPSIMD block claiming TPIDR used "the same
ordering … for the same reason" while FPSIMD saved *and* restored.

It is false. `arch::aarch64::exceptions`' stubs `mrs`/`msr` `TPIDR_EL0` on every exception
entry and exit, so the register rides in the **interrupted task's own frame** and returns on
`eret` whatever the scheduler did in between. `ExceptionFrame::tpidr_el0`'s docs state this
exactly — "this field and that restore cover *different* transitions and both are needed" —
and I edited the neighbouring file without reading them.

The save shipped briefly with a confident rationale and was **mutation-tested: deleting it
left the suite at 46/55 with `test_linux_exec` passing**, so it is removed. The payload's
`sched_yield` stays, documented as what it is — the frame path and the scheduler restore
interacting across a real reschedule, which the x86 payload never tests — rather than as
pinning a save. Two notes for 8.10: a mutation test that *fails to fail* is a result, not a
broken experiment, and the FPSIMD/TPIDR asymmetry that reads like a bug is correct design.

**The falsifiability requirement is met, and meeting it needed one thing the plan did not
anticipate.** `threads-smoke` now asserts that `CLONE_CHILD_SETTID` wrote the TID `clone`
returned, at the address passed as `child_tid` — fail code 3. But that assertion is
*racy on a correct kernel* unless the child is prevented from exiting first, since
`CLONE_CHILD_CLEARTID` would zero the same word. So the payload gained a **start gate**:
the child waits (bounded, by `sched_yield`, so a parent that already failed cannot hang the
suite) until the parent opens it, and the parent opens it only after reading the TID. Added
on **both** architectures, because `sys_clone` carries the position difference as a `#[cfg]`
and an assertion on one side leaves the other side's branch unchecked.

Worth noting against the plan's own framing: it was right that the join alone would not
catch the swap, and right about *why* in a way that is sharper than written. Under the swap
the join word is never written, so the parent's first read finds 0, concludes the child
already exited, and the verdict then depends on scheduling order. The failure mode is not
"the test passes" but "the test's answer is a coin flip", which is worse.

**Two of the six payloads are staged on aarch64 without having run.** `isolation-smoke` and
`confine-smoke` back `test_container_isolation` and `test_container_confinement`, both still
skipped here for 8.10, so they are built, embedded and hash-pinned but unexecuted — the
position `elf-smoke` held from 8.5c to 8.8, justified the same way and carrying the same
caveat: "it builds" is not "it works". 8.10 proves them. Recorded here so that sub-phase
does not read their silence as working, which is the same rule `elf_trampoline` taught.

Deferred, unchanged: there is still no exception table on either architecture, so a user
copy that faults is fatal, and the TOCTOU window between the `user_range_ok` walk and the
copy is open. 8.6 recorded both; 8.9 touched neither.

#### 8.10 — Containers, management API — **PARITY**

Un-gate `mod container`, `mod mgmt`, the `api-server` spawn. Deliver: the container runtime;
the registry client; the management ABI and its sentinel capability; `api-server` at EL0.
Container images must be **aarch64** images. **And the shell commands nothing else claims**
— `shell/mod.rs:77-110` gates 17 commands; 8.6 and 8.7 take eleven between them, leaving
`run`, `ps`, `logs`, `stop`, `procs`, `caps`, plus the arch-split `cmd_help` body
(`commands.rs:47/68`) to reconcile. **Without this, `SKIPPED.is_empty()` is true with six
commands still `#[cfg]`'d out, and the parity gate does not check parity.**

**Retires (7 — the last):** `test_container_run`, `test_container_isolation`,
`test_container_confinement`, `test_container_registry`, `test_container_logs`,
`test_management_capability`, `test_api_server`. (`test_api_server` is listed under the
network group but needs the management ABI *and* — its phase 3 is a live inbound smoke over
`hostfwd 127.0.0.1:15007 → guest:7` with a host-side peer, `test_runner.rs:5399-5463` —
8.7's xtask plumbing. Phases 1-2 are deterministic and in-process.)
**Acceptance — the parity gate:** `SKIPPED` is **empty** on aarch64; **55 running, 0
skipped on both architectures**; the six orphaned commands un-gated. **Not** "zero `#[cfg(target_arch)]` in `shell/mod.rs`":
that file has **20** such sites, and the three in `shell::init()` (`:179`, `:184`, `:199` —
per-arch UART RX-interrupt enable, interrupt-controller unmask, and the x86-only
`process::assign_task_to_kernel`) are legitimately architecture-specific. Removing those
needs an `arch::` facade no sub-phase schedules, so the criterion is **"the 17 command gates
at `:77-110` are gone; the 3 in `init()` remain and are named here as deliberate"** —
stating the exception now rather than silently weakening the gate later, which is the
loophole this sub-phase claims to close; a
container runs on an ARM node and `GET /containers/json` returns it. Update `CLAUDE.md`,
`docs/src/milestones.md`, `docs/src/aarch64.md` **after** running it.
**Loophole to close:** a skip can be retired by *weakening* the test — an early
`return Ok(())` or a `#[cfg]` branch inside the body. Mechanical guard: a CI lint over
`test_runner.rs` asserting no test named in a committed `PORTED_IN_PHASE8` list contains a
`#[cfg]` or an arch-conditional early return within its function body.

##### 8.10 — OUTCOME: COMPLETE. **PARITY.** 7 retired, **46 → 54 of 55, `SKIPPED` empty.**

```
amd64:   55 passed, 0 failed, 0 skipped, 0 arch-only, 55 total
aarch64: 54 passed, 0 failed, 0 skipped, 1 arch-only, 55 total
```

`mod container` and `mod mgmt` un-gated with **zero code changes**, the third time in four
sub-phases (`mod fs` 8.6, `net::socket` 8.7). So did `bring_up_ext2_mount`, the seven
tests, the four shell commands and the api-server spawn — that last exactly as 8.7
predicted when it extracted `boot_userspace`: one `cfg` deleted, no new code.

**`shell/mod.rs` went from 20 `#[cfg]` sites to 2, and the acceptance criterion's prose
exception was wrong.** It named three sites in `shell::init` as "legitimately
architecture-specific". One was not: the shell's `assign_task_to_kernel` call was gated on
"aarch64 has process *identity* but no process table to register with", which 8.5d
falsified — and the aarch64 boot path has called `assign_task_to_kernel(0)` and `(1)` ever
since, so the table was there and only the shell was missing from it. `procs` listed one
fewer task under PID 0 on aarch64 for five sub-phases. The two that remain genuinely are
per-arch. **This is the entry worth carrying forward from the whole plan:** a prose
exception is compiled against nothing, which is why 8.10's own exception is machine-checked
instead (see `ARCH_ONLY` below).

**The two reframings needed different answers, and the plan assumed they were one problem.**

* **`test_syscall` is genuinely portable** and now runs on both. The property is "the
  syscall entry mechanism is configured and its dispatcher behaves", which holds anywhere
  there are syscalls; only the registers differ. The aarch64 body checks `VBAR_EL1` against
  the installed vector table and its 2 KiB alignment (which the register silently requires),
  then drives `dispatch` with a synthetic frame: `SYS_NULL` → 0, an unimplemented number →
  `ENOSYS`. Its docs state which part of the x86 body it does *not* reproduce — the real
  ring-3 round trip — and where that coverage lives instead (`el0_ipc` and the EL0 soak,
  boot gates the CI smokes assert), rather than letting a green line imply equivalence.
* **`test_pci_scan` cannot be reframed honestly.** Its three assertions are that config
  space is readable, that a VirtIO-vendor device exists, and that one has a non-zero BAR.
  The first and third are facts *about PCI*. The two that would survive translation are
  already asserted on both architectures by `test_virtio_discovery` (the exact device
  multiset, through the discovery seam) and `test_virtio_transport` (open the transport,
  negotiate features, set up a virtqueue, set `DRIVER_OK` — strictly more than "a BAR is
  non-zero"). An aarch64 body for this name would assert what two other tests already
  assert, to make a list read empty: **the plan's own loophole in a different costume** —
  not an early `return Ok(())`, but a passing line carrying no information.

So `ARCH_ONLY` joins `SKIPPED` as a distinct category, counted in `run_tests`' opening
assertion (`TESTS + SKIPPED + ARCH_ONLY == SUITE_SIZE`) and reported as `[ARCH]`. A skip is
work outstanding; an arch-only entry is a decision with its reason. **Parity stays defined
as `SKIPPED` empty**, which it is.

**The loophole lint is implemented narrower than written, and mutation-tested.** Banning
`#[cfg]` in a ported test's body flags five tests, four of them honest — `test_interrupts`,
`test_page_tables`, `test_shared_memory` and `test_syscall` each assert a property both
arches have through mechanisms that differ, so the per-arch arms *are* the work; the fifth,
`test_audit`, matches inside a comment. A lint that flags correct code is one somebody
deletes, or one that pressures the next author to weaken a test to quiet it. It therefore
looks for the cheat's shape — an aarch64-gated arm whose body is `Ok(())`, `return Ok(())`
or `{}` — with comments stripped. Zero hits across all 55 bodies, committed while clean so
the first thing it reports is a regression. Injecting the cheat into `test_container_run`
fails it by name.

**Three defects the trackers had predicted, each confirmed by measurement:** `console_write`'s
aarch64 arm reaching serial with no capture buffer (8.9 said un-gating deletes the split;
the first run failed `test_container_logs` and nothing else), `SYS_MGMT` answering `ENOSYS`
as the last entry in the aarch64 dispatcher's explicit list, and the arm64 test path never
spawning the host-side TCP peer (8.7's Deliver list asked for it; CLAUDE.md said it moves
with `test_api_server`, and it did).

**Four things the plan did not have:**

* **The mgmt ABI had two unsynchronised copies of its nine verb selectors** — the kernel's
  and `libthemelios`', under a comment admitting "kept in sync by hand, like the other
  proto tables". They agreed, 9 for 9. Now single-sourced into `arch/syscall_abi.rs`. The
  hazard is not a wrong number but what one does: slot 0 selects the verb, so drift means
  the api-server asks for `list` and the kernel performs `create`, succeeding at the wrong
  thing. Both hash manifests matched unchanged afterwards, which is the evidence the move
  was value-preserving.
* **`arg_native5`**, added here with its first consumer, as `arg_native4`'s docs required.
  `libthemelios` passes `[op, cap, in_ptr, in_len, out_len, out_ptr]`, so the output
  *pointer* is native slot 5 and the *capacity* slot 4 — crossed against the Linux
  `arg4`/`arg5`. Confusing them hands `emit` the capacity as an address: a wild kernel write
  into ring 3, amd64-only, invisible to an arm64 run. 8.7's `SYS_SENDTO`-to-port-0 bug one
  register over.
* **The host peer's retry window was a hard-coded 85 s**, about half the amd64 suite's
  budget and fine for its only caller. The arm64 suite's budget is 1200 s and reaches
  `test_api_server` near the end of a ~600 s run, so the peer had long exited and the guest
  waited forever — a hang rather than a failure, because nothing in the guest distinguishes
  "the host has not connected yet" from "the host never will". The same mis-sizing 8.6 and
  8.7 made six times between them, so the deadline is now the caller's own suite budget,
  shared through one named constant.
* **The readiness gate broke silently when this sub-phase appended to `boot_userspace`.**
  8.7's gate keyed on the last line that function printed; 8.10 added the api-server spawn
  after it, so the gate went back to firing mid-spawn and 8.7's documented corruption
  returned — `cat /docs/readme.txt` failed in a run that had passed minutes before. Keying
  on a line that moves whenever a step is appended was the bug; `boot_userspace` now prints
  its own end-of-bring-up sentinel.

**`run` from the shell halts the machine, on both architectures, and has since Phase 5.**
The demo image's `/init` is `embedded::LINUX_SMOKE` (`container::demo_bundle`) — a test
payload that reports by writing to a page the kernel maps for it at `0x0600_0000`, with
`0x0600_0800` as its TLS base. The tests map a `SharedRegion` there first; the shell's `run`
does not, so `/init` faults at once (measured: `FAR_EL1 = 0x0600_0800`, translation fault,
from `ELR_EL1 = 0x0021_01a4` inside the payload's own `_start`). It is then fatal on
aarch64 under the 7.2 handler **and on amd64**, whose `idt.rs` treats every exception but
`#BP` as fatal *without testing whether the fault came from ring 3*. I guessed amd64 would
merely kill the task and checked instead of asserting it; it does not.

Two separable problems, neither 8.10's and both now measured: the demo image needs a
payload that is a program rather than a test fixture, and **neither architecture recovers
from a userspace fault by killing the process.** The second is the more serious and belongs
to whatever phase takes robustness. The container runtime itself is proven on ARM by
`test_container_run`.

**Not enforced in CI yet:** the lint is an `xtask` unit test, and CI runs no
`cargo test -p xtask`, so it and the three existing unit tests — including 8.9's guard
against the smoke-ELF lists diverging — have never run there. One workflow line fixes all
four.

---

### Tier 5 — real ARM server hardware — **NOT PLANNED**

Phase 8 stops at parity. The hardware work — platform discovery, GICv3 + ITS, PCIe ECAM +
MSI-X, SMP, a cloud NIC and NVMe, secure boot, measured boot — **is not planned here and
gets its own phase, written when parity lands.**

**Why it was cut rather than kept as a draft.** Five review passes went over this plan, and
the defects they found were not evenly spread. The near-term grounding held up to
line-level checking — the 53 syscall sites, the copy-loop/teardown analysis, the `SP_EL0`
and `SPSR_EL1.M` race classes, `force-legacy=true`, the softfloat impossibility, the six
no-EL0 tests, the polling virtio stack. The errors clustered almost entirely in this tier:
a false NitroTPM support claim offered *as a correction*, a GTDT field that does not exist,
`sbsa-ref`'s AHCI placed on PCIe when it sits on the system bus, an unverified Azure block
device propping up a headline conclusion. Rows 13, 18, 21 and 22 of the v2 corrections
table all come from here.

That is the expected shape — it is speculation about hardware nobody will touch for ten
sub-phases — but a plan gets read as though its parts are equally trustworthy. Shipping a
detailed schedule for work this uncertain invites someone to act on numbers that were never
checked. **A stub saying "not planned" is more accurate than a plan that is wrong.**

**What survived verification and should seed the real plan** rather than be rediscovered:

- **Target a conformance class, not a vendor.** SystemReady SR/SBBR — UEFI + ACPI static
  tables + GICv3 + PCIe + PSCI. Graviton, Ampere Altra/AmpereOne, Grace and the Azure/GCP
  Arm VMs are instances of it. Graviton is the *least* informative single target, being the
  textbook conformant case.
- **None of the three clouds runs virtio** — verified against vendor docs. AWS Graviton is
  ENA + NVMe; GCP Arm VMs are gVNIC + NVMe, with *"Virtio-Net and SCSI interfaces are not
  supported"*; Azure Cobalt is MANA falling back to NetVSC over VMBus. **So none of Phase
  8's virtio work runs on any of them** — the virtio tier is QEMU and bare-metal only, and
  the hardware phase therefore contains four device drivers, each comparable to Phase 3's
  entire storage bring-up. Azure's *block* device is the one item still unverified: Azure
  presents remote disks as NVMe **or** SCSI-over-VMBus depending on `DiskControllerType`.
- **The virtio drivers trust the device, and the hardware phase is where that stops being
  true.** `Virtqueue::poll_used` (`drivers/virtio/mod.rs`) returns the device's `id` and
  `len` **unvalidated**, and the asynchronous RX path in `drivers/virtio/net.rs::receive`
  feeds both into pointer arithmetic: `id` into `.add(id * RX_BUF_SIZE + …)` *and* into
  `write_desc(id, …)`, which is an **out-of-bounds write** past the descriptor table for
  any `id >= size`; `len` into a frame length clamped only against the caller's buffer,
  never against `RX_BUF_SIZE - VIRTIO_NET_HDR_LEN`, so an over-long `len` over-reads
  adjacent RX buffers into a delivered frame. `write_desc`'s own SAFETY comment states
  `index < size` as an *assumption*, not a check.

  Note the asymmetry, because it shows this is an oversight rather than a policy: the
  **synchronous** path already validates. `submit_and_wait` compares the returned id to the
  chain it submitted (`if id as u16 != head`) and poisons the queue on a mismatch. Only the
  async poll skips it.

  **Not a vulnerability today** — the only virtio devices ThemeliOS sees are emulated by
  the hypervisor, which a guest necessarily trusts. It becomes one the moment this phase
  introduces a device we do not trust: passthrough, SR-IOV, or a real NIC. Same bug class
  as **CVE-2026-99999** (Linux `skb_checksum_help`, CWE-20, CVSS 9.3), whose own text makes
  the argument for fixing it regardless: *"We really shouldn't allow such packets in, but
  as a defence in depth measure, let's also check."*

  **This item is wired to a build-time tripwire, not left to be remembered.**
  `virtio::DEVICE_IN_TCB` is `true` with a `const _: () = assert!(…)` beside it; setting it
  to `false` — which is what declaring a device untrusted means — fails the build with a
  message naming both fixes. Flip it *first*, then make the build pass.
- **`qemu-system-aarch64 -M sbsa-ref` is the cheap genericity test** — GICv3 + ITS, ACPI,
  TF-A + EDK2 firmware, a PCIe NIC, **no virtio-mmio at all**, RAM at `0x100_0000_0000`.
  Boot the same unmodified image there and on `-M virt`, have each print a `platform:` line
  (firmware source, GIC version, UART type, CPU count, PA bits, timer frequency), and assert
  the two lines **differ**. A kernel still using hard-coded constants prints identical lines
  on two different machines. Costs a firmware image, not hardware.
- **ECAM depends on the ITS, not the reverse.** PCIe devices are MSI-X, which on GICv3 means
  LPIs through the ITS, with DeviceIDs mapped via the ACPI **IORT**. Any plan scheduling
  ECAM enumeration before GICv3 has a sub-phase depending on its successor — v1 did.
- **GICv3 is not optional at scale.** QEMU `virt` silently selects it above 8 vCPUs
  (`GIC_NCPU` = 8), and Graviton instances are 16-64 vCPU.
- **The GICv3 registers a GICv2-shaped driver will miss:** `GICD_CTLR.ARE_NS` (affinity
  routing, before which the `ICC_*` interface routes nothing); `GICR_ISENABLER0` /
  `GICR_IGROUPR0` at the redistributor SGI frame — **PPI enable moved off `GICD_*`, and
  Phase 7.2's `CNTV` tick is PPI 27, so a v2-shaped driver silently loses the timer**; and
  `GICD_IROUTER<n>`. `ICC_SRE_EL1` must be written *and read back*.
- **"Static ACPI tables only, no AML" is sustainable** on SR-class servers, because reset
  and poweroff come from PSCI declared in FADT's ARM boot flags — the usual reason a
  static-only OS gets dragged into an interpreter. Tables needed: RSDP/XSDT, FADT, MADT,
  GTDT, MCFG, SPCR (which names the UART *type* — PL011 / 16550 / SBSA Generic are not one
  driver), IORT, PPTT, TPM2. GTDT carries **no** frequency field.
- **Two things Phase 8 pins that the hardware phase must un-pin by *verifying*, never
  writing:** `TCR_EL1.IPS` against `ID_AA64MMFR0_EL1.PARange` (7.1's standing rule is that
  `TCR_EL1` is adopted and verified, never rewritten, and IPS governs both regimes) and
  `ID_AA64MMFR0_EL1.TGran4`. Cache line size must come from `CTR_EL0`, **minimum across
  CPUs** — the real heterogeneous-core hazard for 8.6's maintenance loops.
- **TCG cannot answer the two questions that matter most.** It models no caches and is
  effectively sequentially consistent, so 8.3's memory-attribute choice and 8.6's virtqueue
  barriers can both be wrong while every test stays green. **A KVM run on a real ARM host is
  the gate** — and it is worth pulling in as soon as an ARM runner exists, rather than
  waiting for the hardware phase to discover it.
- **Boot chain is UEFI-only.** Limine on aarch64 requires it; that covers SR and, via
  U-Boot's UEFI implementation, most EBBR boards. Platforms booting only the raw Linux
  `Image` protocol (stock Raspberry Pi firmware, `booti`) need a separate entry path and are
  out of scope by name.
---

## The ratchet — `SKIPPED` accounting

The 39 entries, assigned. This table is the phase's progress bar and must sum to 39.

| Sub-phase | Retires | Running | Remaining |
|-----------|--------:|--------:|----------:|
| (today)   |       — |      16 |        39 |
| ✅ 8.1 discovery seam (amd64) | 0 | 16 | 39 |
| ✅ 8.2 transport trait (amd64) | 0 | 16 | 39 |
| ✅ **8.3 virtio-mmio** | **7** | **23** | **32** |
| ✅ 8.4 user AS + SVC + EL0 | **2** (projected 3) | **25** | **30** |
| ✅ **8.5 libthemelios + smokes** | **4** | **29** | **26** |
| ✅ **8.6 storage** | **6** (as projected) | **35** | **20** |
| ✅ **8.7 networking** | **7** (as projected) | **42** | **13** |
| ✅ 8.8 Linux dispatcher (amd64) | 0 (by design) | **42** | **13** |
| ✅ **8.9 aarch64 Linux table** | **4** (as projected) | **46** | **9** |
| ✅ **8.10 containers + mgmt** | **7** | **53** | **2** |
| ✅ reframed, not ported | **1 ported (`test_syscall`), 1 arch-only (`test_pci_scan`)** | **54 + 1** | **0** |

`7 + 2 + 4 + 6 + 7 + 4 + 7 + 2 = 39`. ✓

**Two corrections to this table, both of which it was hiding.**

8.4 retired **two**, not three: `test_shared_memory` and `test_path_resolve`. The third,
`test_syscall`, is one of the entries the plan already says cannot be retired by porting —
its body is entirely x86 MSR verification and retiring it means writing a *different test
under the same name*. Listing it under 8.4 double-counted it.

And the two entries that are retired by **reframing** rather than by porting —
`test_syscall` and `test_pci_scan` — now have their own row instead of being silently
folded into 8.10's count, which is what made that row read 8 while its own section reads
"Retires (7 — the last)". Neither belongs to a sub-phase; both need a decision and a new
body, and a row that says so is worth more than an arithmetic that happens to reach 55.

**8.3 retired 7, not the 8 projected.** The eighth was `test_pci_scan`, which this
sub-phase was supposed to retire "by reframing" — and did not. Reframing it is not a
porting task at all: the test cannot run on aarch64 (there is no port I/O), so retiring it
means deciding whether the parity denominator is the suite size or the suite minus tests
that are inherently single-architecture. That is a question about what parity *means*, and
answering it while adding a transport would have buried it. Moved out of 8.3 — and, as of
8.5d, out of 8.10's count too, into the table's own **"reframed, not ported"** row
alongside `test_syscall`. Both still have to be settled by the parity gate; what changed is
that they are no longer hidden inside a sub-phase's number, where "8.10 retires 8" read as
eight tests to port when two of them are decisions about what parity *means*. The rows
above are the measured results, not the projections.

**The suite grew from 54 to 55 in 8.1**, which added `test_virtio_discovery` — the
committed baseline asserting that the discovery seam returns the same devices in the same
order as the PCI walk it replaced. It is skipped on aarch64 until 8.3 gives the seam an
aarch64 provider, which is why 8.3 now retires 8 rather than 7. `SUITE_SIZE` exists to
catch *unintended* drift, not to forbid growth; both tables were updated together and the
assertion passed on both architectures.

**Three of the 39 cannot be retired by porting** and are retired by *reframing*, each with
the decision made in the sub-phase that owns it rather than discovered at the parity gate:

- **`test_pci_scan`** (8.3) — no port I/O on aarch64, ever. Becomes an arch-neutral
  transport-discovery test with per-arch bodies.
- **`test_syscall`** (8.4) — pure x86 MSR verification (`EFER`/`STAR`/`LSTAR`/`FMASK`),
  never enters ring 3. Becomes a different test under the same name.
- **`test_linux_exec`**'s TLS assertion (8.9) — asserted `arch_prctl(SET_FS)`, which has no
  aarch64 analog. **Settled in 8.9, and it did not need a different test.** The assertion
  the x86 payload made was about the *mechanism*; the property behind it — the thread
  pointer is established and survives scheduling — holds on both. So the aarch64 payload
  writes `TPIDR_EL0` directly (there is no syscall to call, the register being RW at EL0)
  and then earns "survives scheduling" explicitly with a `sched_yield` between the write
  and the read-back, which the x86 payload never did. Same fail code, same test name, and
  the kernel-side message now names neither mechanism. That `sched_yield` is what caught
  the context switch restoring `TPIDR_EL0` without saving it.

**The most consequential correction v1's ratchet needed:** v1 credited all 19 storage and
network skips to the post-EL0 sub-phases. **Six of them need no EL0 at all** —
`drivers::block_server` is an in-kernel `sched::spawn` task (`block_server.rs:120,138`),
and none of the six references `spawn_server`/`embedded::`. v1 therefore materially
overstated how much of the phase is gated on userspace, which was the load-bearing number
in its sequencing argument.

## Sequencing

```
8.spike --> 8.1 --> 8.2 --> 8.3 --> 8.4 --> 8.5 --+--> 8.6 --+
                                                  |          |
                                                  +--> 8.7 --+--> 8.9 --> 8.10   [PARITY]
```

Phase 8 ends at [PARITY]. Real ARM server hardware is a separate, **unplanned** phase — see
the Tier 5 stub for what review established about it and why it is not scheduled here.

**8.8** (arch-neutral Linux dispatcher — amd64-only, retires nothing) is not drawn: it may
land any time after 8.5 and must precede 8.9. Retirement counts are in the ratchet table
above rather than on the diagram, so there is only one place for them to drift.

8.6 and 8.7 are independent of each other after 8.5. 8.8 is an amd64-only refactor that can
land any time after 8.5 and is drawn here only because 8.9 needs it.

### Why the VirtIO tier goes first — the v1 order is reversed

v1 put EL0 first, arguing it "holds the biggest unknown and a dead end there reshapes the
rest." That argument is wrong in a specific way:

1. **The unknown is retired by `8.spike`.** That is what a spike is *for*. "Do the biggest
   unknown first" is discharged by a throwaway branch, not by sequencing five merged
   sub-phases ahead of everything else. v1 proved the spike, then reused the argument to
   order the tier.
2. **8.1-8.3 are the highest-blast-radius change in the phase and they refactor *working
   amd64 storage and networking*.** Landing them first means they land against a small
   aarch64 tree, with the amd64 suite as a clean bisect target, and with nobody
   simultaneously mid-EL0-debug. Landing them fifth means an amd64 storage regression
   arriving interleaved with four sub-phases of new EL0 code.
3. **v1's own escape hatch was unreachable where it sat.** v1's 8.4 said "if it is deep,
   split into 8.4a/8.4b" — but by then 8.0-8.3 would be merged on a schedule that assumed
   it wasn't. Discovering the entanglement is only cheap if you discover it first. (This
   review did the scouting, which is why the split is now three named sub-phases.)
4. **It moves the ratchet immediately:** 7 skips retired in the third merged sub-phase
   instead of 0 in the fifth. The plan's own definition of a sub-phase that has delivered
   is one that shrinks `SKIPPED`.
5. **The dead ends are asymmetric.** EL0 has one — true. 8.1-8.3 have none: the amd64 path
   already works and virtio-mmio is the simplest transport in existence. The risk there is
   *cost*, and cost discovered early is schedulable; cost discovered late is not.

What EL0-first genuinely bought: 8.5's flat-binary link risk and 8.4's `eret` race class are
the two items most likely to exceed budget, and they gate 24 of the 38 skips. That argues
for not deferring them *far* — which the order above respects, putting them immediately
after the transport work — but not for putting them ahead of a refactor that is independent
of them.

## Estimate

**Ten sub-phases plus a spike**, each comparable to 7.1-7.4, to reach parity.

v1 estimated "11-14 sub-phases" for parity *and* hardware together. That was low on both
halves: it did not know about the six hand-written x86 `_start` routines or the second
Linux syscall table, and it folded four device drivers, a signing chain and a TPM path into
a single hardware sub-phase. The honest position now is ten sub-phases for parity, which
has been checked, and **no estimate at all for hardware**, which has not — the review found
the error density concentrated exactly there, so a number would be false precision.

## Deferred (documented — out of Phase 8 scope)

- **All real-hardware work** — platform discovery, GICv3 + ITS, PCIe ECAM + MSI-X, SMP,
  cloud NICs, NVMe, secure boot, measured boot. Not deferred as individual items but as a
  whole unplanned phase; see the Tier 5 stub.
- **Non-UEFI boot** — the raw Linux `Image` protocol for stock Raspberry Pi firmware and
  `booti`. A separate entry path (`ARM\x64` header, MMU-off entry, DTB in `x0`) if ever
  wanted.
- **GICv2m MSI frames** — a GICv2 platform with PCIe would be unsupported.
- **32-bit EL0 (AArch32).** The `0x600` vector group stays fatal.
- **SMP, on either architecture.** Both stay UP through Phase 8; the multi-core lock audit
  belongs to the hardware phase.
- **Big-endian, 16 KiB/64 KiB granules, 52-bit VA (LPA2).** 4 KiB/48-bit is pinned — but
  *verified* at boot by the hardware phase, not assumed.
- **SVE/SME.** Not advertised in `HWCAP`; `CPACR_EL1.ZEN` left trapping.
- **GICv4** — adds direct injection of virtual interrupts for a hypervisor; v3-compatible
  for everything a non-hypervisor OS does.
- **The Phase 6 deferrals** (TLS/mTLS, interactive `exec` streaming, Engine API breadth) —
  arch-neutral when they land.

## Notes carried forward

- **No IST/TSS analog on aarch64** (Phase 7). A kernel-stack overflow re-faults on the same
  stack. This becomes materially worse at EL0, because a user process can now *provoke*
  kernel stack depth. **Add a guard page below each kernel stack in 8.4** — cheap, and it
  converts a silent re-fault into a reported one.
- **`test_runner.rs:162`'s doc comment says "thirty-nine" skipped. It is 38.** Fix when
  next touching the file.

## Corrections from v1

Recorded rather than silently overwritten, because which *kind* of claim proved unreliable
is the useful information.

| # | v1 claimed | Actually |
|---|---|---|
| 1 | `libthemelios` is the only file in `servers/` with inline `syscall`; the port is "one file plus a linker script" | **53 sites across 7 files.** Six hand-written x86 `_start` routines in `global_asm!` must be rewritten in aarch64 asm |
| 2 | `new_user` inherits **Limine's** low-half entries; the empty **clear** loop is the bug | The tree copied is the kernel's **TTBR1** tree; the bug is in the **copy** loop. Fixing the clear loop is a no-op. Teardown leaks frames — unmentioned |
| 3 | The `SP_EL0` banking makes the x86 scratch-slot race **structurally absent** | `SP_EL0` is banked **by EL, not by task** — as CPU-global as `gs:0x8`. The same preemption bug reproduces exactly |
| 4 | The `sysret` non-canonical-RCX hazard "gets **deleted**, not ported" | Two worse hazards: `SPSR_EL1.M` one bit → **return to EL1**; a Reserved `M` → `PSTATE.IL` → **user-reachable node halt**. `eret` needs a *stronger* check than x86 |
| 5 | Keep FP trapped; make EL0 **softfloat** — "much cheaper and is the recommendation" | **No soft-float aarch64 A-profile ABI exists.** glibc's base `strlen.S` opens with `ld1`; `dl-trampoline.S` saves `q0`-`q7`. Would have deleted 8.10's deliverable |
| 6 | QEMU `virt` defaults virtio-mmio to **v2**; "reject v1 loudly" | Defaults to **legacy v1** (`force-legacy=true`). v1's remedy would fail CI on the default command line |
| 7 | `USER_ADDR_LIMIT` is "numerically correct" for aarch64 | **Wrong by 2×.** TTBR0 owns 2^48; the constant is 2^47 |
| 8 | aarch64 **inverts** x86's sense on AP[2] **and the XN bits** | Only `AP[2]`. `PXN`/`UXN` are execute-never-when-set, **same polarity as x86**. Inverting them yields a silently executable user page |
| 9 | 8.4 needs "SPI routing and enable in the GICv2 distributor"; the transport needs "ISR/interrupt ack" | **The virtio stack has no interrupt path — it polls** (MSI-X set to NO_VECTOR; `isr` is `dead_code`). Invented work |
| 10 | xtask "already produces the images for the aarch64 boot" | `ensure_images` is never called on any aarch64 path; the aarch64 VM has **no disk and no NIC**; arm64 CI lacks `squashfs-tools`/`e2fsprogs` |
| 11 | `x8` "is the one register AAPCS64 leaves free at a call boundary" | AAPCS64 gives `x8` the **indirect result location** role, and `x9`-`x15` are equally free. Right decision, wrong reason |
| 12 | Graviton "is the most constrained and therefore the most informative" | It is the textbook conformant case. **None of the three named clouds runs virtio at all** — all are ENA/gVNIC/MANA + NVMe |

Two more findings had no v1 counterpart because v1 did not mention the subject: **the GICv3
ITS** (without which PCIe MSI-X cannot be delivered, making v1's ECAM sub-phase depend on
its successor) and **virtqueue barriers** (a larger TCG blind spot than the coherence issue
v1 did flag).

### Corrections from v2

A fourth and fifth review pass audited v2 itself — one checking whether each v1 finding
landed correctly, one reading v2 cold against primary sources. **The pattern persisted**, so
v2 gets its own table. This is the point of keeping these: the lesson is not "v1 was
careless", it is that *every* pass of confident technical prose carries errors at roughly
this rate, and only mechanical verification finds them.

| # | v2 claimed | Actually |
|---|---|---|
| 13 | "**NitroTPM is not supported on Graviton1/2**" — offered as a *correction* of v1's hedge | Supported on Graviton**2** (M6g, C6g, R6g, T4g, Im4gn …); only Graviton**1** (A1) is absent. **A wrong correction, carrying a correction's authority** |
| 14 | The ESP occupies "**slot 0** of the window 8.3 enumerates" | **Slot 31.** It is the first virtio drive, and v2 quotes QEMU's "*decreasing* base addresses" two sections earlier — an internal contradiction against a source in the same file |
| 15 | 8.3 retires `test_virtio_net` + `test_net_service` | Both need `mod net`, which v2 un-gated in **8.7** — a sub-phase depending on one four later. Fixed by scoping the `device`/`net_service` split into 8.3 |
| 16 | 8.4 falsification: "omit the `TLBI ASIDE1IS` and show a stale frame" | **Cannot fail.** Decision 5 pins distinct per-space ASIDs, so the new ASID simply misses and the walker runs. Only ASID *reuse* exercises invalidation — the exact defect decision 10 exists to catch, inside the flagship acceptance criterion |
| 17 | "virtio-mmio has **no vendor ID**" | It has `VendorID` at `0x00C`; QEMU answers it for populated *and* empty slots. The conclusion (the predicate changes) survives; the register exists |
| 18 | GTDT carries a "`CNTFRQ` **override**" | GTDT has no frequency field. Frequency comes from `CNTFRQ_EL0` or `CNTFID0` in the frame GTDT *points at* — a second MMIO mapping, not a table read |
| 19 | The 24 gated files carry "**none**" of their own `cfg`s | Three do: `drivers/mod.rs:46,55`, `net/mod.rs:81` — and they are precisely the seams 8.3 widens |
| 20 | `embedded.rs` does "**13** unconditional `include_bytes!`" | **14** (7 `.bin`, 7 `.elf`) |
| 21 | `sbsa-ref` has "PCIe with E1000E/**AHCI**" | AHCI is `sysbus-ahci` at `0x6010_0000` with a wired SPI — **not** a PCIe enumeration target. Only the NIC is PCIe |
| 22 | Azure Cobalt block = "**NVMe**", underpinning "the minimum set is NVMe + UART + timer" | Unverified and possibly false — Azure presents remote disks as NVMe **or** SCSI-over-VMBus per `DiskControllerType`. Now flagged in place as the one unverified row, because the minimum-set conclusion rests on it |
| 23 | `smoltcp-gate` "has compile-gated it since **7.0c**" | Phase **4.7** (`ab26daf`); 7.0c only fixed it for softfloat |
| 24 | 8.10: "**zero** `#[cfg(target_arch)]` remaining in `shell/mod.rs`" | 20 sites exist; 3 in `shell::init()` are legitimately arch-specific and no sub-phase schedules the facade to remove them. The criterion would have been silently weakened at the parity gate — the loophole 8.10 claims to close |
| 25 | Two `UNVERIFIED` tags (Limine DTB on ACPI-only; ARM SMC CRB `StartMethod`) | Both are single lookups. Limine PROTOCOL.md: no DTB → no response. `actbl3.h:467`: `StartMethod` 11. **A lazy UNVERIFIED is a defect, not humility** |
| 26 | The (now-cut) discovery sub-phase: "`TCR_EL1.IPS` **from** `ID_AA64MMFR0_EL1.PARange`, not a constant" | Reads as an instruction to *write* IPS, contradicting 7.1's standing "`TCR_EL1` is adopted and verified, **never rewritten**". IPS governs both regimes; it must be *checked*, not set |

Smaller count and line-number slips corrected at the same time: 76 register references not
77, 18 `devices_by_vendor` call sites (31 *lines* over 15 test bodies, not 31 tests), 7
facade consumers not 5, `elf.rs:173` not `:172`, `cmd_test`'s early return at `:1581-1584`,
`highmem` already being the `virt` default, and `test_pci_scan`'s existing skip reason
already carrying the right parenthetical.
