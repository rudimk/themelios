# Milestones

ThemeliOS development is organized into phases. Each phase builds on the previous one and produces a working, testable artifact.

| Phase | Goal | Status |
|-------|------|--------|
| **0** | Boot on QEMU, serial output | Complete |
| **1** | Memory allocator, scheduler, interrupts (x86_64) | Complete |
| **2** | Capability system, process isolation, IPC | Complete |
| **3** | VirtIO block driver, read-only filesystem | Complete |
| **4** | VirtIO net driver, TCP/IP stack | Complete |
| **5** | OCI container support | Complete (core; real-image busybox, live registry transport, ring-3 oci-server deferred) |
| **6** | Management API (Docker-compatible) | Complete (core; TLS/mTLS, exec/streaming, live docker CLI, networks/images deferred) |
| **7** | aarch64 port | Complete (ring-0 core) |
| **8** | aarch64 parity (EL0, storage, net, containers) | Complete — parity reached |
| **9** | Testing and benchmarks | In progress — 9.1–9.3 done (harness verdict chain; userspace fault kills the task; the kill is reported) |
| **10** | Kubernetes worker node | Not started |
| **11** | GPU support across clouds | Not started |
| **12** | Production operations (observability, updates) | Not started |

---

## Phase 0 — Boot (Complete)

**Goal**: Get the kernel booting on QEMU and printing to the serial console.

**Deliverables**:
- Bootloader integration (Limine or UEFI)
- Architecture-specific early init (x86_64 first)
- Serial console output (16550 UART on x86_64)
- "Hello from ThemeliOS" printed on boot
- `cargo xtask run` boots the kernel in QEMU end-to-end

## Phase 1 — Kernel basics (Complete)

**Goal**: A kernel that can manage memory and schedule tasks. x86_64 only — aarch64 is deferred to Phase 7.

**Deliverables**:
- Physical frame allocator (bitmap-based)
- Kernel heap allocator
- Interrupt handling (GDT, IDT, 8259 PIC on x86_64)
- Timer-driven preemptive scheduler (round-robin)
- Basic kernel shell over serial (for debugging, will be removed later)
- Automated test infrastructure (`isa-debug-exit`, `cargo xtask test`, GitHub Actions CI)

## Phase 2 — Isolation (Complete)

**Goal**: Implement the capability system and process isolation.

**Deliverables**:
- Custom page tables replacing Limine's (required for per-process address spaces)
- Capability types and capability space (CSpace)
- Process creation with isolated address spaces
- Capability grant, transfer, and revocation
- Synchronous IPC (message passing between processes)
- Audit logging (tamper-evident record of capability usage for compliance and security)
- Reclaim bootloader-reclaimable memory (safe once we own GDT, page tables, and stack)
- First userspace process (init)

## Phase 3 — Storage (Complete)

**Goal**: Read from a virtual disk and present a filesystem, using a hybrid
microkernel design — a thin in-kernel block driver with all filesystem parsing in
userspace servers. See [Storage Architecture](./storage.md) for the full design.

**Deliverables**:
- PCI enumeration and a VirtIO (modern PCI transport + split virtqueue) layer
- `BlockDevice` trait and a VirtIO-blk driver
- Kernel-side block server exposing the disk to userspace over IPC + shared memory
- `CapType::SharedMemory` for bulk data transfer across the privilege boundary
- Userspace server framework (flat-binary embedding, `spawn_server`) and the
  `libthemelios` support library
- SquashFS server (compressed read-only root) running in ring 3
- Overlay server (RAM upper + SquashFS lower, copy-up, whiteouts) — the ephemeral
  writable layer
- ext2 server (read-write persistent data volume) running in ring 3
- VFS dispatch with `Filesystem` / `FileDescriptor` capabilities and the
  filesystem syscalls (open, read, write, close, stat, readdir)
- Audit logging for filesystem operations
- `cargo xtask image` tooling to build the SquashFS root and ext2 data images
- Boot integration (mounts `/` and `/data`) and debug-shell commands
  (`mount`, `ls`, `cat`, `stat`, `write`, `mkdir`)

## Phase 4 — Networking (Complete)

**Goal**: TCP/IP connectivity.

The whole TCP/IP stack (smoltcp) runs in a ring-3 net server; a thin VirtIO-net
driver stays in the kernel and frames cross via a pull-based IPC bridge. Sockets
are capability-checked and kernel-routed. See the
[Network Architecture](./networking.md) doc for the full design.

**Deliverables** (all delivered):
- VirtIO network driver + `NetDevice` trait (the arm64/bus seam)
- Kernel net service (pull-based frame bridge) and `SYS_UPTIME_MS` clock
- Ring-3 smoltcp stack: Ethernet, ARP, IPv4, ICMP
- DHCPv4 client (address, gateway, DNS captured for display)
- Capability-checked socket API (`CapType::Socket`): UDP, TCP, and ICMP
- Shell: `ifconfig`, `sockets`, `ping`, `udpsend`, `tcpconnect`
- Boot integration (NIC + service + net server, DHCP-configured, at boot)
- Integration tests (driver, service, ARP/ICMP, DHCP, UDP echo, socket caps,
  socket listing, TCP client + server) — 35 tests, reliably green
- aarch64 smoltcp compile gate in CI (`cargo xtask arm64-gate`)

## Phase 5 — Containers (Complete (core; real-image busybox, live registry transport, ring-3 oci-server deferred))

**Goal**: Run OCI container images as capability-isolated processes. See the
[Container Runtime](./containers.md) chapter for the full design.

**Delivered**:
- ELF64 loader + `exec` — load a static ELF and enter ring 3 (Phase 5.0)
- Linux syscall personality — a per-process Linux-ABI table (write/writev/brk/
  mmap/arch_prctl/clock_gettime/getrandom/exit_group/…), routed by a personality
  flag so it doesn't collide with the native ABI (Phase 5.1)
- Linux filesystem syscalls over the VFS, rooted at a single rootfs mount with a
  `..`-clamping path resolver (Phase 5.2)
- Linux threads: `clone(CLONE_THREAD)`, `futex` WAIT/WAKE, per-thread `%fs` TLS
  restored across context switches (Phase 5.3)
- OCI image unpacking: `docker save` bundles → flat rootfs + config, layers and
  whiteouts applied (Phase 5.4)
- Container runtime: unpack → assemble rootfs → load the entrypoint from that
  rootfs → run it as a Linux process; exit-status capture (Phase 5.5)
- Registry pull: Docker Registry HTTP API v2, gzip layers, **sha256
  digest-verified before use**, with fail-closed parsers (Phase 5.6)
- Enforced capability isolation + lifecycle: `socket()` → `-EPERM` (no
  capability), live `..`-clamp proof, container teardown (`stop`), honest
  `kill`/`wait4` errnos, and a `test_container_isolation` that proves the
  boundary on the live syscall path (Phase 5.7)

**Deferred** (documented — see the [Container Runtime](./containers.md) chapter):
real static-musl image over a live registry transport; container `exec`; real
`wait4`/signal-handler delivery; relocating the OCI image parser into a ring-3
`oci-server`; PTYs; per-container resource limits; registry auth/TLS + cloud
credential helpers.

## Phase 6 — Management (Complete — core)

**Goal**: Docker-compatible management API for the node.

A ring-3 `api-server` holds a `Management` sentinel capability, opens an inbound-TCP
listener through the kernel-accept shim, and serves a subset of the Docker Engine API
behind two layers of authorization: the kernel capability (which *process* may drive
the ABI) and an app-layer bearer token (which *client* may call the API). Untrusted
HTTP/JSON parsing stays in ring 3, fail-closed against a node-halting fault; every
container mutation crosses into the kernel through the capability-checked, audited
`SYS_MGMT` ABI. See the [Management API](./management-api.md) chapter for the design.

**Delivered**:
- Docker Engine API subset — `_ping`, `version`, `info`, container `list`/`inspect`/
  `create`/`start`/`stop`/`logs` (with `/v1.NN` version-prefix stripping)
- Capability-gated management ABI (`SYS_MGMT`) driven only by the trusted control plane
- App-layer bearer-token authentication (401 fail-closed; auth outcomes audited)
- Per-container RAM-ring log capture (`docker logs`)
- No SSH — the API is the only management interface
- Momus-audited untrusted-input surface (no reachable kernel panic, no auth bypass)

**Deferred** (documented):
- TLS client-certificate + transport security (mTLS/HTTPS) — the API is a plaintext,
  token-gated interface until it lands
- Interactive `exec` and bidirectional streaming for sessions (websocket)
- A live `docker` CLI / multi-request `curl` mutation sequence end to end (blocked on
  net-server RX recycling + a `/data` mount at boot)
- Broader Engine API surface (networks, volumes, images, events, stats)
- Configuration injection at boot time beyond `ServerBootInfo`

## Phase 7 — aarch64 port (Complete — ring-0 core)

**Goal**: Port all Phase 0 and Phase 1 functionality to aarch64 (ARM64), enabling ThemeliOS to run on ARM-based hardware and cloud instances (e.g., AWS Graviton).

**Deliverables**:
- aarch64 boot via Limine (UEFI on ARM)
- PL011 UART serial driver for debug output
- GIC (Generic Interrupt Controller) initialization and exception handling
- ARM generic timer for scheduler preemption
- Physical frame allocator (same bitmap design, architecture-independent)
- Kernel heap (architecture-independent, just works)
- Scheduler and context switch for aarch64 (different register set, different calling convention)
- Serial debug shell (architecture-independent, just works)
- `cargo xtask run --arch aarch64` boots to an interactive (reduced) shell
- `cargo xtask test --arch aarch64` runs the portable suite in CI

**Delivered**: a ring-0 kernel core on QEMU `virt` — see the
[aarch64 chapter](./aarch64.md) for the architectural differences that shaped it.
The aarch64 suite reported **16 passed, 0 failed, 39 skipped** of the same 55 tests
amd64 runs at the close of Phase 7 (8.3 has since taken it to 23/32); skipped tests
name the deferred subsystem rather than reporting a vacuous pass. The shell offers 11 of the 28 commands — those whose subsystems the
port actually has.

**Deferred** (documented): EL0/ring-3 and everything downstream of it — VirtIO-PCI,
storage, networking, containers, the management API — plus GICv3 (needed for
Graviton) and MMIO ECAM for PCI enumeration.

**Scope note**: Phase 7 delivers a **ring-0 kernel core** on aarch64 — boot, memory,
scheduling, and a reduced in-kernel serial shell. EL0/ring-3 userspace, storage,
networking, and containers on ARM are a separate ABI surface and are deferred; the
milestone does not imply "containers on ARM".

**Sub-phase status**:

| Sub-phase | Scope | Status |
|-----------|-------|--------|
| 7.0a | Arch-neutral `irq`/`time` facade | Complete |
| 7.0b | Boot to banner on QEMU `virt` (PL011 over UEFI) | Complete |
| 7.0c | Separate amd64/arm64 ISOs + arm64 ISO boot smoke | Complete |
| 7.1 | MMU / paging on kernel-owned tables | Complete |
| 7.2 | Exceptions + GIC + timer tick | Complete |
| 7.3 | Scheduler context switch + preemption | Complete |
| 7.4 | Shell, portable tests on aarch64 CI, finalize | Complete |

## Phase 8 — aarch64 parity (Complete)

**Goal**: Bring aarch64 from the Phase 7 ring-0 kernel core to full amd64 parity.

Phase 7 delivered a *kernel core* on ARM: paging, exceptions, the GIC, the timer, the
scheduler, and an in-kernel shell. What it did not deliver is everything above EL1 —
userspace, storage, networking, containers, the management API. Phase 8 closes that gap.

Parity had one measurable definition: the kernel's 55-test suite runs **55/55 on amd64**
and, on aarch64, with **nothing skipped**. As of sub-phase 8.10 that is met —

```
amd64:   55 passed, 0 failed, 0 skipped, 0 arch-only, 55 total
aarch64: 54 passed, 0 failed, 0 skipped, 1 arch-only, 55 total
```

— from 16/55 when the phase opened, through 29/55 after 8.5, 35/55 after 8.6, 42/55 after
8.7 and 46/55 after 8.9. The single remaining entry is reported as `[ARCH]` rather than
`[SKIP]`, a distinct category meaning "this test cannot exist on this architecture" as
against "nobody has ported it yet": `test_pci_scan` asserts that PCI config space is
readable and that a device has a non-zero BAR, neither of which exists on QEMU `virt`, and
the assertions that would survive translation are already made on both architectures by
`test_virtio_discovery` and `test_virtio_transport`. Writing an aarch64 body for it would
have duplicated two existing tests to make a list read empty.

Three tests were marked "cannot be retired by porting" over the phase's life. Two turned
out to be portable after all, once the question became what property they assert rather
than which registers they name — that is the lesson most worth carrying out of Phase 8.

A caution about that sentence, because it has been wrong before and goes stale silently:
it has read "54/54" and "16 running / 38 skipped" in the past, wrong on both counts, and
sat at 29/55 through a sub-phase that had already moved it. The suite itself asserts
`TESTS.len() + SKIPPED.len() == SUITE_SIZE` before running anything, so the *kernel* cannot
drift — only this prose can, and only reading it against a run catches that.

**Ten sub-phases plus a throwaway spike**:
- **8.1–8.3 — VirtIO transport.** An arch-neutral device-discovery seam, then a
  `VirtioTransport` trait with the PCI implementation extracted (both amd64-only refactors
  with no intended behaviour change, each landing alone so "amd64 stays green" is a
  checkable claim about one change), then virtio-mmio on QEMU `virt` — rings as Normal
  memory, never Device, with explicit virtqueue barriers.
- **8.4–8.5 — EL0** (done). User address spaces on `TTBR0_EL1`, SVC syscall entry, the drop
  to EL0, per-task `SP_EL0`/`TPIDR_EL0`/FPSIMD state, `copy_from_user`/`copy_to_user`; then
  `libthemelios`, the shared syscall-number list, the server toolchain, the process table,
  and the userspace servers running at EL0 — `echo-server` answers IPC on aarch64. Five of
  the six `_start` routines were *not* rewritten here: they issue Linux syscalls by their
  x86_64 numbers, and the Linux personality did not exist on this architecture until 8.9,
  so they moved there rather than being written against a table that was absent.
- **8.6 — storage** (done). `mod fs` un-gated with no code changes — the dependency was
  never the filesystem code but `mod process` and ring 3, which 8.5d delivered — and the
  arm64 QEMU paths swapped from blank filler disks to the real SquashFS root and ext2 data
  volume. Six skips retired: `test_squashfs_server`, `test_overlay_server`,
  `test_ext2_read`, `test_ext2_write`, `test_vfs_capability`, `test_fs_syscalls`.

  Two pieces of real work sat behind the un-gating. The filesystem **syscalls** were
  answered with `ENOSYS` on aarch64 from a list 8.5b wrote to be deleted, so
  `dispatch_fs_syscall` moved out of `arch::x86_64::syscall` and became arch-neutral
  (`fs::syscall`), read through the frame's positional accessors. And the **user-memory
  chokepoint** was merged: there had been two `user_range_ok`/`copy_from_user`/
  `copy_to_user` triples sharing three names, where x86's walked the page tables and
  aarch64's was a bounds check only. Routing `SYS_STAT` at the weaker one would have given
  ring 3 a one-syscall node halt, since an in-range-but-unmapped pointer passes a bounds
  check and the resulting data abort is fatal. `arch::uaccess` is now one implementation
  with the stronger guarantee on both architectures. What is still missing on both is the
  *fixup*: there is no exception table, so a user copy that faults remains fatal.

  Acceptance was the shell, not the suite — `cargo xtask arm64-fs-smoke` drives
  `ls`/`cat`/`stat`/`write` over the serial console and asserts their output. Writing it
  found that the aarch64 boot path never called `fs::boot_storage()`, so all six
  filesystem shell commands were inert while the suite read 35/35: every storage test
  calls the servers from kernel code inside the harness, so none of them touches the mount
  registry, the shell dispatcher or the console. The shell goes from 13 to **19 of 28**
  commands.
- **8.7 — networking** (done). `net::socket` and `boot_net`'s body un-gated with no code
  changes, and the socket syscall dispatcher became arch-neutral (`net::syscall`) as the
  filesystem one did in 8.6. Seven skips retired: the two net-stack tests, DHCP, the two
  socket-capability tests, UDP echo and the TCP client.

  Two findings outweigh the un-gating. First, **`arg_native4`**: on x86_64 the native
  syscall ABI carries argument slot 4 in `r9` and slot 5 in `r8`, crossed relative to the
  Linux ABI the frame's `arg4()`/`arg5()` implement. `SYS_SENDTO` passes its destination
  port in slot 4, so reading it through `arg4()` would have sent every UDP datagram to
  port 0 — on amd64 only, and invisible to an arm64-only test run. 8.6's `fs::syscall`
  docs had predicted exactly this.

  Second, **`boot_userspace`**: the aarch64 interactive boot path was not calling
  `net::boot_net()`, so the five network shell commands would have been inert while the
  suite read 42/42 — the second sub-phase in a row with that defect, after 8.6's missing
  `fs::boot_storage()`. Both came from aarch64 reconstructing `kmain`'s tail by hand, so
  the bring-up sequence is now one arch-neutral function both architectures call. The
  suite cannot catch this class at all: in test mode that sequence never runs, and every
  storage and socket test drives the servers from kernel code inside the harness.

  Acceptance was the shell, as in 8.6: `cargo xtask arm64-shell-smoke` asserts a
  DHCP-assigned gateway from `ifconfig`, two ICMP echo replies from `ping`, and a TCP
  handshake carrying data. The plan asked for a *host-to-guest* ping, which is not
  available on either architecture — slirp has no inbound ICMP route — so the ping runs
  outbound, over the same stack.
- **8.8 — the Linux personality stops naming an architecture** (done, amd64-only, retires
  nothing by design). The syscall numbers became one named per-arch table (`linux::nr`);
  they had been 27 named constants in `linux/syscall.rs` plus **twelve bare numeric
  literals** as match arms in `linux/fs.rs`. The literals were the risk: that dispatcher
  ends in `_ => return None`, meaning "not a filesystem syscall, try the next one", so a
  wrong number there fails silently rather than loudly. The table was generated from the
  old definitions rather than retyped, cross-checked against an independent copy of
  Linux's x86_64 table, and mutation-tested.

  Also parameterized the ELF loader's `e_machine` check — its one genuinely arch-specific
  value — and routed the last direct architecture call out of the module: `linux/thread.rs`
  was calling `swapgs` to undo the syscall entry's GS swap on paths that never reach the
  exit stub. Left in place, that would have forced 8.9 to modify amd64 code inside a
  sub-phase meant to be aarch64-only.
- **8.9 — the aarch64 Linux table** (done). A second table rather than a tweak: of the 36
  calls the personality implements on both architectures, **not one shares a number** —
  `read` is 0 against 63, `openat` 257 against 56. The numbers were generated by resolving
  every name out of the upstream `asm-generic/unistd.h`, including the `__NR3264_*`
  indirection `mmap`, `fstat` and `lseek` reach their values through, and a build-time
  check now asserts the two tables actually *differ*, since a file accidentally copied from
  the x86 one would be wrong in all 36 places and silent in each.

  Exactly two calls have no counterpart. **`open`**, because aarch64 took only the `*at`
  forms, and **`arch_prctl`**, which is not renamed but absent: it *is* the x86 TLS
  mechanism, and aarch64 keeps the thread pointer in `TPIDR_EL0`. Both arms are `#[cfg]`'d
  rather than given sentinel values — a sentinel that cannot collide with a real number
  still leaves the arm reachable.

  The table was the smaller half. Three things were needed to make the module actually run
  here: an aarch64 ring-3 entry for the ELF loader's trampoline, a **personality branch in
  the aarch64 syscall dispatcher** (without which `mod linux` was compiled and unreachable),
  and the five Linux-personality smoke payloads' aarch64 `_start` routines, which 8.5
  deferred to this sub-phase. Their syscall numbers are substituted from the kernel's own
  table as assembler constants, so a payload cannot disagree with the kernel that
  dispatches it. Four skips retired: `test_elf_exec`, `test_linux_exec`, `test_linux_fs`,
  `test_linux_threads`.

  Three latent bugs surfaced, each because a test reached code that had never run. The
  Linux dispatcher's **interrupt discipline was x86's** — two syscall arms unmasked
  interrupts and never re-masked, which `sysretq` does not care about and `eret` does;
  the exception-return assertion written in Phase 7.2 caught it on the first run and named
  the invariant it had been guarding ever since. The ELF trampoline had been carrying x86
  assembly in the arm64 kernel for a whole sub-phase, built but never assembled because
  nothing on that architecture called it. And `test_linux_threads` turned out never to have
  exercised the `futex` join it is named for — the child always exited before the parent's
  first read — concealing a lost-wakeup race in the blocking path, whose comment claimed an
  atomicity the dispatcher had removed by enabling interrupts before it.

  A fourth was diagnosed and turned out not to exist, which is worth recording too. The
  context switch appeared to restore `TPIDR_EL0` without saving it — which would be a real
  divergence on an architecture where userspace sets its own thread pointer with one
  instruction, unlike x86 where ring 3 cannot write the FS base at all. A save was written,
  then mutation-tested, and deleting it again changed nothing: the exception entry and exit
  stubs already carry the register in the interrupted task's own frame, so a userspace write
  comes back on `eret` whatever the scheduler did in between. The save was removed.
- **8.10 — containers and the management API** (done) — the parity gate. `mod container`
  and `mod mgmt` un-gated with no code changes, the third time in four sub-phases; so did
  the four container shell commands and the api-server spawn, which now runs at EL0 on
  both architectures. Seven skips retired, and the shell went from 20 architecture gates
  to 2 — both of which are the genuinely per-arch UART and interrupt-controller setup.

  The real work was ABI hygiene. The management syscall's dispatcher named x86 registers,
  so it moved to an arch-neutral module reading positional arguments — the third such move,
  after the filesystem and socket dispatchers. Doing that safely needed the one place where
  the positional API is per-ABI: on x86_64 the native and Linux conventions **cross** at
  argument slots 4 and 5, so reading an output pointer through the wrong one would have the
  kernel write a JSON document to a buffer *length* reinterpreted as an address — on amd64
  only, invisible to an arm64 test run. And the nine verb selectors that pick which
  management operation to perform existed in two hand-synced copies, kernel and userspace;
  a drifted copy would not fail, it would perform a different operation successfully.

  Three defects were predicted by notes earlier sub-phases had left, and each was confirmed
  by a measurement rather than taken on trust: container stdout reaching the serial console
  with no capture buffer, the management syscall still answering "not implemented", and the
  test harness never starting the host-side peer the api-server's inbound test needs.

  One finding is worth stating on its own, because it is older and larger than this
  sub-phase: the `run` shell command halts the machine on **both** architectures, and has
  since Phase 5. The demo image's init program is a test payload that reports results by
  writing to a page the kernel maps for it, which the tests do and the shell does not — so
  it faults immediately, and neither architecture recovers from a userspace fault by killing
  the process. Both halves are now measured and recorded; the container runtime itself is
  proven on ARM by the suite.

The transport work goes first, ahead of EL0, even though EL0 holds the larger unknown: the
spike retires that unknown, while the transport refactor touches *working* amd64 storage
and networking and is best landed against a small tree with a clean bisect target.

**Real ARM server hardware is deliberately not planned here.** Platform discovery, GICv3
and its ITS, PCIe ECAM and MSI-X, SMP, cloud NICs and NVMe, secure boot and measured boot
form their own phase, to be written when parity lands. Review of the draft found its error
density concentrated in exactly that material — speculation about hardware nobody will
touch for ten sub-phases — and a plan that is wrong is worse than one that says "not
planned". What survived verification is kept as a seed list, including two findings worth
recording now: **none of the three clouds runs virtio** (AWS Graviton is ENA + NVMe, GCP Arm
VMs are gVNIC + NVMe with virtio-net explicitly unsupported, Azure Cobalt is MANA over
VMBus), so none of Phase 8's virtio work runs on any of them; and `qemu-system-aarch64
-M sbsa-ref` — GICv3, ACPI, TF-A + EDK2 firmware, no virtio at all, an entirely different
memory map — is a genericity test costing a firmware image rather than hardware.

## Phase 9 — Testing and benchmarks (In progress — 9.1–9.3 done)

**Goal**: Comprehensive test suite and performance benchmarks to validate the OS works correctly end-to-end.

**The deliverable list below is the original roadmap's and has been re-scoped.** It was
written before Phases 4–8 existed, and measured against the tree as it stands: six items
are already delivered, four test features ThemeliOS does not have (resource limits,
container networking, container `exec`, two live containers at once — all Phase 10), one
belongs to the unwritten hardware/cloud phase, and real-image container tests are
deferred again, blocked on the live registry transport deferred in Phase 5. The plan in
`.sisyphus/plans/phase9-testing-benchmarks.md` carries the full row-by-row disposition.

**The phase's central finding is that the deliverable below reading "all must fail
cleanly" cannot be met today, because nothing fails cleanly**: a fault raised by ring 3
halts the machine on both architectures (`arch/x86_64/idt.rs:488-500`,
`arch/aarch64/exceptions.rs:514-595`). So every isolation test in the suite asserts a
clamp that fires *before* the hardware would, and cannot do otherwise — the only way to
learn what happens when the clamp is bypassed is to let ring 3 touch memory it does not
own. The phase is therefore ordered: make the amd64 harness able to see (it currently
inherits stdout and holds only an exit code), then recover from ring-3 faults, then build
payloads that can provoke them, then the suite, and only then measurement.

**Deliverables**:
- CI infrastructure (GitHub Actions with QEMU, `isa-debug-exit` device for pass/fail exit codes)
- Boot smoke tests (kernel boots, reaches known-good state, no panic)
- Kernel unit tests (allocator, scheduler, capability enforcement tested in isolation)
- Kernel integration tests (spawn process + grant capability + IPC message + verify result)
- Security and isolation tests (capability violations, unauthorized memory access, process escape attempts — all must fail cleanly)
- Container runtime tests with standard images (alpine, busybox, nginx)
- Custom test images (memory stress, network connectivity, filesystem I/O, multi-process isolation)
- Container lifecycle tests (create, start, stop, restart, destroy, exec)
- Multi-container isolation validation
- Container networking tests
- Resource limit enforcement tests
- Cloud validation tests (boot on each hyperscaler, IMDS, networking, container workloads)
- Benchmarks: boot time, context switch latency, IPC throughput, memory allocation speed, container cold-start time
- Benchmark history tracking for regression detection

## Phase 10 — Kubernetes (Not started)

**Goal**: Full drop-in K8s/K3s/RKE2 worker node. Any pod that runs on an Ubuntu or Flatcar node must run identically on ThemeliOS.

**Deliverables**:
- Full Linux syscall coverage for real-world K8s workloads (databases, language runtimes, service meshes, logging agents, init systems)
- CRI (Container Runtime Interface) gRPC API implementation
- CNI (Container Network Interface) plugin support (Flannel, Calico, Cilium)
- CSI (Container Storage Interface) driver support for persistent volumes
- Pod semantics (groups of containers sharing network and storage namespaces)
- kubelet (standard binary or compatible custom implementation)
- kube-proxy equivalent for service networking and load balancing
- Node registration, capacity reporting, and health conditions
- `kubectl exec -it` with full interactive shell support
- `kubectl logs`, `kubectl cp`, `kubectl port-forward`
- Pod resource management (CPU/memory requests and limits, QoS classes)
- DNS resolution for K8s service discovery

## Phase 11 — GPU support (Not started)

**Goal**: GPU passthrough and accelerator support for containerized workloads across all major cloud providers.

**Deliverables**:
- VFIO/IOMMU support for GPU device passthrough to containers
- NVIDIA driver ioctl compatibility in the syscall layer
- K8s device plugin API support for GPU resource scheduling
- GPU resource requests and limits in pod specs
- Validation on AWS GPU instances (P/G series)
- Validation on GCP GPU instances (A2/G2 series)
- Validation on Azure GPU instances (NC/ND series)
- Cloud-specific accelerator support (AWS Inferentia/Trainium, GCP TPU, Azure AMD GPUs)

## Phase 12 — Production operations (Not started)

**Goal**: Day-2 operational tooling for running ThemeliOS nodes in production.

**Deliverables**:
- Metrics export in Prometheus format (node-exporter compatible)
- Log forwarding to external collectors (CloudWatch, Stackdriver, Fluentd)
- Health endpoints for load balancers and orchestrators
- Distributed tracing support for container workloads
- A/B partition scheme for whole-image OS updates
- Automatic rollback on failed updates
- Zero-downtime node upgrades (drain → swap image → rejoin cluster)
- OS update tooling (`cargo xtask image --update` or equivalent)
- Update coordination with K8s (respect PodDisruptionBudgets during upgrades)
