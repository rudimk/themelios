//! # Automated test harness
//!
//! Runs a suite of kernel self-tests when built with `--features test`.
//! Each test function returns `Ok(())` on success or `Err(message)` on failure.
//! The harness prints `[PASS]` or `[FAIL]` for each test, then exits QEMU
//! with a mapped exit code:
//!
//! - All tests pass → `exit_qemu(0x01)` → QEMU exit code `3` → success
//! - Any test fails → `exit_qemu(0x00)` → QEMU exit code `1` → failure
//!
//! ## Test conventions
//!
//! Tests run inside `kmain` after all subsystems are initialized. They have
//! access to the frame allocator, heap, and scheduler, but the shell is not
//! started (there's no interactive input during test runs).
//!
//! Each test is a function `fn() -> Result<(), &'static str>` registered in
//! the `TESTS` array. Tests should be deterministic and complete quickly
//! (the xtask runner has a 30-second timeout).

extern crate alloc;

use crate::drivers::virtio::{self, VirtioKind};
use crate::println;

/// A single test case: a name for reporting and a function to execute.
struct TestCase {
    name: &'static str,
    func: fn() -> Result<(), &'static str>,
}

/// A test that this architecture cannot run, and why.
///
/// These exist so that a test which does not run says so. The alternative — and what
/// this file did before aarch64 could run any tests at all — was a
/// `#[cfg(not(target_arch = "x86_64"))]` stub returning `Ok(())`, which reports
/// `[PASS]` for a function whose entire body is `Ok(())`. Thirty-nine of those would
/// have made an aarch64 run print "54 passed, 0 failed" while asserting almost nothing,
/// which is worse than running no tests: a green suite that proves nothing is a suite
/// nobody checks.
///
/// All of them are deleted. That is worth stating as a checkable fact rather than an
/// intention, because the first version of this change *left three behind*: their
/// `TESTS` entries were un-gated while their implementations stayed x86-gated, so the
/// table bound the stub and three of the "16 real tests" were eight bytes of
/// `mov x0, xzr; ret`. `grep -c 'cfg(not(target_arch = "x86_64"))'` over this file
/// should find nothing but this comment.
///
/// One honest exception, so nobody has to discover it by disassembling: `test_boot`'s
/// body really is `Ok(())` on both architectures. It is not a stub standing in for a
/// gated implementation — reaching it *is* the assertion, since the harness only runs
/// once serial, memory and the scheduler are up. It is the same eight bytes, for a
/// different reason.
struct SkippedTest {
    name: &'static str,
    why: &'static str,
}

/// A test that **cannot exist** on this architecture, as against one not ported yet.
///
/// # Why this is a separate category from [`SkippedTest`], added in 8.10
///
/// The phase's measure of parity was "`SKIPPED` is empty on aarch64; 55 running, 0 skipped
/// on both". That is the right measure for everything that *can* be ported, and the plan
/// named three entries it could not apply to, to be "retired by reframing" — writing a
/// different test under the same name. 8.9 settled one of the three (`test_linux_exec`'s
/// TLS assertion) by finding that the property behind it did hold on both architectures,
/// only its mechanism differed. This category exists for what was left.
///
/// **The distinction is not bookkeeping.** A skip says "someone should port this"; an
/// arch-only entry says "there is nothing here to port, and here is why". Collapsing them
/// leaves two bad options: leave a permanent skip, so the parity measure can never read
/// zero and stops meaning anything, or invent a body so the list empties — which is the
/// loophole the plan warned about, since a test that duplicates assertions another test
/// already makes adds a passing line and no coverage.
///
/// **Machine-checked rather than stated in prose, and 8.10 learned why that matters.**
/// The plan also carried a prose exception, for the three `#[cfg]` sites in `shell::init`
/// it called "legitimately architecture-specific". One of the three was not: the shell's
/// `assign_task_to_kernel` call had been gated on a reason 8.5d invalidated, and nothing
/// caught it because a sentence in a plan is compiled against nothing. The count below is
/// in [`run_tests`]'s opening assertion, so an entry added here has to be a deliberate
/// act and the totals line reports it separately from a skip.
struct ArchOnlyTest {
    name: &'static str,
    why: &'static str,
}

/// The test suite. Each entry is run in order; failures are reported
/// but don't abort remaining tests (all tests always run).
static TESTS: &[TestCase] = &[
    TestCase { name: "test_boot",            func: test_boot },
    TestCase { name: "test_frame_allocator",  func: test_frame_allocator },
    TestCase { name: "test_heap",             func: test_heap },
    TestCase { name: "test_scheduler",        func: test_scheduler },
    TestCase { name: "test_interrupts",       func: test_interrupts },
    TestCase { name: "test_page_tables",      func: test_page_tables },
    TestCase { name: "test_paging_selftest",  func: test_paging_selftest },
    TestCase { name: "test_heap_growth",      func: test_heap_growth },
    TestCase { name: "test_syscall",          func: test_syscall },
    TestCase { name: "test_capabilities",    func: test_capabilities },
    // Un-gated in 8.5d along with `mod process` itself.
    TestCase { name: "test_process",         func: test_process },
    TestCase { name: "test_ipc",             func: test_ipc },
    TestCase { name: "test_audit",           func: test_audit },
    TestCase { name: "test_userspace_init",  func: test_userspace_init },
    TestCase { name: "test_virtio_discovery", func: test_virtio_discovery },
    #[cfg(target_arch = "x86_64")]
    TestCase { name: "test_pci_scan",        func: test_pci_scan },
    TestCase { name: "test_virtio_transport", func: test_virtio_transport },
    TestCase { name: "test_virtio_queue_failure", func: test_virtio_queue_failure },
    TestCase { name: "test_virtio_blk",       func: test_virtio_blk },
    // Un-gated in 8.4c: aarch64's `new_user` produces an empty low half as of 8.4a, so
    // mapping a 4 KiB page at VA 0x4000_0000 no longer collides with the 1 GiB block
    // QEMU `virt` used to leave inherited there.
    TestCase { name: "test_shared_memory",    func: test_shared_memory },
    TestCase { name: "test_block_server_ipc", func: test_block_server_ipc },
    // Un-gated in 8.5d: `spawn_server` drops into EL0 through `enter_el0` now, and this is
    // the first aarch64 test to execute a staged server blob rather than merely link one.
    TestCase { name: "test_server_spawn",     func: test_server_spawn },
    TestCase { name: "test_squashfs_server",  func: test_squashfs_server },
    TestCase { name: "test_overlay_server",   func: test_overlay_server },
    TestCase { name: "test_ext2_read",        func: test_ext2_read },
    TestCase { name: "test_ext2_write",       func: test_ext2_write },
    TestCase { name: "test_vfs_capability",   func: test_vfs_capability },
    TestCase { name: "test_fs_syscalls",      func: test_fs_syscalls },
    TestCase { name: "test_virtio_net",       func: test_virtio_net },
    TestCase { name: "test_net_service",      func: test_net_service },
    TestCase { name: "test_net_server_stack", func: test_net_server_stack },
    TestCase { name: "test_net_icmp_echo",    func: test_net_icmp_echo },
    // Runs before the other persistent net-server tests so it is the sole NIC
    // drainer (no inbound-frame competition) for the host-driven TCP handshake.
    TestCase { name: "test_api_server",       func: test_api_server },
    TestCase { name: "test_dhcp",             func: test_dhcp },
    TestCase { name: "test_socket_capability", func: test_socket_capability },
    TestCase { name: "test_socket_list",      func: test_socket_list },
    TestCase { name: "test_udp_echo",         func: test_udp_echo },
    TestCase { name: "test_tcp_client",       func: test_tcp_client },
    TestCase { name: "test_elf_exec",         func: test_elf_exec },
    TestCase { name: "test_linux_exec",       func: test_linux_exec },
    // Runs on both arches as of 8.4c: `resolve_path` lifted out of the x86-gated
    // `mod linux` into `crate::path`, because a container-escape clamp tested on one
    // architecture and assumed on the other is not tested.
    TestCase { name: "test_path_resolve",     func: test_path_resolve },
    TestCase { name: "test_linux_fs",         func: test_linux_fs },
    TestCase { name: "test_linux_threads",    func: test_linux_threads },
    TestCase { name: "test_oci_unpack",       func: test_oci_unpack },
    TestCase { name: "test_container_run",    func: test_container_run },
    TestCase { name: "test_container_isolation", func: test_container_isolation },
    TestCase { name: "test_container_confinement", func: test_container_confinement },
    TestCase { name: "test_sha256",           func: test_sha256 },
    TestCase { name: "test_registry_pull",    func: test_registry_pull },
    TestCase { name: "test_registry_hardening", func: test_registry_hardening },
    TestCase { name: "test_http_request",      func: test_http_request },
    TestCase { name: "test_json_serialize",    func: test_json_serialize },
    TestCase { name: "test_container_registry", func: test_container_registry },
    TestCase { name: "test_container_logs",    func: test_container_logs },
    TestCase { name: "test_management_capability", func: test_management_capability },
    // Phase 9.2. Last, so a regression that halts the node on a userspace fault fails
    // after every other test has reported rather than taking the whole suite with it.
    TestCase { name: "test_userspace_fault_kills_task", func: test_userspace_fault_kills_task },
    // Phase 9.3.
    TestCase { name: "test_container_fault_reports_exit", func: test_container_fault_reports_exit },
    TestCase { name: "test_killed_task_leaves_no_ipc_waiter", func: test_killed_task_leaves_no_ipc_waiter },
    // Phase 9.4.
    TestCase { name: "test_last_thread_exit_is_recorded", func: test_last_thread_exit_is_recorded },
    TestCase { name: "test_start_keeps_an_early_exit", func: test_start_keeps_an_early_exit },
    TestCase { name: "test_hostile_memory_calls", func: test_hostile_memory_calls },
    TestCase { name: "test_memory_exhaustion_is_undone", func: test_memory_exhaustion_is_undone },
    // Phase 9.5.
    TestCase { name: "test_fault_store_unmapped", func: test_fault_store_unmapped },
    TestCase { name: "test_fault_read_kernel", func: test_fault_read_kernel },
    TestCase { name: "test_fault_write_text", func: test_fault_write_text },
    TestCase { name: "test_fault_exec_stack", func: test_fault_exec_stack },
    TestCase { name: "test_fault_undefined", func: test_fault_undefined },
    TestCase { name: "test_fault_privileged", func: test_fault_privileged },
    TestCase { name: "test_dead_processes_leave_no_frames", func: test_dead_processes_leave_no_frames },
    TestCase { name: "test_cap_violations", func: test_cap_violations },
    TestCase { name: "test_terminate_kills_a_running_container", func: test_terminate_kills_a_running_container },
    TestCase { name: "test_first_thread_exit_is_not_the_process", func: test_first_thread_exit_is_not_the_process },
    TestCase { name: "test_doomed_task_never_runs", func: test_doomed_task_never_runs },
    TestCase { name: "test_readonly_mount_opens_readonly_files", func: test_readonly_mount_opens_readonly_files },
    TestCase { name: "test_malformed_elf_is_refused", func: test_malformed_elf_is_refused },
    TestCase { name: "test_oversized_args_are_refused", func: test_oversized_args_are_refused },
    TestCase { name: "test_failed_load_leaves_no_process", func: test_failed_load_leaves_no_process },
];

/// Tests the running architecture cannot execute, with the reason.
///
/// Empty on x86_64, which runs the whole suite. On aarch64 these name the deferred
/// subsystem rather than the individual test, because that is the actual reason and it is
/// a handful of decisions, not one per skipped test. As of 8.6 the subsystems are
/// `net::socket` (8.7), `mod linux` (8.8/8.9) and `mod container` / `mod mgmt` (8.10),
/// plus three entries that porting cannot retire at all.
///
/// **These strings go stale silently and have done so repeatedly** — a `why` is not
/// compiled against anything, so it keeps asserting a dependency long after the
/// dependency is satisfied. 8.6 had to correct eighteen of them at once: eight blamed
/// "VirtIO-PCI" for a TCP/IP stack on an architecture that has had virtio-mmio since 8.3
/// and passes `test_virtio_net`, four blamed ring 3 two sub-phases after EL0 landed, and
/// six listed "ring-3 and the storage stack" as missing when this very sub-phase had just
/// delivered the second and 8.5 the first — i.e. they read as ready-to-un-gate when they
/// are blocked on something else entirely.
///
/// So: when a sub-phase retires a skip, re-read the *reasons* of the ones it did not
/// retire. The failure mode is not an incorrect skip, it is a correct skip with a reason
/// that sends the next reader to the wrong module.
#[cfg(target_arch = "aarch64")]
static SKIPPED: &[SkippedTest] = &[
    // `test_shared_memory` ran here until 8.4c. Its blocker was specific and is now
    // gone: a fresh aarch64 address space used to inherit the low-half entries, so the
    // 1 GiB block QEMU `virt` maps at VA 0x4000_0000 was present in it and mapping a
    // 4 KiB page beneath that block panicked `ensure_table` — and 0x4000_0000 is the
    // exact VA this test maps at. 8.4a gave `new_user` an empty low half by
    // construction, which is what the old skip reason said would unblock it.
    // **Reason corrected in 8.6; the old one ("the network stack rides on VirtIO-PCI")
    // was false twice over.** It was false about the transport from 8.3, which gave
    // aarch64 virtio-mmio — and the proof is in this very suite, where `test_virtio_net`
    // and `test_net_service` both *pass* on aarch64, so the NIC driver and the ring-0
    // frame bridge demonstrably work over mmio. And it was false about the layer: a TCP/IP
    // stack does not ride on a bus at all.
    //
    // What these eight actually wait on is `net::socket`, the capability-checked socket
    // layer, which is the one part of `mod net` still `#[cfg]`'d to x86_64. Its own gate
    // comment says it needs `crate::process` and "stays x86_64-only until the EL0 port
    // lands in 8.4/8.5" — which also went stale, since that landed: the process table has
    // been un-gated since 8.5d. Un-gating it is 8.7's job, and as of 8.6 nothing below it
    // is missing.
    // **Retired in 8.9: `test_elf_exec`, `test_linux_exec`, `test_linux_fs` and
    // `test_linux_threads` run on both architectures now.** They were the four that waited
    // on `mod linux` — the ELF loader (which is what `test_elf_exec` exercises, despite
    // the name) and the Linux syscall personality. 8.8 made that module arch-neutral and
    // 8.9 added `linux::nr::aarch64` plus the five smoke payloads' aarch64 `_start`
    // routines, which was the other half: a test cannot run without a payload whose
    // syscall numbers its kernel dispatches on.
    //
    // One thing their un-gating turned up is worth carrying forward, because the same
    // trick will hide the next one. `linux::elf_trampoline` is private and was called only
    // from these four paths, so on aarch64 it was dead — never codegen'd, its `iretq`
    // never handed to the assembler. The arm64 kernel therefore *built* for all of 8.8
    // with the x86 ring-3 entry still in it. The only visible trace was
    // `warning: function 'elf_trampoline' is never used` on one architecture and not the
    // other, which is the rule: here, a function dead on one arch and live on the other is
    // a port not yet attempted, not one that succeeded.
    // **All seven container and management skips retired in 8.10 — the parity gate.**
    //
    // `mod container` and `mod mgmt` un-gated with zero code changes, as `mod fs` did in
    // 8.6 and `net::socket` in 8.7. The dependency that ordered them last in the phase —
    // a container's whole job is to execute an unmodified Linux binary, so `mod container`
    // could not un-gate before `mod linux` did — was satisfied by 8.9.
    //
    // What remains below is the two entries that **cannot** be retired by porting, and
    // they are the whole of this list now. Both are settled here rather than left for the
    // gate to discover, because "SKIPPED is empty" was the plan's definition of parity and
    // these two were always going to be the last thing standing between it and the truth.
];

/// x86_64 runs everything, so nothing is skipped.
#[cfg(not(target_arch = "aarch64"))]
static SKIPPED: &[SkippedTest] = &[];

/// Tests that cannot exist on aarch64 — see [`ArchOnlyTest`].
///
/// **One entry, and the reasoning for it is the substance of 8.10's reframing work.**
///
/// `test_pci_scan` asserts three things: that `pci::device_count()` is non-zero (config
/// space is readable), that a VirtIO-vendor device is present, and that one of them has a
/// BAR with a non-zero size. The first and third are facts *about PCI*: aarch64 on QEMU
/// `virt` has no port I/O, no config space, and no BARs — virtio-mmio's register window
/// comes from the platform descriptor.
///
/// The plan proposed it "becomes an arch-neutral transport-discovery test with per-arch
/// bodies". Writing that body is where the proposal falls down, because the two
/// assertions that *would* survive translation are already made, on both architectures,
/// by tests that have run here since 8.1 and 8.3:
///
/// * "the attached devices are discovered and correctly classified" is
///   `test_virtio_discovery`, which asserts the exact multiset the harness attaches
///   (3 block + 1 net) through the discovery seam.
/// * "a device's register window is usable" is `test_virtio_transport`, which opens the
///   transport, negotiates features, sets up a virtqueue and sets `DRIVER_OK` — strictly
///   more than "a BAR has non-zero size", since an unusable window fails it outright.
///
/// So an aarch64 body for this name would assert what two other tests already assert, to
/// make a list read empty. That is the loophole the plan's own guard describes, wearing a
/// different costume: not an early `return Ok(())`, but a test whose passing line carries
/// no information. The honest answer is that PCI enumeration is an x86 mechanism, this is
/// its test, and the suite says so in a category that counts it.
#[cfg(target_arch = "aarch64")]
static ARCH_ONLY: &[ArchOnlyTest] = &[
    ArchOnlyTest {
        name: "test_pci_scan",
        why: "PCI config space and BARs do not exist on QEMU virt; discovery and the \
              transport window are covered on both arches by test_virtio_discovery and \
              test_virtio_transport",
    },
];

/// x86_64 runs every test in the catalogue, so nothing is arch-only there.
#[cfg(not(target_arch = "aarch64"))]
static ARCH_ONLY: &[ArchOnlyTest] = &[];

/// Size of the suite, independent of architecture.
///
/// `SKIPPED` is a hand-maintained parallel list to the `#[cfg]` gates on `TESTS`, and
/// nothing but care keeps them in step: gate a test without adding a skip and the totals
/// would read `54 total`; un-gate one without removing its skip and they would read `56`
/// while also running the test. Neither can actually reach the totals line — the assertion
/// at the top of [`run_tests`] fires first — which is the point: the drift is reported as
/// itself rather than as a plausible wrong number nobody compares across the two CI jobs.
const SUITE_SIZE: usize = 77;

/// Run all tests and stop the machine with a verdict the harness can read.
///
/// Called from `kmain` when the kernel is built with `--features test`.
/// Does not return: x86_64 exits QEMU through `isa-debug-exit`; aarch64 prints a
/// sentinel and powers the machine off through PSCI.
pub fn run_tests() -> ! {
    // Fail loudly at the top rather than printing a plausible wrong total at the
    // bottom. This runs before any test, so a mis-edit of the tables is reported as
    // itself instead of as a suspicious count nobody compares across the two CI jobs.
    assert!(
        TESTS.len() + SKIPPED.len() + ARCH_ONLY.len() == SUITE_SIZE,
        "suite size drift: {} running + {} skipped + {} arch-only != {} — a TESTS entry \
         was gated or un-gated without updating SKIPPED or ARCH_ONLY",
        TESTS.len(),
        SKIPPED.len(),
        ARCH_ONLY.len(),
        SUITE_SIZE
    );

    println!();
    println!("========================================");
    println!("  ThemeliOS Test Suite");
    println!("========================================");
    println!();

    let mut passed = 0usize;
    let mut failed = 0usize;

    for test in TESTS {
        match (test.func)() {
            Ok(()) => {
                println!("[PASS] {}", test.name);
                passed += 1;
            }
            Err(reason) => {
                println!("[FAIL] {}: {}", test.name, reason);
                failed += 1;
            }
        }
    }

    for skipped in SKIPPED {
        println!("[SKIP] {}: {}", skipped.name, skipped.why);
    }

    // Reported under their own marker, not `[SKIP]`, because they mean something else: a
    // skip is work outstanding and an arch-only entry is a decision. A reader scanning two
    // CI logs should be able to see that aarch64 has no outstanding ports left without
    // counting lines.
    for arch_only in ARCH_ONLY {
        println!("[ARCH] {}: {}", arch_only.name, arch_only.why);
    }

    println!();
    println!("----------------------------------------");
    // `total` counts the skipped tests too, so the number is the size of the suite
    // rather than the size of *this architecture's* subset. A reader comparing an
    // aarch64 run against an amd64 one should see the same total and a different split,
    // not two unrelated numbers.
    println!(
        "  Results: {} passed, {} failed, {} skipped, {} arch-only, {} total",
        passed,
        failed,
        SKIPPED.len(),
        ARCH_ONLY.len(),
        TESTS.len() + SKIPPED.len() + ARCH_ONLY.len()
    );
    // M1(c) of the Phase 9 plan. Every test in `TESTS` reported exactly once: a loop that
    // stopped early would still reach here and, on x86, exit 3 — the summary above adds
    // the tables' sizes, not what ran. The harness checks the same equation from outside.
    assert!(
        passed + failed == TESTS.len(),
        "run_tests: {} of {} tests reported",
        passed + failed,
        TESTS.len()
    );
    // `RECOVERED` is the live counter, never a constant: the harness compares it with
    // `EXPECTED_FAULTS_RECOVERED` read from this file's source, so the two sides of the
    // check come from different places.
    println!(
        "[test] RAN: {} RECOVERED: {}",
        passed + failed,
        crate::fault::faults_recovered()
    );
    println!("----------------------------------------");
    println!();

    // --- Reporting the verdict, which differs by what the machine can do ---
    //
    // x86_64 writes to QEMU's `isa-debug-exit` device, which becomes a process exit
    // code: the harness learns the result without parsing a single line of output.
    #[cfg(target_arch = "x86_64")]
    if failed == 0 {
        println!("All tests passed — exiting QEMU with success.");
        crate::arch::x86_64::cpu::exit_qemu(0x01);
    } else {
        println!("Some tests failed — exiting QEMU with failure.");
        crate::arch::x86_64::cpu::exit_qemu(0x00);
    }

    // aarch64 `virt` has no such device, and no I/O ports for one to live behind, so
    // the verdict travels over the serial console as a sentinel and PSCI stops the
    // machine afterwards. Powering off rather than idling is what lets the harness
    // distinguish "died mid-suite" (QEMU exits, no sentinel) from "hung" (no exit at
    // all) — without it both present identically, as a timeout.
    //
    // The sentinel is printed *before* the shutdown for the obvious reason. That it
    // reaches the wire rests on a QEMU implementation detail rather than on the driver
    // flushing — see `psci::system_off`.
    #[cfg(target_arch = "aarch64")]
    {
        if failed == 0 {
            println!("{}", AARCH64_PASS_SENTINEL);
        } else {
            println!("{}", AARCH64_FAIL_SENTINEL);
        }
        crate::arch::aarch64::psci::shutdown_or_hang();
    }
}

/// Serial sentinel meaning every test that ran, passed.
///
/// Deliberately distinct from any `[PASS]` line: the harness must not conclude success
/// from a *test* passing, only from the suite reaching its end with no failures. Kept
/// in sync with `xtask`'s copy by nothing but care — which is why both sides spell out
/// the whole line rather than matching a prefix.
#[cfg(target_arch = "aarch64")]
const AARCH64_PASS_SENTINEL: &str = "[test] RESULT: ALL TESTS PASSED";

/// Serial sentinel meaning at least one test failed. The individual `[FAIL]` lines
/// above it say which.
#[cfg(target_arch = "aarch64")]
const AARCH64_FAIL_SENTINEL: &str = "[test] RESULT: FAILURES PRESENT";

// ========================================================================
// Test functions
// ========================================================================

/// Smoke test: the kernel booted and reached the test runner.
///
/// If we're executing this code, serial output works, the GDT/IDT are
/// loaded, memory management is initialized, and the scheduler is running.
/// This test can only fail if the kernel panicked before reaching here.
fn test_boot() -> Result<(), &'static str> {
    Ok(())
}

/// Test the physical frame allocator.
///
/// Verifies:
/// 1. Frames can be allocated
/// 2. Allocated frames have distinct physical addresses
/// 3. Frames can be deallocated
/// 4. Free count decreases on alloc and increases on dealloc
fn test_frame_allocator() -> Result<(), &'static str> {
    // Masked, because the counts below are compared exactly and `schedule()` frees the stacks
    // of tasks that died earlier. Without this the result depends on which test ran before.
    crate::arch::irq::disable();
    let result = check_frame_allocator();
    crate::arch::irq::enable();
    result
}

/// The body of [`test_frame_allocator`]. Interrupts must be masked.
fn check_frame_allocator() -> Result<(), &'static str> {
    use crate::mm;

    let initial_free = mm::frame::free_frame_count();
    if initial_free == 0 {
        return Err("no free frames available");
    }

    // Allocate several frames and verify they're distinct
    const NUM_FRAMES: usize = 8;
    let mut frames = alloc::vec::Vec::new();

    for i in 0..NUM_FRAMES {
        let frame = mm::frame::allocate_frame()
            .ok_or("allocate_frame returned None")?;

        // Verify this frame hasn't been returned before
        for (j, &prev) in frames.iter().enumerate() {
            if prev == frame {
                // Can't use format! in a const &str return, but this path
                // means the allocator returned a duplicate address.
                let _ = (i, j); // suppress unused warnings
                return Err("allocate_frame returned duplicate address");
            }
        }

        frames.push(frame);
    }

    // Verify free count decreased
    let after_alloc_free = mm::frame::free_frame_count();
    if after_alloc_free != initial_free - NUM_FRAMES {
        return Err("free count did not decrease by expected amount");
    }

    // Deallocate all frames
    for frame in &frames {
        mm::frame::deallocate_frame(*frame);
    }

    // Verify free count restored
    let after_dealloc_free = mm::frame::free_frame_count();
    if after_dealloc_free != initial_free {
        return Err("free count not restored after deallocation");
    }

    Ok(())
}

/// Test the kernel heap allocator.
///
/// Verifies Vec, Box, and String work correctly via the global allocator.
fn test_heap() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec::Vec;

    // Test Vec: push values and verify sum
    let mut v: Vec<i32> = Vec::new();
    for i in 0..100 {
        v.push(i);
    }
    let sum: i32 = v.iter().sum();
    if sum != 4950 {
        return Err("Vec sum incorrect (expected 4950)");
    }

    // Test Box: heap-allocate a value and verify
    let b = Box::new(0xDEAD_BEEFu64);
    if *b != 0xDEAD_BEEF {
        return Err("Box value mismatch");
    }

    // Test String: construct and verify length/content
    let s = String::from("ThemeliOS test string");
    if s.len() != 21 {
        return Err("String length mismatch");
    }
    if !s.starts_with("ThemeliOS") {
        return Err("String content mismatch");
    }

    // Test larger allocation: Vec of 1000 Boxes
    let mut boxes: Vec<Box<u64>> = Vec::new();
    for i in 0..1000u64 {
        boxes.push(Box::new(i * i));
    }
    if *boxes[999] != 999 * 999 {
        return Err("large allocation: Box[999] value mismatch");
    }

    Ok(())
}

/// Test the scheduler.
///
/// Spawns several tasks that each increment a shared atomic counter, then
/// yields repeatedly until all tasks complete. Verifies the counter reaches
/// the expected total — proving all tasks ran to completion.
fn test_scheduler() -> Result<(), &'static str> {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use crate::sched;

    /// Number of test tasks to spawn.
    const TASK_COUNT: usize = 5;
    /// Each task increments the counter this many times.
    const INCREMENTS_PER_TASK: usize = 10;

    /// Shared counter — all test tasks increment this.
    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Entry function for scheduler test tasks.
    fn counter_task() {
        for _ in 0..INCREMENTS_PER_TASK {
            TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            crate::sched::yield_now();
        }
    }

    // Reset counter (in case tests run multiple times somehow)
    TEST_COUNTER.store(0, Ordering::SeqCst);

    // Spawn tasks
    for _ in 0..TASK_COUNT {
        sched::spawn("test-sched", counter_task);
    }

    // Yield repeatedly to let the spawned tasks run. The timer interrupt
    // will also preempt us, but explicit yields ensure forward progress
    // even if the timer rate is very low. We bound iterations to avoid
    // infinite loops on a broken scheduler.
    let expected = TASK_COUNT * INCREMENTS_PER_TASK;
    for _ in 0..10_000 {
        if TEST_COUNTER.load(Ordering::SeqCst) >= expected {
            break;
        }
        sched::yield_now();
    }

    let final_count = TEST_COUNTER.load(Ordering::SeqCst);
    if final_count != expected {
        return Err("scheduler test: not all tasks completed");
    }

    Ok(())
}

/// Test that timer interrupts are firing.
///
/// Reads the tick counter, halts the CPU a few times (each `hlt` wakes on
/// the next timer interrupt), then verifies the counter advanced — proving
/// the PIT timer and IRQ0 handler are working.
fn test_interrupts() -> Result<(), &'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::time::tick_count;

        let before = tick_count();

        // halt() suspends the CPU until the next interrupt. At 100 Hz,
        // each halt wakes after ~10ms when the timer fires. Five halts
        // gives the timer plenty of chances to advance the tick counter.
        for _ in 0..5 {
            crate::arch::irq::halt();
        }

        let after = tick_count();

        if after <= before {
            return Err("tick counter did not advance");
        }

        Ok(())
    }

    // aarch64: the same property, through the same arch-neutral facade. `halt` is
    // `wfi`, which resumes on the next interrupt, and `tick_count` is driven by the
    // generic-timer ISR rather than the PIT. If the GIC or the timer re-arm were
    // broken, `wfi` would never resume and this would hang rather than fail — which is
    // acceptable here only because `boot::timer_selftest` has already proved delivery
    // at the right rate before the suite starts.
    #[cfg(target_arch = "aarch64")]
    {
        use crate::arch::time::tick_count;

        let before = tick_count();
        for _ in 0..5 {
            crate::arch::irq::halt();
        }
        let after = tick_count();

        if after <= before {
            return Err("tick counter did not advance across five halts");
        }
        Ok(())
    }
}

/// Run the shared, architecture-neutral page-table self-test.
///
/// The same function runs on the aarch64 boot path, where it is that port's acceptance
/// check. Running it here means a regression in the shared walker or in the x86_64
/// descriptor encoding is caught by the suite that actually exercises the kernel,
/// instead of only on the architecture being ported.
///
/// Covers the encodings whose failure modes are silent rather than faulting:
/// writable+NX and read-only. The uncached/Device cycle is aarch64-only — see
/// `mm::page_table::selftest` for why — so on this architecture the PCD path is
/// covered by `mm::mmio` via the VirtIO tests instead.
fn test_paging_selftest() -> Result<(), &'static str> {
    if crate::mm::page_table::selftest() {
        Ok(())
    } else {
        Err("mm::page_table::selftest reported a failure (see the [selftest] lines above)")
    }
}

/// Test the page table manager.
///
/// Verifies:
/// 1. The kernel is running on custom page tables (not Limine's)
/// 2. Kernel addresses translate correctly (HHDM + kernel image)
/// 3. Mapping a new page works and the data is accessible
/// 4. Unmapping a page works and translate returns None
/// 5. Creating and destroying a user address space doesn't leak frames
fn test_page_tables() -> Result<(), &'static str> {
    use crate::mm;
    use crate::mm::addr::{PhysAddr, VirtAddr};
    use crate::mm::page_table::{AddressSpace, PageFlags, kernel_address_space};

    // 1. Verify we're running on the kernel's own page tables rather than the
    // bootloader's. Read through the `arch::paging` facade rather than naming CR3:
    // the aarch64 analog is TTBR1_EL1, and the question — "is the live translation
    // root the one we built?" — is the same on both.
    let kernel_as = kernel_address_space();
    let live_root = crate::arch::paging::current_root();
    if live_root != kernel_as.root_phys().as_u64() {
        core::mem::forget(kernel_as);
        return Err("live translation root does not match the kernel address space");
    }

    // 2. Verify kernel HHDM addresses translate correctly.
    //
    // The physical address comes from the frame allocator rather than a constant. An
    // earlier version used 0x100000 — "1 MiB, should be in the USABLE range" — which is
    // true of a PC and false of QEMU `virt`, where RAM starts at 0x4000_0000 and 1 MiB
    // is an unbacked hole. That made this assert an x86 memory-map assumption while
    // appearing to test the walker, and it failed on aarch64 for a reason that had
    // nothing to do with paging. Asking the allocator is both portable and stronger:
    // the frame is known-usable by construction.
    let hhdm = mm::hhdm_offset();
    let test_phys = mm::frame::allocate_frame()
        .ok_or("test_page_tables: no free frame to probe the HHDM with")?;
    let test_virt = VirtAddr::new(test_phys.as_u64() + hhdm);
    let hhdm_result = kernel_as.translate(test_virt);
    mm::frame::deallocate_frame(test_phys);
    match hhdm_result {
        Some(resolved) => {
            // The resolved physical address should match (including page offset = 0).
            if resolved.as_u64() != test_phys.as_u64() {
                core::mem::forget(kernel_as);
                return Err("translate: HHDM address resolved to wrong physical address");
            }
        }
        None => {
            core::mem::forget(kernel_as);
            return Err("translate: HHDM address not mapped");
        }
    }

    // 3. Map a new page, write to it, read back.
    // Pick a virtual address in the kernel space that's unlikely to be mapped.
    // We'll use an address in the upper half but not in the HHDM or kernel image.
    // PML4 index 510, PDP index 0, PD index 0, PT index 0 → 0xFFFFFF0000000000
    let map_virt = VirtAddr::new(0xFFFF_FF00_0000_0000);
    let map_phys = mm::frame::allocate_frame()
        .ok_or("test_page_tables: failed to allocate frame for map test")?;

    // Map the page as writable
    kernel_as.map_page(map_virt, map_phys, PageFlags::PRESENT | PageFlags::WRITABLE);

    // Verify translate works for the newly mapped page
    match kernel_as.translate(map_virt) {
        Some(resolved) => {
            if resolved.as_u64() != map_phys.as_u64() {
                core::mem::forget(kernel_as);
                return Err("translate: mapped page resolved to wrong address");
            }
        }
        None => {
            core::mem::forget(kernel_as);
            return Err("translate: mapped page not found");
        }
    }

    // Write a magic value through the mapped virtual address and read it back.
    // SAFETY: we just mapped this page as writable, so the virtual address is valid.
    unsafe {
        let ptr = map_virt.as_u64() as *mut u64;
        core::ptr::write_volatile(ptr, 0xDEAD_BEEF_CAFE_BABE);
        let readback = core::ptr::read_volatile(ptr);
        if readback != 0xDEAD_BEEF_CAFE_BABE {
            core::mem::forget(kernel_as);
            return Err("mapped page: write/read mismatch");
        }
    }

    // 4. Unmap the page and verify translate returns None
    let unmapped_phys = kernel_as.unmap_page(map_virt);
    if unmapped_phys.is_none() {
        core::mem::forget(kernel_as);
        return Err("unmap_page returned None for a mapped page");
    }
    if unmapped_phys.unwrap().as_u64() != map_phys.as_u64() {
        core::mem::forget(kernel_as);
        return Err("unmap_page returned wrong physical address");
    }

    // After unmap, translate should return None
    if kernel_as.translate(map_virt).is_some() {
        core::mem::forget(kernel_as);
        return Err("translate returned Some after unmap");
    }

    // Free the physical frame we used for the test
    mm::frame::deallocate_frame(map_phys);

    // 5. Test user address space create/destroy doesn't leak frames
    let free_before = mm::frame::free_frame_count();

    // `new_user` takes the kernel space on x86_64, where a user root must copy the
    // kernel half by value, and takes nothing on aarch64, where a user space is an
    // independent TTBR0_EL1 tree with nothing to copy (8.4). The parameter is absent
    // there rather than ignored — see `AddressSpace::new_user`.
    #[cfg(target_arch = "x86_64")]
    let user_as = AddressSpace::new_user(&kernel_as);
    #[cfg(target_arch = "aarch64")]
    let user_as = AddressSpace::new_user();
    // Just creating a user address space allocates 1 frame (the PML4)
    let free_after_create = mm::frame::free_frame_count();
    if free_after_create >= free_before {
        core::mem::forget(kernel_as);
        return Err("new_user did not allocate any frames");
    }

    // Destroy it and verify frames are returned
    user_as.destroy();
    let free_after_destroy = mm::frame::free_frame_count();
    if free_after_destroy != free_before {
        core::mem::forget(kernel_as);
        return Err("destroy did not return all frames");
    }

    // Don't drop the kernel AddressSpace (it's a global handle, not owned).
    core::mem::forget(kernel_as);

    Ok(())
}

/// Test that the kernel heap grows dynamically when exhausted.
///
/// Allocates enough memory to exceed the initial 1 MiB heap, then verifies
/// that the heap grew (growth count > 0) and the allocation succeeded.
fn test_heap_growth() -> Result<(), &'static str> {
    use crate::mm;

    let initial_growth = mm::heap::growth_count();
    let initial_size = mm::heap::total_size();

    // Allocate a series of large blocks that will exceed 1 MiB total.
    // Each block is 128 KiB. 9 blocks = 1152 KiB > 1024 KiB initial heap.
    let mut blocks: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
    for _ in 0..9 {
        let block = alloc::vec![0xABu8; 128 * 1024];
        blocks.push(block);
    }

    // Verify all blocks are intact
    for block in &blocks {
        if block.len() != 128 * 1024 {
            return Err("heap growth: block size mismatch");
        }
        if block[0] != 0xAB || block[block.len() - 1] != 0xAB {
            return Err("heap growth: block content corrupted");
        }
    }

    // Verify the heap grew
    let final_growth = mm::heap::growth_count();
    if final_growth <= initial_growth {
        return Err("heap did not grow despite exceeding initial size");
    }

    let final_size = mm::heap::total_size();
    if final_size <= initial_size {
        return Err("heap total_size did not increase");
    }

    // Clean up — drop the blocks to free heap memory
    drop(blocks);

    Ok(())
}

/// Test the syscall/sysret infrastructure.
///
/// Verifies the complete ring 3 system call path:
/// 1. MSR configuration (EFER.SCE, STAR selectors, LSTAR entry, FMASK mask)
/// 2. Dispatch function (SYS_NULL returns 0, unknown returns -1)
/// 3. Full ring 3 round trip: spawns a task that transitions to ring 3 via
///    iretq, executes SYS_NULL via `syscall`, then SYS_TEST_COMPLETE to
///    report the result back to the kernel
///
/// **Runs on both architectures as of 8.10.** It was skipped on aarch64 as one of the
/// entries Phase 8 marked "retired by reframing rather than porting", on the accurate
/// grounds that half the x86 body verifies MSRs with no analogue and the ring-3 half's
/// counterpart is a boot self-test. Neither makes the *test* x86-specific: the property is
/// that the syscall entry mechanism is configured and its dispatcher behaves, and both
/// architectures have one. Each side asserts its own registers —
/// `arch::<arch>::syscall::test_syscall_round_trip` — and the aarch64 body's docs state
/// exactly which part of the x86 body it does not reproduce, and where that coverage
/// lives instead, rather than leaving a green line to imply equivalence.
fn test_syscall() -> Result<(), &'static str> {
    #[cfg(target_arch = "x86_64")]
    return crate::arch::x86_64::syscall::test_syscall_round_trip();
    #[cfg(target_arch = "aarch64")]
    return crate::arch::aarch64::syscall::test_syscall_round_trip();
}

/// Test the capability system: CSpace, handles, grant, and revoke.
///
/// Verifies:
/// 1. Creating a CSpace and inserting capabilities
/// 2. Looking up capabilities by handle returns correct type and rights
/// 3. Removing a capability increments generation (stale handle detection)
/// 4. Granting with reduced rights succeeds
/// 5. Granting with expanded rights fails (rights escalation)
/// 6. Granting without GRANT right fails
/// 7. Revoking cascades to all descendants
/// 8. Global object registry tracks reference counts
fn test_capabilities() -> Result<(), &'static str> {
    use crate::cap::{Capability, CapHandle, CapRights, CapType};
    use crate::cap::cspace::{CSpace, CapError};
    use crate::cap::object;

    // --- 1. CSpace creation and basic insert/lookup ---

    let mut cspace = CSpace::new();

    // Slot 0 should be the Null capability
    let null_cap = cspace.lookup(CapHandle::NULL)
        .map_err(|_| "lookup of NULL handle failed")?;
    if null_cap.cap_type != CapType::Null {
        return Err("slot 0 is not Null");
    }
    if null_cap.rights != CapRights::NONE {
        return Err("Null capability has non-zero rights");
    }

    // Insert a Memory capability with all rights
    let mem_cap = Capability {
        cap_type: CapType::Memory { base: 0x1000, page_count: 4 },
        rights: CapRights::ALL,
        parent: None,
    };
    let mem_handle = cspace.insert(mem_cap.clone())
        .map_err(|_| "insert Memory cap failed")?;

    // Lookup should return the same capability
    let looked_up = cspace.lookup(mem_handle)
        .map_err(|_| "lookup Memory cap failed")?;
    if looked_up.cap_type != (CapType::Memory { base: 0x1000, page_count: 4 }) {
        return Err("looked up Memory cap has wrong type");
    }
    if looked_up.rights != CapRights::ALL {
        return Err("looked up Memory cap has wrong rights");
    }

    // --- 2. Insert an endpoint capability ---

    let ep_cap = Capability {
        cap_type: CapType::Endpoint { endpoint_id: 42, badge: 0 },
        rights: CapRights::READ | CapRights::WRITE | CapRights::GRANT,
        parent: None,
    };
    let ep_handle = cspace.insert(ep_cap)
        .map_err(|_| "insert Endpoint cap failed")?;

    // Verify it's at a different index than the Memory cap
    if ep_handle.index() == mem_handle.index() {
        return Err("endpoint and memory caps have same index");
    }

    // Active count should be 2 (not counting the Null slot)
    if cspace.active_count() != 2 {
        return Err("active_count should be 2 after two inserts");
    }

    // --- 3. Remove and stale generation detection ---

    let removed = cspace.remove(mem_handle)
        .map_err(|_| "remove Memory cap failed")?;
    if removed.cap_type != (CapType::Memory { base: 0x1000, page_count: 4 }) {
        return Err("removed cap has wrong type");
    }

    // The old handle should now be stale (generation mismatch)
    match cspace.lookup(mem_handle) {
        Err(CapError::StaleGeneration) => { /* expected */ }
        Ok(_) => return Err("stale handle lookup should have failed"),
        Err(_) => return Err("stale handle returned unexpected error"),
    }

    // Inserting a new cap should reuse the freed slot
    let new_cap = Capability {
        cap_type: CapType::Irq { irq_number: 5 },
        rights: CapRights::READ | CapRights::MANAGE,
        parent: None,
    };
    let irq_handle = cspace.insert(new_cap)
        .map_err(|_| "insert IRQ cap failed")?;

    // It should reuse index 1 (the freed Memory slot), but with generation 1
    if irq_handle.index() != mem_handle.index() {
        return Err("insert did not reuse freed slot");
    }
    if irq_handle.generation() != mem_handle.generation() + 1 {
        return Err("reused slot generation not incremented");
    }

    // --- 4. Grant with reduced rights ---

    // First, create a fresh capability with GRANT right for the grant test
    let grant_source = Capability {
        cap_type: CapType::Memory { base: 0x2000, page_count: 8 },
        rights: CapRights::ALL,
        parent: None,
    };
    let source_handle = cspace.insert(grant_source)
        .map_err(|_| "insert grant source failed")?;

    // Grant with reduced rights (READ + WRITE only, no EXECUTE/GRANT/MANAGE)
    let reduced_rights = CapRights::READ | CapRights::WRITE;
    let derived_handle = cspace.grant(source_handle, reduced_rights)
        .map_err(|_| "grant with reduced rights failed")?;

    // Verify the derived capability
    let derived = cspace.lookup(derived_handle)
        .map_err(|_| "lookup derived cap failed")?;
    if derived.rights != reduced_rights {
        return Err("derived cap has wrong rights");
    }
    if derived.cap_type != (CapType::Memory { base: 0x2000, page_count: 8 }) {
        return Err("derived cap has wrong type");
    }
    if derived.parent != Some(source_handle) {
        return Err("derived cap parent does not match source");
    }

    // --- 5. Grant with expanded rights should fail ---

    // Try to grant with rights the source doesn't have — but wait, source
    // has ALL. So let's use the derived cap (which only has READ|WRITE and
    // no GRANT right) to test both escalation and no-grant-right errors.

    // The derived cap doesn't have GRANT, so granting from it should fail
    match cspace.grant(derived_handle, CapRights::READ) {
        Err(CapError::NoGrantRight) => { /* expected */ }
        Ok(_) => return Err("grant without GRANT right should have failed"),
        Err(e) => {
            let _ = e;
            return Err("grant without GRANT right returned unexpected error");
        }
    }

    // Create a cap with GRANT but limited other rights, then try to escalate
    let limited_cap = Capability {
        cap_type: CapType::Process { pid: 1 },
        rights: CapRights::READ | CapRights::GRANT,
        parent: None,
    };
    let limited_handle = cspace.insert(limited_cap)
        .map_err(|_| "insert limited cap failed")?;

    // Try to grant WRITE (which the limited cap doesn't have)
    match cspace.grant(limited_handle, CapRights::READ | CapRights::WRITE) {
        Err(CapError::RightsEscalation) => { /* expected */ }
        Ok(_) => return Err("rights escalation should have been rejected"),
        Err(_) => return Err("rights escalation returned unexpected error"),
    }

    // Granting with equal or fewer rights should work
    let sub_handle = cspace.grant(limited_handle, CapRights::READ)
        .map_err(|_| "grant with equal rights failed")?;
    let sub = cspace.lookup(sub_handle)
        .map_err(|_| "lookup sub-granted cap failed")?;
    if sub.rights != CapRights::READ {
        return Err("sub-granted cap has wrong rights");
    }

    // --- 6. Revocation cascades to descendants ---

    // Build a chain: root -> child -> grandchild
    let root_cap = Capability {
        cap_type: CapType::Endpoint { endpoint_id: 99, badge: 0 },
        rights: CapRights::ALL,
        parent: None,
    };
    let root_handle = cspace.insert(root_cap)
        .map_err(|_| "insert root cap failed")?;

    let child_handle = cspace.grant(root_handle, CapRights::READ | CapRights::WRITE | CapRights::GRANT)
        .map_err(|_| "grant child cap failed")?;

    let grandchild_handle = cspace.grant(child_handle, CapRights::READ | CapRights::GRANT)
        .map_err(|_| "grant grandchild cap failed")?;

    // All three should be lookupable
    cspace.lookup(root_handle).map_err(|_| "root lookup before revoke failed")?;
    cspace.lookup(child_handle).map_err(|_| "child lookup before revoke failed")?;
    cspace.lookup(grandchild_handle).map_err(|_| "grandchild lookup before revoke failed")?;

    let count_before = cspace.active_count();

    // Revoke the root — should cascade to child and grandchild
    cspace.revoke(root_handle).map_err(|_| "revoke failed")?;

    // All three should now be gone
    if cspace.lookup(root_handle).is_ok() {
        return Err("root still accessible after revoke");
    }
    if cspace.lookup(child_handle).is_ok() {
        return Err("child still accessible after revoke");
    }
    if cspace.lookup(grandchild_handle).is_ok() {
        return Err("grandchild still accessible after revoke");
    }

    // Active count should have decreased by 3
    let count_after = cspace.active_count();
    if count_before - count_after != 3 {
        return Err("revoke did not remove exactly 3 capabilities");
    }

    // --- 7. Global object registry ---

    let initial_count = object::object_count();

    let obj_id = object::register(CapType::Endpoint { endpoint_id: 100, badge: 0 });
    if object::object_count() != initial_count + 1 {
        return Err("object registry count not incremented after register");
    }

    // Add a reference (simulating another cap pointing to the same object)
    object::add_ref(obj_id);

    // Release once — should not destroy (ref_count was 2, now 1)
    if object::release(obj_id) {
        return Err("object destroyed with ref_count > 0");
    }
    if object::object_count() != initial_count + 1 {
        return Err("object removed despite remaining references");
    }

    // Release again — should destroy (ref_count drops to 0)
    if !object::release(obj_id) {
        return Err("object not destroyed when ref_count hit 0");
    }
    if object::object_count() != initial_count {
        return Err("object registry count not decremented after destroy");
    }

    // Lookup destroyed object should return None
    if object::lookup(obj_id).is_some() {
        return Err("destroyed object still in registry");
    }

    Ok(())
}

/// Test the process abstraction: create, inspect, and destroy.
///
/// Verifies:
/// 1. Kernel process (PID 0) exists and owns boot-time tasks
/// 2. Creating a new process allocates an address space and CSpace
/// 3. Process list reflects the new process
/// 4. Destroying a process frees all associated resources
/// 5. Frame count is stable across create/destroy cycles (no leaks)
///
/// **Portable as of Phase 8.5d**, when `mod process` un-gated. Every assertion here is
/// about the table and the frame accounting, both architecture-neutral; the one thing
/// that differs underneath is what `create_process` allocates — an x86 PML4 with the
/// kernel half copied in, or an empty aarch64 `TTBR0_EL1` root — and the leak check
/// covers either. It is a *stronger* check on aarch64, where a space also claims an ASID:
/// six create/destroy cycles that balanced frames but leaked roots would still show up
/// here, and the ASID recycling itself is covered by `mm::page_table::user_selftest`.
fn test_process() -> Result<(), &'static str> {
    use crate::process;
    use crate::mm;

    // 1. Verify kernel process exists
    let procs = process::process_list();
    let kernel = procs.iter().find(|p| p.pid == process::ProcessId::KERNEL);
    if kernel.is_none() {
        return Err("kernel process (PID 0) not found");
    }
    let kernel = kernel.unwrap();
    if kernel.task_count == 0 {
        return Err("kernel process has no tasks");
    }

    // 2. Create a new process and verify resources are allocated
    let free_before = mm::frame::free_frame_count();
    let initial_proc_count = process::process_count();

    let (pid, _cap_handle) = process::create_process("test-proc", None);

    // Verify the process was created
    if process::process_count() != initial_proc_count + 1 {
        return Err("process count did not increase after create");
    }

    // Creating a process allocates at least 1 frame (the PML4 for the
    // user address space). Verify free count decreased.
    let free_after_create = mm::frame::free_frame_count();
    if free_after_create >= free_before {
        return Err("create_process did not allocate any frames");
    }

    // 3. Verify the process appears in the process list
    let procs = process::process_list();
    let new_proc = procs.iter().find(|p| p.pid == pid);
    if new_proc.is_none() {
        return Err("new process not found in process list");
    }
    let new_proc = new_proc.unwrap();
    if new_proc.name != "test-proc" {
        return Err("new process has wrong name");
    }

    // 4. Destroy the process and verify resources are freed
    if !process::destroy_process(pid) {
        return Err("destroy_process returned false");
    }

    // After destroy, the process should be gone from the list
    let procs = process::process_list();
    if procs.iter().any(|p| p.pid == pid) {
        return Err("destroyed process still in process list");
    }

    // 5. Verify frame count is restored (no leaks)
    let free_after_destroy = mm::frame::free_frame_count();
    if free_after_destroy != free_before {
        return Err("frame leak: free count not restored after destroy");
    }

    // Run multiple create/destroy cycles to stress-test for leaks
    for i in 0..5 {
        let free_loop_before = mm::frame::free_frame_count();
        let (loop_pid, _) = process::create_process("loop-test", None);
        if !process::destroy_process(loop_pid) {
            return Err("destroy in loop failed");
        }
        let free_loop_after = mm::frame::free_frame_count();
        if free_loop_after != free_loop_before {
            let _ = i;
            return Err("frame leak in create/destroy loop");
        }
    }

    // Verify the kernel process cannot be destroyed
    if process::destroy_process(process::ProcessId::KERNEL) {
        return Err("kernel process should not be destroyable");
    }

    Ok(())
}

/// Test synchronous IPC: send/receive, call/reply, badge delivery.
///
/// Verifies:
/// 1. Two kernel tasks can exchange messages via an endpoint
/// 2. Sender blocks until receiver calls receive (rendezvous semantics)
/// 3. Badge is correctly delivered to receiver
/// 4. Call/reply pattern: caller blocks, server receives + replies, caller unblocks
/// 5. Endpoint create/destroy lifecycle
fn test_ipc() -> Result<(), &'static str> {
    use core::sync::atomic::{AtomicU64, AtomicBool, Ordering};
    use crate::ipc;
    use crate::sched;

    // ---- Part 1: Basic send/receive ----

    /// Shared state for the send/receive test.
    static SEND_RECV_EP: AtomicU64 = AtomicU64::new(0);
    static RECV_WORD0: AtomicU64 = AtomicU64::new(0);
    static RECV_WORD1: AtomicU64 = AtomicU64::new(0);
    static RECV_BADGE: AtomicU64 = AtomicU64::new(0);
    static RECV_DONE: AtomicBool = AtomicBool::new(false);

    /// Sender task: sends a message with a badge.
    fn sender_task() {
        let ep_id = SEND_RECV_EP.load(Ordering::SeqCst);
        let msg = crate::ipc::IpcMessage::new([0xDEAD, 0xBEEF, 0, 0]);
        crate::ipc::ipc_send(ep_id, msg, 42).expect("send failed");
    }

    /// Receiver task: receives a message and stores the result in globals.
    fn receiver_task() {
        let ep_id = SEND_RECV_EP.load(Ordering::SeqCst);
        let msg = crate::ipc::ipc_receive(ep_id).expect("receive failed");
        RECV_WORD0.store(msg.words[0], Ordering::SeqCst);
        RECV_WORD1.store(msg.words[1], Ordering::SeqCst);
        RECV_BADGE.store(msg.badge, Ordering::SeqCst);
        RECV_DONE.store(true, Ordering::SeqCst);
    }

    // Create an endpoint
    let ep_id = ipc::create_endpoint("test-ep");
    SEND_RECV_EP.store(ep_id, Ordering::SeqCst);
    RECV_DONE.store(false, Ordering::SeqCst);
    RECV_WORD0.store(0, Ordering::SeqCst);
    RECV_WORD1.store(0, Ordering::SeqCst);
    RECV_BADGE.store(0, Ordering::SeqCst);

    // Spawn receiver first (it will block waiting for a sender)
    sched::spawn("ipc-recv", receiver_task);
    // Spawn sender (it will find the blocked receiver and deliver immediately,
    // or block until the receiver arrives)
    sched::spawn("ipc-send", sender_task);

    // Yield to let both tasks run
    for _ in 0..10_000 {
        if RECV_DONE.load(Ordering::SeqCst) {
            break;
        }
        sched::yield_now();
    }

    if !RECV_DONE.load(Ordering::SeqCst) {
        return Err("IPC send/receive: timed out");
    }
    if RECV_WORD0.load(Ordering::SeqCst) != 0xDEAD {
        return Err("IPC send/receive: word[0] mismatch");
    }
    if RECV_WORD1.load(Ordering::SeqCst) != 0xBEEF {
        return Err("IPC send/receive: word[1] mismatch");
    }
    if RECV_BADGE.load(Ordering::SeqCst) != 42 {
        return Err("IPC send/receive: badge mismatch");
    }

    // ---- Part 2: Call/reply (RPC pattern) ----

    static CALL_REPLY_EP: AtomicU64 = AtomicU64::new(0);
    static CALL_RESULT: AtomicU64 = AtomicU64::new(0);
    static CALL_DONE: AtomicBool = AtomicBool::new(false);

    /// Client task: sends a "call" with a number and expects the square back.
    fn client_task() {
        let ep_id = CALL_REPLY_EP.load(Ordering::SeqCst);
        let msg = crate::ipc::IpcMessage::new([7, 0, 0, 0]); // "compute square of 7"
        let reply = crate::ipc::ipc_call(ep_id, msg, 0).expect("call failed");
        CALL_RESULT.store(reply.words[0], Ordering::SeqCst);
        CALL_DONE.store(true, Ordering::SeqCst);
    }

    /// Server task: receives a call, computes the square, and replies.
    fn server_task() {
        let ep_id = CALL_REPLY_EP.load(Ordering::SeqCst);
        let request = crate::ipc::ipc_receive(ep_id).expect("server receive failed");
        let value = request.words[0];
        let reply_token = request.reply_token;

        // Compute and reply
        let reply = crate::ipc::IpcMessage::new([value * value, 0, 0, 0]);
        crate::ipc::ipc_reply(ep_id, reply_token, reply).expect("reply failed");
    }

    let call_ep = ipc::create_endpoint("test-call");
    CALL_REPLY_EP.store(call_ep, Ordering::SeqCst);
    CALL_DONE.store(false, Ordering::SeqCst);
    CALL_RESULT.store(0, Ordering::SeqCst);

    // Spawn server first so it's ready to receive
    sched::spawn("ipc-server", server_task);
    // Spawn client that will call the server
    sched::spawn("ipc-client", client_task);

    for _ in 0..10_000 {
        if CALL_DONE.load(Ordering::SeqCst) {
            break;
        }
        sched::yield_now();
    }

    if !CALL_DONE.load(Ordering::SeqCst) {
        return Err("IPC call/reply: timed out");
    }
    if CALL_RESULT.load(Ordering::SeqCst) != 49 {
        return Err("IPC call/reply: expected 49 (7*7), got wrong value");
    }

    // ---- Part 3: Endpoint lifecycle ----

    // Destroy the test endpoints
    if !ipc::destroy_endpoint(ep_id) {
        return Err("destroy_endpoint failed for send/recv endpoint");
    }
    if !ipc::destroy_endpoint(call_ep) {
        return Err("destroy_endpoint failed for call/reply endpoint");
    }

    // Sending to a destroyed endpoint should fail
    let msg = ipc::IpcMessage::new([0, 0, 0, 0]);
    match ipc::ipc_send(ep_id, msg, 0) {
        Err(ipc::IpcError::InvalidEndpoint) => { /* expected */ }
        Ok(_) => return Err("send to destroyed endpoint should fail"),
        Err(_) => return Err("send to destroyed endpoint returned wrong error"),
    }

    Ok(())
}

// ============================================================
//  test_audit — Audit logging ring buffer
// ============================================================

/// Test the audit logging subsystem.
///
/// Verifies that:
/// 1. Events are logged and can be retrieved
/// 2. Sequence numbers are monotonically increasing
/// 3. Timestamps are non-decreasing
/// 4. Capability operations produce correctly-typed audit entries
/// 5. The total event count increments properly
fn test_audit() -> Result<(), &'static str> {
    use crate::audit;
    use crate::audit::AuditOp;
    use crate::cap::{Capability, CapRights, CapType};
    use crate::cap::cspace::CSpace;

    // Take a snapshot of current state so we only examine events from this test.
    let seq_before = audit::current_seq();
    let count_before = audit::total_event_count();

    // --- Part 1: Verify that CSpace operations generate audit events ---

    let mut cspace = CSpace::new();

    // Insert a capability — should generate a CapCreate event
    let mem_cap = Capability {
        cap_type: CapType::Memory { base: 0xBEEF_0000, page_count: 8 },
        rights: CapRights::READ | CapRights::WRITE | CapRights::GRANT,
        parent: None,
    };
    let handle = cspace.insert(mem_cap)
        .map_err(|_| "audit test: failed to insert capability")?;

    // Grant a derived capability — should generate CapGrant + CapCreate events
    let _child = cspace.grant(handle, CapRights::READ)
        .map_err(|_| "audit test: failed to grant capability")?;

    // Revoke the parent — should generate a CapRevoke event
    cspace.revoke(handle)
        .map_err(|_| "audit test: failed to revoke capability")?;

    // --- Part 2: Verify that IPC operations generate audit events ---

    let ep_id = crate::ipc::create_endpoint("audit-test");

    // We can't do a full send/receive without two tasks, but ipc_send
    // logs before the blocking decision, so the audit event is recorded
    // even though the send will queue and eventually... let's just create
    // an endpoint to trigger the create path. The IPC audit events were
    // already exercised by test_ipc above; we just verify the count grows.

    crate::ipc::destroy_endpoint(ep_id);

    // --- Part 3: Verify events were recorded ---

    let count_after = audit::total_event_count();
    let new_events = count_after - count_before;

    // We expect at minimum: CapCreate (insert) + CapGrant + CapCreate (grant's insert)
    // + CapRevoke = 4 cap events. The exact number may be higher if IPC tests
    // above also generated events, but we should have at least 4 from our
    // cap operations.
    if new_events < 4 {
        return Err("audit: fewer than 4 events generated by cap operations");
    }

    // --- Part 4: Verify the last entries have valid fields ---

    let entries = audit::last_entries(new_events as usize);
    if entries.is_empty() {
        return Err("audit: last_entries returned empty after logging events");
    }

    // Sequence numbers must be monotonically increasing
    for pair in entries.windows(2) {
        if pair[1].seq <= pair[0].seq {
            return Err("audit: sequence numbers not monotonically increasing");
        }
    }

    // Timestamps must be *stamped*, not merely non-decreasing.
    //
    // The ordering check below cannot catch an unstamped log: these four events happen
    // microseconds apart, well inside one 10 ms tick, so every timestamp is equal on a
    // healthy run and `later < earlier` is never true. That is exactly the state
    // aarch64 shipped in — `entry.timestamp` was assigned under
    // `#[cfg(target_arch = "x86_64")]`, so every entry read 0 and this loop passed
    // while the audit log carried no time at all. A tamper-evident record with no
    // timestamps is worth failing over, and only this check would notice.
    if entries.iter().all(|e| e.timestamp == 0) {
        return Err("audit: every entry has timestamp 0 — the log is not being stamped");
    }

    // Timestamps must be non-decreasing (they could be equal within the same tick)
    for pair in entries.windows(2) {
        if pair[1].timestamp < pair[0].timestamp {
            return Err("audit: timestamps not non-decreasing");
        }
    }

    // All entries from our test should have seq >= seq_before
    for entry in &entries {
        if entry.seq < seq_before {
            return Err("audit: entry has seq below expected range");
        }
    }

    // --- Part 5: Find our specific events in the log ---

    // Look for at least one CapCreate, one CapGrant, and one CapRevoke
    // among entries with seq >= seq_before.
    let our_entries: alloc::vec::Vec<_> = entries.iter()
        .filter(|e| e.seq >= seq_before)
        .collect();

    let has_create = our_entries.iter().any(|e| e.operation == AuditOp::CapCreate);
    let has_grant = our_entries.iter().any(|e| e.operation == AuditOp::CapGrant);
    let has_revoke = our_entries.iter().any(|e| e.operation == AuditOp::CapRevoke);

    if !has_create {
        return Err("audit: no CapCreate event found");
    }
    if !has_grant {
        return Err("audit: no CapGrant event found");
    }
    if !has_revoke {
        return Err("audit: no CapRevoke event found");
    }

    // Verify the CapCreate event has the correct capability type
    let create_entry = our_entries.iter()
        .find(|e| e.operation == AuditOp::CapCreate)
        .unwrap();
    match create_entry.cap_type {
        CapType::Memory { base: 0xBEEF_0000, page_count: 8 } => { /* correct */ }
        _ => return Err("audit: CapCreate event has wrong cap_type"),
    }

    // --- Part 6: Verify current_seq advanced ---

    let seq_after = audit::current_seq();
    if seq_after <= seq_before {
        return Err("audit: current_seq did not advance");
    }

    Ok(())
}

// ============================================================
//  test_userspace_init — First userspace process
// ============================================================

/// Test the init process: a ring 3 process communicating with the kernel via IPC.
///
/// This is the capstone test for Phase 2. It verifies:
/// 1. Init process boots in ring 3 with its own address space
/// 2. Init sends IPC messages to the kernel via syscall
/// 3. The kernel-side server receives the messages
/// 4. Timer preemption works on the init process
///
/// **Portable as of Phase 8.5d.** `process::init` gained an aarch64 payload and
/// trampoline; what this test asserts — that userspace-originated IPC reaches a kernel
/// task, repeatedly — is the same on both. It is the one EL0 test here whose payload is
/// *written into a page by the kernel* rather than staged by the build, so it covers a
/// path `test_server_spawn` does not.
fn test_userspace_init() -> Result<(), &'static str> {
    use crate::process;

    // Start the init process (creates process, maps pages, spawns tasks)
    process::init::start();

    // Yield repeatedly to let the init process and server run.
    // The init process sends messages and yields between each one.
    // We need enough yields for the scheduler to cycle through:
    // init task → server task → back to us.
    for _ in 0..500 {
        crate::sched::yield_now();

        // Check early if the server has received messages
        if process::init::server_message_count() >= 3 {
            break;
        }
    }

    // Verify the server received at least one message
    if !process::init::server_has_received() {
        return Err("init server never received a message from userspace");
    }

    let count = process::init::server_message_count();
    if count < 2 {
        return Err("init server received fewer than 2 messages");
    }

    Ok(())
}

// ============================================================
//  VirtIO discovery + PCI bus enumeration (Phase 3.0; seam rebuilt in 8.1)
// ============================================================

/// Magic in sector 0 of the scratch disk, written by `xtask::ensure_scratch_disk`.
///
/// Kept in sync with `SCRATCH_SIGNATURE` there.
const SCRATCH_SIGNATURE: &[u8] = b"THEMELIOS-SCRATCH-V1";

/// Find the scratch disk — the one block device these tests may destroy.
///
/// Identifies it by **content**, never by position. The SquashFS root is found by its
/// `hsqs` magic and the ext2 volume by 0xEF53; before 8.1 the scratch disk alone was
/// found by being "the first block device", which silently coupled the kernel's
/// discovery order to the order `xtask` passes `-device` arguments.
///
/// That coupling is not portable. QEMU `virt` maps `-device` arguments to virtio-mmio
/// slots with *decreasing* base addresses, so a kernel scanning slots upward sees the
/// scratch disk **last**, and "the first block device" becomes the ext2 data volume —
/// at which point the sector-10 and sector-20 writes below land in ext2 metadata and
/// the failures appear, several sub-phases later, as ext2 bugs.
///
/// Probing for a signature removes the coupling entirely: these tests are correct on any
/// platform, in any enumeration order.
fn open_scratch_disk() -> Result<crate::drivers::virtio::blk::VirtioBlk, &'static str> {
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;

    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut sec0 = [0u8; 512];
        if blk.read_blocks(0, &mut sec0).is_err() {
            continue;
        }
        if sec0.starts_with(SCRATCH_SIGNATURE) {
            return Ok(blk);
        }
    }
    Err("no scratch disk found (sector 0 signature absent on every block device)")
}

/// Device discovery returns the expected *set* of devices, and the helpers agree.
///
/// The committed baseline for sub-phase 8.1, which replaced seventeen open-coded PCI
/// walks with a seam. A green suite alone does not show the seam returns what the walk
/// did: most tests take the first device of a kind and would pass against a truncated
/// list.
///
/// **This asserts the multiset, deliberately not the sequence.** An earlier version
/// pinned the order as `[block, block, block, net]`, which is what amd64's PCI walk
/// yields — but QEMU `virt` maps `-device` arguments to virtio-mmio slots with
/// *decreasing* base addresses, so a kernel scanning slots upward observes the reverse.
/// A sequence assertion would therefore have been satisfiable on both architectures only
/// by scanning slots downward, which is a QEMU-specific hack and is directly contrary to
/// 8.3's instruction to treat slot index as meaningless. The assertion would have
/// rewarded the wrong implementation.
///
/// Order is not a property the seam owes its callers in any case. What it owes them is
/// that the set is complete and the by-kind helpers agree with the full enumeration —
/// and, since 8.1, that no caller has to care about position: destructive tests find
/// their disk by signature (see `open_scratch_disk`).
fn test_virtio_discovery() -> Result<(), &'static str> {
    let devs = virtio::discovery::devices();

    let blocks = devs.iter().filter(|d| d.kind() == VirtioKind::Block).count();
    let nets = devs.iter().filter(|d| d.kind() == VirtioKind::Net).count();
    let others = devs.len() - blocks - nets;

    // The harness attaches, in command-line order: the scratch disk, the SquashFS root,
    // the ext2 data volume, and one NIC (`xtask::cmd_test`). Only the multiset is
    // asserted — see the note above on why the sequence is not.
    if blocks != 3 || nets != 1 || others != 0 {
        // Print what was actually found before failing. A bare "expected 3 block + 1 net"
        // tells a maintainer who added a disk what was expected but not what is there,
        // which invites editing the constant rather than reading why it moved.
        crate::println!("  [discovery] found: {}", virtio::discovery::describe());
        return Err("VirtIO device set is not 3 block + 1 net (observed set printed above)");
    }

    // The by-kind helpers must agree with the full enumeration: those are what the
    // seventeen rewritten call sites actually use.
    if virtio::devices_of_kind(VirtioKind::Block).len() != blocks {
        return Err("devices_of_kind(Block) disagrees with devices()");
    }
    if virtio::devices_of_kind(VirtioKind::Net).len() != nets {
        return Err("devices_of_kind(Net) disagrees with devices()");
    }
    match virtio::first_of_kind(VirtioKind::Block) {
        Some(d) if d.kind() == VirtioKind::Block => {}
        _ => return Err("first_of_kind(Block) did not return a block device"),
    }

    // Classification is keyed on the VirtIO device type, not the PCI class code. A class
    // code cannot tell virtio-blk from virtio-scsi (both are mass storage), so a
    // regression here would silently hand a SCSI device to the block driver.
    if virtio::devices_of_kind(VirtioKind::Other(8)).iter().count() != 0 {
        return Err("a virtio-scsi device was discovered; the harness attaches none");
    }

    Ok(())
}

/// Test PCI bus enumeration.
///
/// The scan already ran during boot (in `kmain`), so the global registry is populated.
/// This verifies:
/// 1. At least one PCI device was discovered (QEMU always exposes a host bridge and
///    other Q35 defaults)
/// 2. A VirtIO device (vendor 0x1AF4) is present — QEMU is launched with a VirtIO disk
/// 3. The VirtIO device has at least one implemented BAR with a non-zero size
///
/// This is the one test that legitimately still speaks PCI: it tests the *bus walk*,
/// not the VirtIO seam above it, and it is the only remaining caller of
/// `devices_by_vendor` and the only reader of `dev.bars`. 8.3 reframes it, since aarch64
/// has no port-I/O config mechanism to walk.
#[cfg(target_arch = "x86_64")]
fn test_pci_scan() -> Result<(), &'static str> {
    // This test walks the bus itself, so it is the one place that still names PCI.
    use crate::drivers::pci;

    // QEMU's Q35 machine always exposes at least the host bridge and an ISA
    // bridge, so an empty list means config-space access is broken.
    if pci::device_count() == 0 {
        return Err("PCI scan found no devices");
    }

    // The test harness launches QEMU with a VirtIO block disk attached, so we
    // must find at least one VirtIO-vendor device.
    let virtio = pci::devices_by_vendor(pci::VIRTIO_VENDOR_ID);
    if virtio.is_empty() {
        return Err("no VirtIO devices found (expected an attached VirtIO disk)");
    }

    // At least one VirtIO device should advertise a usable BAR window — the
    // transport layer (3.1) needs this to reach the device's registers.
    let has_bar = virtio
        .iter()
        .any(|dev| dev.bars.iter().any(|bar| bar.size != 0));
    if !has_bar {
        return Err("VirtIO device has no implemented BAR");
    }

    Ok(())
}

// ============================================================
//  test_virtio_transport — VirtIO PCI transport (Phase 3.1)
// ============================================================

/// Test the VirtIO PCI transport end to end (short of a real I/O request).
///
/// Finds the attached VirtIO block device on the PCI bus, then exercises the
/// full bring-up path the block driver will rely on:
/// 1. Capability discovery + MMIO mapping (`VirtioTransport::init`)
/// 2. The reset → ACKNOWLEDGE → DRIVER handshake
/// 3. Feature negotiation (VIRTIO_F_VERSION_1)
/// 4. Virtqueue allocation and programming (`setup_queue`)
/// 5. DRIVER_OK
///
/// If any step fails, the device wouldn't be drivable, so this is a strong
/// signal that 3.1 works before the block read/write path (3.2) is built.
fn test_virtio_transport() -> Result<(), &'static str> {
    // The trait is in scope for its methods; the concrete transport is never named —
    // which is the point of 8.2. When 8.3 adds virtio-mmio, this test exercises it with
    // no change beyond being un-skipped.
    use crate::drivers::virtio::VirtioTransport;

    let blk = virtio::first_of_kind(VirtioKind::Block).ok_or("no VirtIO block device")?;

    // Open the transport through the discovery seam, then reset / ACK + DRIVER.
    let transport = blk
        .open_transport()
        .map_err(|_| "opening the VirtIO transport failed")?;

    // Negotiate features — we want nothing device-specific here, just the
    // mandatory VERSION_1 bit.
    transport
        .negotiate_features(0)
        .map_err(|_| "feature negotiation failed")?;

    // The device must expose at least one virtqueue.
    if transport.num_queues() == 0 {
        return Err("device reports zero virtqueues");
    }

    // Allocate and program virtqueue 0.
    let _queue = transport
        .setup_queue(0)
        .map_err(|_| "virtqueue setup failed")?;

    // Announce the driver is ready.
    transport.set_driver_ok();

    Ok(())
}

/// Fault-injection for the VirtIO queue-failure paths.
///
/// A healthy QEMU device always completes, so the timeout and desynchronisation
/// handling is otherwise dead code in the suite — which is how an earlier version of
/// it shipped a silent data-corruption path that every green run missed. The
/// assertions live next to the code under test (`virtio::test_queue_failure_paths`);
/// this drives them from the suite.
fn test_virtio_queue_failure() -> Result<(), &'static str> {
    crate::drivers::virtio::test_queue_failure_paths()
}

// ============================================================
//  test_virtio_blk — VirtIO block driver round-trip (Phase 3.2)
// ============================================================

/// Test the VirtIO-blk driver and the block device registry.
///
/// Brings up the attached virtio-blk disk, registers it, then exercises the
/// `BlockDevice` interface end to end:
/// 1. Registry lookup returns the device with a sane capacity
/// 2. Single-sector write-then-read-back returns identical data
/// 3. Multi-sector (3-sector) round-trip works
/// 4. A request past the end of the device is rejected with OutOfRange
/// 5. Bad (non-sector-multiple) buffer length is rejected
fn test_virtio_blk() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use alloc::vec;
    use crate::drivers::{block};
    use crate::drivers::block::BlockError;

    // The scratch disk, identified by its signature — this test writes, so it must not
    // take whichever block device happens to enumerate first.
    let blk = open_scratch_disk()?;

    // Register it and fetch it back through the registry.
    let index = block::register("virtio-blk0", Box::new(blk));
    let device = block::get(index).ok_or("registry lookup failed")?;

    let block_size = device.block_size() as usize;
    if block_size != 512 {
        return Err("unexpected block size (expected 512)");
    }
    let capacity = device.block_count();
    if capacity == 0 {
        return Err("device reports zero capacity");
    }

    // --- 1. Single-sector write/read round-trip ---
    let mut write_buf = vec![0u8; block_size];
    for (i, b) in write_buf.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xA5;
    }
    device
        .write_blocks(10, &write_buf)
        .map_err(|_| "single-sector write failed")?;

    let mut read_buf = vec![0u8; block_size];
    device
        .read_blocks(10, &mut read_buf)
        .map_err(|_| "single-sector read failed")?;
    if read_buf != write_buf {
        return Err("single-sector round-trip data mismatch");
    }

    // --- 2. Multi-sector round-trip (3 sectors) ---
    let mut multi_write = vec![0u8; block_size * 3];
    for (i, b) in multi_write.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    device
        .write_blocks(20, &multi_write)
        .map_err(|_| "multi-sector write failed")?;
    let mut multi_read = vec![0u8; block_size * 3];
    device
        .read_blocks(20, &mut multi_read)
        .map_err(|_| "multi-sector read failed")?;
    if multi_read != multi_write {
        return Err("multi-sector round-trip data mismatch");
    }

    // --- 3. Out-of-range request is rejected ---
    let mut oob = vec![0u8; block_size];
    match device.read_blocks(capacity, &mut oob) {
        Err(BlockError::OutOfRange) => {}
        _ => return Err("out-of-range read should return OutOfRange"),
    }

    // --- 4. Bad buffer length is rejected ---
    let mut bad = vec![0u8; block_size - 1];
    match device.read_blocks(0, &mut bad) {
        Err(BlockError::BadBufferLength) => {}
        _ => return Err("non-sector-multiple buffer should be rejected"),
    }

    // --- 5. Flush succeeds ---
    device.flush().map_err(|_| "flush failed")?;

    Ok(())
}

// ============================================================
//  test_shared_memory — Shared memory regions (Phase 3.3)
// ============================================================

/// Test shared memory region allocation and mapping into an address space.
///
/// Verifies:
/// 1. A region can be allocated and is zeroed and page-sized
/// 2. The kernel can read/write it via the HHDM
/// 3. It can be mapped into a (user) address space, and `translate` resolves
///    each mapped page to the correct physical frame (the basis for handing a
///    block-transfer window to a ring-3 filesystem server)
/// Arch-neutral since 8.4c. The old restriction — *"step 3 maps the region into a user
/// address space, which on aarch64 would mean TTBR0, deliberately parked at 0 since
/// 7.1"* — expired twice over: 8.4a gave aarch64 real `TTBR0_EL1` user spaces with an
/// empty low half, and this test never activates the space anyway. It builds the tree and
/// calls `translate`, which is a pure table walk needing no `TTBR0` at all.
fn test_shared_memory() -> Result<(), &'static str> {
    use crate::mm::addr::VirtAddr;
    use crate::mm::page_table::{kernel_address_space, AddressSpace};
    use crate::mm::shared::SharedRegion;

    // 1. Allocate two pages' worth of shared memory.
    let region = SharedRegion::alloc(8192).ok_or("shared alloc failed")?;
    if region.size < 8192 {
        return Err("shared region smaller than requested");
    }

    // Freshly allocated region must be zeroed.
    // SAFETY: we own the region; no other task accesses it during this test.
    unsafe {
        let s = region.as_slice_mut();
        if s.iter().any(|&b| b != 0) {
            return Err("shared region not zeroed");
        }
        // 2. Kernel read/write via HHDM.
        s[0] = 0xAB;
        let last = region.size as usize - 1;
        s[last] = 0xCD;
        if s[0] != 0xAB || s[last] != 0xCD {
            return Err("kernel shared-memory write/read mismatch");
        }
    }

    // 3. Map into a fresh user address space and verify translation.
    //
    // `new_user` takes the kernel space on x86_64 and nothing on aarch64 — the same
    // documented asymmetry as in `test_frame_allocator`; see `AddressSpace::new_user`.
    // The parameter is absent on aarch64 rather than accepted and ignored, deliberately,
    // because an unused kernel-root argument is how a user space silently comes to
    // inherit kernel-half mappings.
    let kernel_as = kernel_address_space();
    #[cfg(target_arch = "x86_64")]
    let user = AddressSpace::new_user(&kernel_as);
    #[cfg(target_arch = "aarch64")]
    let user = AddressSpace::new_user();
    core::mem::forget(kernel_as);

    let virt = VirtAddr::new(0x4000_0000);
    region.map_into(&user, virt);

    let r0 = user.translate(virt);
    let r1 = user.translate(VirtAddr::new(virt.as_u64() + 0x1000));
    // Don't destroy the user AS: it would free the shared region's frames
    // (they're mapped as leaves). Leak the page tables instead — this is a test.
    let ok0 = matches!(r0, Some(p) if p.as_u64() == region.phys_base.as_u64());
    let ok1 = matches!(r1, Some(p) if p.as_u64() == region.phys_base.as_u64() + 0x1000);
    core::mem::forget(user);

    if !ok0 {
        return Err("shared region page 0 translate mismatch");
    }
    if !ok1 {
        return Err("shared region page 1 translate mismatch");
    }

    Ok(())
}

// ============================================================
//  test_block_server_ipc — Block server over IPC (Phase 3.3)
// ============================================================

/// Test the block server's IPC interface end to end.
///
/// Brings up a block device, starts the block server on it, then acts as an IPC
/// client: writes a pattern into the shared region and issues a WRITE request,
/// clears the region and issues a READ request, and verifies the data round-trips
/// through the device via IPC + shared memory.
fn test_block_server_ipc() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::{block, block_server};
    use crate::ipc::{self, IpcMessage};
    use crate::sched;

    // Bring up and register a block device for the server to drive. This test WRITEs
    // through the server, so it takes the scratch disk by signature rather than the
    // first block device by position — see `open_scratch_disk`.
    let blk = open_scratch_disk()?;
    let idx = block::register("virtio-blk-srv", Box::new(blk));

    // Start the server (spawns its task) and wait until it is parked in `ipc_receive`.
    let handle = block_server::start(idx);
    await_server_ready(handle.endpoint, "block-server never reached its receive loop")?;

    const BLOCK_SIZE: usize = 512;
    const TEST_LBA: u64 = 50;

    // Fill the shared region [0, 512) with a known pattern, then WRITE it.
    // SAFETY: the server is idle (we hold the only outstanding request) so no
    // concurrent access to the shared region occurs.
    unsafe {
        let s = handle.region.as_slice_mut();
        for (i, b) in s[..BLOCK_SIZE].iter_mut().enumerate() {
            *b = (i as u8) ^ 0x5A;
        }
    }
    // WRITE: op=1, lba=TEST_LBA, count=1, offset=0.
    let write_req = IpcMessage::new([1, TEST_LBA, 1, 0]);
    let resp = ipc::ipc_call(handle.endpoint, write_req, 0)
        .map_err(|_| "WRITE ipc_call failed")?;
    if resp.words[0] != 0 {
        return Err("WRITE request returned error status");
    }

    // Clear the region so a successful READ must repopulate it.
    unsafe {
        let s = handle.region.as_slice_mut();
        for b in s[..BLOCK_SIZE].iter_mut() {
            *b = 0;
        }
    }
    // READ: op=0, lba=TEST_LBA, count=1, offset=0.
    let read_req = IpcMessage::new([0, TEST_LBA, 1, 0]);
    let resp = ipc::ipc_call(handle.endpoint, read_req, 0)
        .map_err(|_| "READ ipc_call failed")?;
    if resp.words[0] != 0 {
        return Err("READ request returned error status");
    }

    // The region should again hold the original pattern.
    // SAFETY: the request completed; no concurrent access.
    unsafe {
        let s = handle.region.as_slice_mut();
        for (i, &b) in s[..BLOCK_SIZE].iter().enumerate() {
            if b != ((i as u8) ^ 0x5A) {
                return Err("data mismatch after block-server round-trip");
            }
        }
    }

    // An out-of-range shared offset must be rejected by the server.
    let bad_req = IpcMessage::new([0, TEST_LBA, 1, handle.region.size]);
    let resp = ipc::ipc_call(handle.endpoint, bad_req, 0)
        .map_err(|_| "bad-offset ipc_call failed")?;
    if resp.words[0] == 0 {
        return Err("out-of-range offset should have been rejected");
    }

    Ok(())
}

// ============================================================
//  test_server_spawn — Userspace server framework (Phase 3.4)
// ============================================================

/// Test the userspace server framework end to end with the echo server.
///
/// Spawns the embedded echo-server flat binary into a ring-3 process, then acts
/// as an IPC client and calls it. Verifies:
/// 1. The server boots in ring 3 from the embedded binary (no ELF parsing)
/// 2. Its heap came up (the echo reply's word3 reflects a successful ring-3
///    allocation)
/// 3. The full kernel↔ring-3 IPC round trip works (SYS_RECEIVE + SYS_REPLY)
/// 4. The reply matches the request transformation (word0 + 1)
///
/// **Portable as of Phase 8.5d.** This is the test the aarch64 userspace port was aimed
/// at: 8.5b proved the native syscall ABI works from a hand-written EL0 payload and 8.5c
/// proved the servers *link* for aarch64, but neither ran a byte of one. Everything both
/// sub-phases built — the shared ABI numbers, `libthemelios`' three positional primitives,
/// the staged blobs and their hash manifest — is unvalidated until `echo-server` itself
/// receives a message and replies to it. Nothing in the body is architecture-specific;
/// `spawn_server` hides the one real difference (`iretq` frame vs `eret`).
fn test_server_spawn() -> Result<(), &'static str> {
    use crate::ipc::{self, IpcMessage};
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // Create the endpoint the echo server will receive on, then spawn it.
    let endpoint = ipc::create_endpoint("echo-test");
    let _pid = spawn_server(ServerConfig {
        name: "echo-server",
        binary: embedded::ECHO_SERVER,
        fs_endpoint: endpoint,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 256 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Wait until the ring-3 server is parked in SYS_RECEIVE. It must be scheduled, run
    // _start (heap init), and block — so this asks rather than guessing; see
    // `await_server_ready`.
    await_server_ready(endpoint, "echo-server never reached its receive loop")?;

    // Call the echo server: it returns [word0+1, word1, word2, heap_probe].
    let reply = ipc::ipc_call(endpoint, IpcMessage::new([10, 20, 30, 0]), 0)
        .map_err(|_| "ipc_call to echo server failed")?;

    if reply.words[0] != 11 {
        return Err("echo server did not transform word0 (no reply?)");
    }
    if reply.words[1] != 20 || reply.words[2] != 30 {
        return Err("echo server corrupted message words");
    }
    if reply.words[3] != 1 {
        return Err("echo server heap allocation failed in ring 3");
    }

    // A second call confirms the server loops and keeps serving.
    let reply2 = ipc::ipc_call(endpoint, IpcMessage::new([100, 0, 0, 0]), 0)
        .map_err(|_| "second ipc_call failed")?;
    if reply2.words[0] != 101 {
        return Err("echo server did not handle a second request");
    }

    Ok(())
}

// ============================================================
//  test_squashfs_server — SquashFS filesystem server (Phase 3.5)
// ============================================================

/// Test the userspace SquashFS server end to end against the real image.
///
/// Probes the VirtIO disks for the SquashFS magic, starts a block server on it,
/// spawns the SquashFS server (ring 3) with block + client shared regions, then
/// acts as a client: STATs, OPENs/READs files (small fragment-packed and large
/// multi-block), and READDIRs directories — verifying bytes match what
/// `cargo xtask image` packed.
fn test_squashfs_server() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // FS protocol opcodes (mirror libthemelios::fs_proto).
    const OP_OPEN: u64 = 1;
    const OP_READ: u64 = 2;
    const OP_STAT: u64 = 5;
    const OP_READDIR: u64 = 6;
    const STATUS_OK: u64 = 0;

    // --- Locate the SquashFS disk by probing each VirtIO-blk device's block 0
    //     for the "hsqs" magic (0x73717368). ---
    let mut sqfs_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(0, &mut buf).is_ok() && buf[0..4] == [0x68, 0x73, 0x71, 0x73] {
            sqfs_index = Some(block::register("squashfs-disk", Box::new(blk)));
            break;
        }
        // Not the SquashFS disk; leak this driver instance and keep probing.
    }
    let idx = sqfs_index.ok_or("no SquashFS disk found among VirtIO devices")?;

    // --- Start a block server on the SquashFS device, allocate a client region,
    //     and spawn the SquashFS server. ---
    let block_handle = block_server::start(idx);
    let client = SharedRegion::alloc(128 * 1024).ok_or("client region alloc failed")?;
    let fs_ep = ipc::create_endpoint("squashfs-fs");

    spawn_server(ServerConfig {
        name: "squashfs-server",
        binary: embedded::SQUASHFS_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Wait until the server is parked, which is after it has parsed the superblock.
    await_server_ready(fs_ep, "squashfs-server never reached its receive loop")?;

    // Helper: place a path in the client region and return its byte length.
    let put_path = |path: &str| -> u64 {
        // SAFETY: exclusive access — no outstanding request to the server.
        let s = unsafe { client.as_slice_mut() };
        s[..path.len()].copy_from_slice(path.as_bytes());
        path.len() as u64
    };

    // --- STAT /version ---
    let plen = put_path("/version");
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_STAT, plen, 0, 0]), 0)
        .map_err(|_| "STAT call failed")?;
    if r.words[0] != STATUS_OK {
        return Err("STAT /version returned error");
    }
    if r.words[1] != 15 {
        return Err("STAT /version wrong size (expected 15)");
    }
    if r.words[2] != 0 {
        return Err("STAT /version should not be a directory");
    }

    // --- OPEN + READ /version, verify contents ---
    let plen = put_path("/version");
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_OPEN, plen, 0, 0]), 0)
        .map_err(|_| "OPEN call failed")?;
    if r.words[0] != STATUS_OK {
        return Err("OPEN /version failed");
    }
    let fd = r.words[1];
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_READ, fd, 0, 15]), 0)
        .map_err(|_| "READ call failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 15 {
        return Err("READ /version returned wrong length");
    }
    {
        // SAFETY: request complete; read the server's output.
        let s = unsafe { client.as_slice_mut() };
        if &s[..15] != b"THEMELIOS_ROOT\n" {
            return Err("/version content mismatch (fragment read)");
        }
    }

    // --- OPEN + READ /big.bin, verify the deterministic pattern across blocks ---
    let plen = put_path("/big.bin");
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_OPEN, plen, 0, 0]), 0)
        .map_err(|_| "OPEN big.bin failed")?;
    if r.words[0] != STATUS_OK {
        return Err("OPEN /big.bin failed");
    }
    let fd = r.words[1];

    // Pattern byte at file offset i = (i*31 + 7) & 0xFF (matches xtask).
    let check_pattern = |base: u64, len: usize| -> Result<(), &'static str> {
        let s = unsafe { client.as_slice_mut() };
        for j in 0..len {
            let i = base + j as u64;
            let expect = ((i as u32).wrapping_mul(31).wrapping_add(7) & 0xFF) as u8;
            if s[j] != expect {
                return Err("big.bin pattern mismatch");
            }
        }
        Ok(())
    };

    // First 4 KiB (start of block 0).
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_READ, fd, 0, 4096]), 0)
        .map_err(|_| "READ big.bin@0 failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 4096 {
        return Err("READ big.bin@0 wrong length");
    }
    check_pattern(0, 4096)?;

    // 256 bytes at offset 131072 — the start of the second data block.
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_READ, fd, 131072, 256]), 0)
        .map_err(|_| "READ big.bin@128K failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 256 {
        return Err("READ big.bin@128K wrong length");
    }
    check_pattern(131072, 256)?;

    // --- READDIR / — verify expected names are present ---
    let plen = put_path("/");
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_OPEN, plen, 0, 0]), 0)
        .map_err(|_| "OPEN / failed")?;
    if r.words[0] != STATUS_OK {
        return Err("OPEN / failed");
    }
    let root_fd = r.words[1];
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_READDIR, root_fd, 64, 0]), 0)
        .map_err(|_| "READDIR / failed")?;
    if r.words[0] != STATUS_OK {
        return Err("READDIR / returned error");
    }
    let count = r.words[1] as usize;
    if count < 5 {
        return Err("READDIR / returned too few entries");
    }
    // Parse packed entries: [u16 name_len, u16 type, name bytes]*.
    let mut names: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    {
        let s = unsafe { client.as_slice_mut() };
        let mut pos = 0usize;
        for _ in 0..count {
            if pos + 4 > s.len() {
                break;
            }
            let nlen = u16::from_le_bytes([s[pos], s[pos + 1]]) as usize;
            pos += 4;
            if pos + nlen > s.len() {
                break;
            }
            names.push(alloc::string::String::from_utf8_lossy(&s[pos..pos + nlen]).into_owned());
            pos += nlen;
        }
    }
    for expect in ["version", "hello.txt", "big.bin", "etc", "docs"] {
        if !names.iter().any(|n| n == expect) {
            return Err("READDIR / missing an expected entry");
        }
    }

    // --- Read a nested file /docs/readme.txt ---
    let plen = put_path("/docs/readme.txt");
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_OPEN, plen, 0, 0]), 0)
        .map_err(|_| "OPEN nested failed")?;
    if r.words[0] != STATUS_OK {
        return Err("OPEN /docs/readme.txt failed");
    }
    let fd = r.words[1];
    let r = ipc::ipc_call(fs_ep, IpcMessage::new([OP_READ, fd, 0, 21]), 0)
        .map_err(|_| "READ nested failed")?;
    if r.words[0] != STATUS_OK {
        return Err("READ /docs/readme.txt failed");
    }
    {
        let s = unsafe { client.as_slice_mut() };
        let n = r.words[1] as usize;
        if &s[..n] != b"nested file in /docs\n" {
            return Err("/docs/readme.txt content mismatch");
        }
    }

    Ok(())
}

// ============================================================
//  test_overlay_server — Overlay filesystem server (Phase 3.6)
// ============================================================

/// Test the overlay server: a RAM upper layer merged over the SquashFS lower.
///
/// Brings up SquashFS (lower) and the overlay (upper) and verifies the
/// overlayfs semantics end to end:
/// 1. Read-through: a lower file is visible through the overlay
/// 2. Create + write + read: a new file lives only in the RAM upper layer
/// 3. Copy-up: writing a lower file copies it up and modifies the upper copy
///    (the lower image is untouched)
/// 4. Whiteout: deleting a lower file hides it from the merged view
/// 5. Readdir merge: listing shows lower + upper entries, minus whiteouts
fn test_overlay_server() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    const OP_OPEN: u64 = 1;
    const OP_READ: u64 = 2;
    const OP_WRITE: u64 = 3;
    const OP_STAT: u64 = 5;
    const OP_READDIR: u64 = 6;
    const OP_CREATE: u64 = 7;
    const OP_UNLINK: u64 = 9;
    const STATUS_OK: u64 = 0;

    // --- Locate the SquashFS disk and bring up the lower (SquashFS) server. ---
    let mut sqfs_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(0, &mut buf).is_ok() && buf[0..4] == [0x68, 0x73, 0x71, 0x73] {
            sqfs_index = Some(block::register("squashfs-disk-ovl", Box::new(blk)));
            break;
        }
    }
    let idx = sqfs_index.ok_or("no SquashFS disk found")?;
    let block_handle = block_server::start(idx);

    // SquashFS server with its own client region (shared with the overlay).
    let sqfs_client = SharedRegion::alloc(128 * 1024).ok_or("sqfs client alloc failed")?;
    let sqfs_ep = ipc::create_endpoint("ovl-lower-sqfs");
    spawn_server(ServerConfig {
        name: "squashfs-server",
        binary: embedded::SQUASHFS_SERVER,
        fs_endpoint: sqfs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(sqfs_client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Overlay server: lower = SquashFS (arg0 = sqfs_ep, block-slot region =
    // sqfs_client so the overlay can forward through it); own client region.
    let ovl_client = SharedRegion::alloc(128 * 1024).ok_or("overlay client alloc failed")?;
    let ovl_ep = ipc::create_endpoint("overlay-fs");
    spawn_server(ServerConfig {
        name: "overlay-server",
        binary: embedded::OVERLAY_SERVER,
        fs_endpoint: ovl_ep,
        block_endpoint: 0,
        shared: Some(sqfs_client),
        client_shared: Some(ovl_client),
        heap_bytes: 4 * 1024 * 1024,
        arg0: sqfs_ep,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Wait until the overlay server is parked. It is the one this test calls, and it
    // cannot serve before the SquashFS server beneath it does, so one wait covers both.
    await_server_ready(ovl_ep, "overlay-server never reached its receive loop")?;

    let put = |bytes: &[u8]| -> u64 {
        let s = unsafe { ovl_client.as_slice_mut() };
        s[..bytes.len()].copy_from_slice(bytes);
        bytes.len() as u64
    };
    let call = |words: [u64; 4]| ipc::ipc_call(ovl_ep, IpcMessage::new(words), 0);

    // --- 1. Read-through: /version comes from the lower layer ---
    let plen = put(b"/version");
    let r = call([OP_OPEN, plen, 0, 0]).map_err(|_| "open /version failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay open /version (read-through) failed");
    }
    let fd = r.words[1];
    let r = call([OP_READ, fd, 0, 15]).map_err(|_| "read /version failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 15 {
        return Err("overlay read-through wrong length");
    }
    {
        let s = unsafe { ovl_client.as_slice_mut() };
        if &s[..15] != b"THEMELIOS_ROOT\n" {
            return Err("overlay read-through content mismatch");
        }
    }

    // --- 2. Create a new file in the upper layer, write, read back ---
    let plen = put(b"/newfile");
    let r = call([OP_CREATE, plen, 0, 0]).map_err(|_| "create failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay create /newfile failed");
    }
    let fd = r.words[1];
    let payload = b"hello overlay";
    let dlen = put(payload);
    let r = call([OP_WRITE, fd, 0, dlen]).map_err(|_| "write failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != payload.len() as u64 {
        return Err("overlay write /newfile failed");
    }
    let r = call([OP_READ, fd, 0, payload.len() as u64]).map_err(|_| "read newfile failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != payload.len() as u64 {
        return Err("overlay read /newfile wrong length");
    }
    {
        let s = unsafe { ovl_client.as_slice_mut() };
        if &s[..payload.len()] != payload {
            return Err("overlay new file content mismatch");
        }
    }

    // --- 3. Copy-up: modify a lower file; the upper copy reflects the change ---
    let plen = put(b"/hello.txt");
    let r = call([OP_OPEN, plen, 0, 0]).map_err(|_| "open hello failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay open /hello.txt failed");
    }
    let fd = r.words[1];
    let dlen = put(b"J"); // overwrite first byte: "Hello..." -> "Jello..."
    let r = call([OP_WRITE, fd, 0, dlen]).map_err(|_| "copy-up write failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay copy-up write failed");
    }
    let r = call([OP_READ, fd, 0, 21]).map_err(|_| "post-copyup read failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 21 {
        return Err("overlay post-copy-up read wrong length");
    }
    {
        let s = unsafe { ovl_client.as_slice_mut() };
        if &s[..21] != b"Jello from SquashFS!\n" {
            return Err("overlay copy-up content wrong");
        }
    }

    // --- 4. Whiteout: deleting a lower file hides it ---
    let plen = put(b"/big.bin");
    let r = call([OP_UNLINK, plen, 0, 0]).map_err(|_| "unlink failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay unlink /big.bin failed");
    }
    let plen = put(b"/big.bin");
    let r = call([OP_STAT, plen, 0, 0]).map_err(|_| "stat-after-unlink failed")?;
    if r.words[0] == STATUS_OK {
        return Err("overlay whiteout did not hide /big.bin");
    }

    // --- 5. Readdir merge: lower + upper, whiteouts removed ---
    let plen = put(b"/");
    let r = call([OP_OPEN, plen, 0, 0]).map_err(|_| "open / failed")?;
    let root_fd = r.words[1];
    let r = call([OP_READDIR, root_fd, 64, 0]).map_err(|_| "readdir / failed")?;
    if r.words[0] != STATUS_OK {
        return Err("overlay readdir / failed");
    }
    let count = r.words[1] as usize;
    let mut names: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    {
        let s = unsafe { ovl_client.as_slice_mut() };
        let mut pos = 0usize;
        for _ in 0..count {
            if pos + 4 > s.len() {
                break;
            }
            let nlen = u16::from_le_bytes([s[pos], s[pos + 1]]) as usize;
            pos += 4;
            if pos + nlen > s.len() {
                break;
            }
            names.push(alloc::string::String::from_utf8_lossy(&s[pos..pos + nlen]).into_owned());
            pos += nlen;
        }
    }
    // Upper-created /newfile and lower /version must appear; whiteouted /big.bin
    // must not.
    if !names.iter().any(|n| n == "newfile") {
        return Err("overlay readdir missing upper-created newfile");
    }
    if !names.iter().any(|n| n == "version") {
        return Err("overlay readdir missing lower version");
    }
    if names.iter().any(|n| n == "big.bin") {
        return Err("overlay readdir still shows whiteouted big.bin");
    }

    Ok(())
}

// ============================================================
//  test_ext2_read — ext2 server read path (Phase 3.7, step 1)
// ============================================================

/// Test the ext2 server's read path against a pre-populated ext2 image.
///
/// Probes the VirtIO disks for the ext2 magic, brings up the ext2 server, and
/// verifies: STAT, file read (small + a large file spanning direct AND
/// single-indirect blocks), directory listing, and nested-path resolution.
fn test_ext2_read() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    const OP_OPEN: u64 = 1;
    const OP_READ: u64 = 2;
    const OP_STAT: u64 = 5;
    const OP_READDIR: u64 = 6;
    const STATUS_OK: u64 = 0;

    // --- Locate the ext2 disk: superblock magic 0xEF53 at byte 1080 (sector 2,
    //     offset 56). ---
    let mut ext2_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        // Sector 2 = bytes 1024..1536; ext2 magic (0xEF53) at offset 56.
        if blk.read_blocks(2, &mut buf).is_ok() && buf[56] == 0x53 && buf[57] == 0xEF {
            ext2_index = Some(block::register("ext2-disk", Box::new(blk)));
            break;
        }
    }
    let idx = ext2_index.ok_or("no ext2 disk found among VirtIO devices")?;

    let block_handle = block_server::start(idx);
    let client = SharedRegion::alloc(128 * 1024).ok_or("client region alloc failed")?;
    let fs_ep = ipc::create_endpoint("ext2-fs");
    spawn_server(ServerConfig {
        name: "ext2-server",
        binary: embedded::EXT2_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(fs_ep, "ext2-server never reached its receive loop")?;

    let put = |bytes: &[u8]| -> u64 {
        let s = unsafe { client.as_slice_mut() };
        s[..bytes.len()].copy_from_slice(bytes);
        bytes.len() as u64
    };
    let call = |w: [u64; 4]| ipc::ipc_call(fs_ep, IpcMessage::new(w), 0);

    // --- STAT /hello.txt (17 bytes) ---
    let p = put(b"/hello.txt");
    let r = call([OP_STAT, p, 0, 0]).map_err(|_| "STAT call failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 17 {
        return Err("ext2 STAT /hello.txt wrong size");
    }

    // --- OPEN + READ /hello.txt ---
    let p = put(b"/hello.txt");
    let r = call([OP_OPEN, p, 0, 0]).map_err(|_| "OPEN failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 OPEN /hello.txt failed");
    }
    let fd = r.words[1];
    let r = call([OP_READ, fd, 0, 17]).map_err(|_| "READ failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 17 {
        return Err("ext2 READ /hello.txt wrong length");
    }
    {
        let s = unsafe { client.as_slice_mut() };
        if &s[..17] != b"Hello from ext2!\n" {
            return Err("ext2 /hello.txt content mismatch");
        }
    }

    // --- /data.bin: verify pattern across direct AND single-indirect blocks ---
    let p = put(b"/data.bin");
    let r = call([OP_OPEN, p, 0, 0]).map_err(|_| "OPEN data.bin failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 OPEN /data.bin failed");
    }
    let fd = r.words[1];
    // Pattern byte at offset i = (i*37 + 11) & 0xFF (matches xtask).
    let check = |base: u64, len: usize| -> Result<(), &'static str> {
        let s = unsafe { client.as_slice_mut() };
        for j in 0..len {
            let i = base + j as u64;
            let expect = ((i as u32).wrapping_mul(37).wrapping_add(11) & 0xFF) as u8;
            if s[j] != expect {
                return Err("ext2 data.bin pattern mismatch");
            }
        }
        Ok(())
    };
    // First 4 KiB: direct blocks.
    let r = call([OP_READ, fd, 0, 4096]).map_err(|_| "READ data.bin@0 failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 4096 {
        return Err("ext2 READ data.bin@0 wrong length");
    }
    check(0, 4096)?;
    // Offset 13000: past the 12 direct blocks (12 KiB) — single-indirect region.
    let r = call([OP_READ, fd, 13000, 256]).map_err(|_| "READ data.bin@13000 failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 256 {
        return Err("ext2 READ data.bin@13000 wrong length (single-indirect)");
    }
    check(13000, 256)?;

    // --- READDIR / ---
    let p = put(b"/");
    let r = call([OP_OPEN, p, 0, 0]).map_err(|_| "OPEN / failed")?;
    let root_fd = r.words[1];
    let r = call([OP_READDIR, root_fd, 64, 0]).map_err(|_| "READDIR / failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 READDIR / failed");
    }
    let count = r.words[1] as usize;
    let mut names: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    {
        let s = unsafe { client.as_slice_mut() };
        let mut pos = 0usize;
        for _ in 0..count {
            if pos + 4 > s.len() {
                break;
            }
            let nlen = u16::from_le_bytes([s[pos], s[pos + 1]]) as usize;
            pos += 4;
            if pos + nlen > s.len() {
                break;
            }
            names.push(alloc::string::String::from_utf8_lossy(&s[pos..pos + nlen]).into_owned());
            pos += nlen;
        }
    }
    for expect in ["hello.txt", "sub", "data.bin", "lost+found"] {
        if !names.iter().any(|n| n == expect) {
            return Err("ext2 READDIR / missing an expected entry");
        }
    }

    // --- Nested: /sub/nested.txt ---
    let p = put(b"/sub/nested.txt");
    let r = call([OP_OPEN, p, 0, 0]).map_err(|_| "OPEN nested failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 OPEN /sub/nested.txt failed");
    }
    let fd = r.words[1];
    let r = call([OP_READ, fd, 0, 17]).map_err(|_| "READ nested failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 READ /sub/nested.txt failed");
    }
    {
        let s = unsafe { client.as_slice_mut() };
        let n = r.words[1] as usize;
        if &s[..n] != b"nested ext2 file\n" {
            return Err("ext2 /sub/nested.txt content mismatch");
        }
    }

    Ok(())
}

// ============================================================
//  test_ext2_write — ext2 server write path (Phase 3.7, step 2)
// ============================================================

/// Test the ext2 server's write path: create, write (incl. indirect blocks),
/// mkdir, unlink, and inode/block reuse after unlink.
fn test_ext2_write() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    const OP_OPEN: u64 = 1;
    const OP_READ: u64 = 2;
    const OP_WRITE: u64 = 3;
    const OP_STAT: u64 = 5;
    const OP_READDIR: u64 = 6;
    const OP_CREATE: u64 = 7;
    const OP_MKDIR: u64 = 8;
    const OP_UNLINK: u64 = 9;
    const STATUS_OK: u64 = 0;

    // Bring up the ext2 server on the ext2 disk.
    let mut ext2_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(2, &mut buf).is_ok() && buf[56] == 0x53 && buf[57] == 0xEF {
            ext2_index = Some(block::register("ext2-disk-w", Box::new(blk)));
            break;
        }
    }
    let idx = ext2_index.ok_or("no ext2 disk found")?;
    let block_handle = block_server::start(idx);
    let client = SharedRegion::alloc(128 * 1024).ok_or("client region alloc failed")?;
    let fs_ep = ipc::create_endpoint("ext2-fs-w");
    spawn_server(ServerConfig {
        name: "ext2-server",
        binary: embedded::EXT2_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(fs_ep, "ext2-server never reached its receive loop")?;

    let put = |bytes: &[u8]| -> u64 {
        let s = unsafe { client.as_slice_mut() };
        s[..bytes.len()].copy_from_slice(bytes);
        bytes.len() as u64
    };
    let call = |w: [u64; 4]| ipc::ipc_call(fs_ep, IpcMessage::new(w), 0);

    // --- 1. Create a file, write, read back ---
    let p = put(b"/wtest");
    let r = call([OP_CREATE, p, 0, 0]).map_err(|_| "create failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 create /wtest failed");
    }
    let fd = r.words[1];
    let msg = b"ext2 write works!";
    let dlen = put(msg);
    let r = call([OP_WRITE, fd, 0, dlen]).map_err(|_| "write failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != msg.len() as u64 {
        return Err("ext2 write /wtest failed");
    }
    let r = call([OP_READ, fd, 0, msg.len() as u64]).map_err(|_| "read failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != msg.len() as u64 {
        return Err("ext2 read-back /wtest wrong length");
    }
    {
        let s = unsafe { client.as_slice_mut() };
        if &s[..msg.len()] != msg {
            return Err("ext2 /wtest content mismatch");
        }
    }
    // STAT reflects the new size.
    let p = put(b"/wtest");
    let r = call([OP_STAT, p, 0, 0]).map_err(|_| "stat failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != msg.len() as u64 {
        return Err("ext2 STAT /wtest wrong size");
    }

    // --- 2. Large write spanning direct + single-indirect blocks ---
    let p = put(b"/wbig");
    let r = call([OP_CREATE, p, 0, 0]).map_err(|_| "create wbig failed")?;
    let fd = r.words[1];
    // Write 20000 bytes in 4 KiB chunks (client region holds the chunk).
    let pat = |i: u64| ((i as u32).wrapping_mul(53).wrapping_add(3) & 0xFF) as u8;
    const BIG: usize = 20000;
    let mut off = 0usize;
    while off < BIG {
        let len = (BIG - off).min(4096);
        {
            let s = unsafe { client.as_slice_mut() };
            for j in 0..len {
                s[j] = pat((off + j) as u64);
            }
        }
        let r = call([OP_WRITE, fd, off as u64, len as u64]).map_err(|_| "wbig write failed")?;
        if r.words[0] != STATUS_OK || r.words[1] != len as u64 {
            return Err("ext2 wbig write wrong length");
        }
        off += len;
    }
    // Read back a slice from the single-indirect region (offset > 12 KiB).
    let r = call([OP_READ, fd, 13000, 512]).map_err(|_| "wbig read failed")?;
    if r.words[0] != STATUS_OK || r.words[1] != 512 {
        return Err("ext2 wbig read wrong length (indirect)");
    }
    {
        let s = unsafe { client.as_slice_mut() };
        for j in 0..512 {
            if s[j] != pat(13000 + j as u64) {
                return Err("ext2 wbig indirect pattern mismatch");
            }
        }
    }

    // --- 3. mkdir + readdir ---
    let p = put(b"/wdir");
    let r = call([OP_MKDIR, p, 0, 0]).map_err(|_| "mkdir failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 mkdir /wdir failed");
    }
    let p = put(b"/wdir");
    let r = call([OP_OPEN, p, 0, 0]).map_err(|_| "open wdir failed")?;
    let dfd = r.words[1];
    let r = call([OP_READDIR, dfd, 16, 0]).map_err(|_| "readdir wdir failed")?;
    if r.words[0] != STATUS_OK || r.words[1] < 2 {
        return Err("ext2 new dir missing . and ..");
    }

    // --- 4. Unlink, verify gone ---
    let p = put(b"/wtest");
    let r = call([OP_UNLINK, p, 0, 0]).map_err(|_| "unlink failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 unlink /wtest failed");
    }
    let p = put(b"/wtest");
    let r = call([OP_STAT, p, 0, 0]).map_err(|_| "stat-after-unlink failed")?;
    if r.words[0] == STATUS_OK {
        return Err("ext2 /wtest still present after unlink");
    }

    // --- 5. Reuse after unlink: create again, write, read back ---
    let p = put(b"/wtest2");
    let r = call([OP_CREATE, p, 0, 0]).map_err(|_| "recreate failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 recreate failed");
    }
    let fd = r.words[1];
    let msg2 = b"reused";
    let dlen = put(msg2);
    let r = call([OP_WRITE, fd, 0, dlen]).map_err(|_| "rewrite failed")?;
    if r.words[0] != STATUS_OK {
        return Err("ext2 rewrite failed");
    }
    let r = call([OP_READ, fd, 0, msg2.len() as u64]).map_err(|_| "reread failed")?;
    {
        let s = unsafe { client.as_slice_mut() };
        if r.words[1] != msg2.len() as u64 || &s[..msg2.len()] != msg2 {
            return Err("ext2 reuse-after-unlink content mismatch");
        }
    }

    Ok(())
}

// ============================================================
//  test_vfs_capability — VFS dispatch + capability gating (Phase 3.8)
// ============================================================

/// Test the kernel VFS layer: capability-checked open/read/stat that route to a
/// filesystem server through the mount table, and denial without the capability.
fn test_vfs_capability() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::cap::{Capability, CapHandle, CapRights, CapType};
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::fs::{self, FsError};
    use crate::ipc;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded};
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // Bring up a SquashFS server and register it as a mount.
    let mut sqfs_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(0, &mut buf).is_ok() && buf[0..4] == [0x68, 0x73, 0x71, 0x73] {
            sqfs_index = Some(block::register("squashfs-vfs", Box::new(blk)));
            break;
        }
    }
    let idx = sqfs_index.ok_or("no SquashFS disk for VFS test")?;
    let block_handle = block_server::start(idx);
    let sqfs_client = SharedRegion::alloc(128 * 1024).ok_or("client alloc failed")?;
    let sqfs_ep = ipc::create_endpoint("vfs-sqfs");
    spawn_server(ServerConfig {
        name: "squashfs-server",
        binary: embedded::SQUASHFS_SERVER,
        fs_endpoint: sqfs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(sqfs_client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(sqfs_ep, "squashfs-server never reached its receive loop")?;

    // Register the mount. The kernel↔server channel is the server's client region.
    let mount_id = fs::register_mount(sqfs_ep, sqfs_client);

    // --- A process WITH a Filesystem capability can open/read/stat ---
    let (pid, _) = process::create_process("vfs-test", None);
    let fs_handle = process::with_cspace_mut(pid, |cspace| {
        cspace.insert(Capability {
            cap_type: CapType::Filesystem { mount_id },
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert fs cap failed")?;

    // stat /version
    let (size, is_dir) = fs::vfs_stat(pid, fs_handle, b"/version").map_err(|_| "vfs_stat failed")?;
    if size != 15 || is_dir {
        return Err("vfs_stat /version wrong result");
    }

    // open + read /version
    let fd_raw = fs::vfs_open(pid, fs_handle, b"/version").map_err(|_| "vfs_open failed")?;
    let fd_handle = CapHandle::from_raw(fd_raw);
    let mut buf = [0u8; 15];
    let n = fs::vfs_read(pid, fd_handle, 0, &mut buf).map_err(|_| "vfs_read failed")?;
    if n != 15 || &buf != b"THEMELIOS_ROOT\n" {
        return Err("vfs_read /version content mismatch");
    }
    fs::vfs_close(pid, fd_handle).map_err(|_| "vfs_close failed")?;

    // --- A process WITHOUT the capability is denied ---
    let (pid2, _) = process::create_process("vfs-noperm", None);
    // No Filesystem capability inserted; the NULL handle resolves to nothing.
    match fs::vfs_open(pid2, CapHandle::NULL, b"/version") {
        Err(FsError::PermissionDenied) => {}
        _ => return Err("open without capability should be PermissionDenied"),
    }

    // A non-Filesystem capability also must not grant access.
    let bogus = process::with_cspace_mut(pid2, |cspace| {
        cspace.insert(Capability {
            cap_type: CapType::Endpoint { endpoint_id: 1, badge: 0 },
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert bogus failed")?;
    match fs::vfs_open(pid2, bogus, b"/version") {
        Err(FsError::PermissionDenied) => {}
        _ => return Err("open with wrong cap type should be PermissionDenied"),
    }

    process::destroy_process(pid);
    process::destroy_process(pid2);
    Ok(())
}

// ============================================================
//  test_fs_syscalls — FS syscalls from ring 3 (Phase 3.8, step 2)
// ============================================================

/// Test the filesystem syscalls end to end from a real ring-3 process.
///
/// Brings up a SquashFS mount, spawns the `fstest-client` server with a granted
/// `Filesystem` capability, and waits for its result code. The client performs
/// `stat`/`open`/`read_file` syscalls (exercising user-pointer copy in/out and
/// capability checks) and confirms a null-capability call is rejected.
fn test_fs_syscalls() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::fs;
    use crate::ipc;
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // SquashFS mount (lower-level data plane already proven; reused here).
    let mut sqfs_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(0, &mut buf).is_ok() && buf[0..4] == [0x68, 0x73, 0x71, 0x73] {
            sqfs_index = Some(block::register("squashfs-sys", Box::new(blk)));
            break;
        }
    }
    let idx = sqfs_index.ok_or("no SquashFS disk for syscall test")?;
    let block_handle = block_server::start(idx);
    let sqfs_client = SharedRegion::alloc(128 * 1024).ok_or("client alloc failed")?;
    let sqfs_ep = ipc::create_endpoint("sys-sqfs");
    spawn_server(ServerConfig {
        name: "squashfs-server",
        binary: embedded::SQUASHFS_SERVER,
        fs_endpoint: sqfs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(sqfs_client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(sqfs_ep, "squashfs-server never reached its receive loop")?;
    let mount_id = fs::register_mount(sqfs_ep, sqfs_client);

    // Spawn the ring-3 client, granting it a Filesystem capability for the mount
    // and a result endpoint to report back on.
    let result_ep = ipc::create_endpoint("fstest-result");
    spawn_server(ServerConfig {
        name: "fstest-client",
        binary: embedded::FSTEST_CLIENT,
        fs_endpoint: result_ep,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 256 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: Some(mount_id),
        grant_management: false,
    });

    // The client reports its result code on result_ep. 0 = all syscalls passed.
    let msg = ipc::ipc_receive(result_ep).map_err(|_| "no result from fstest-client")?;
    match msg.words[0] {
        0 => Ok(()),
        1 => Err("fstest-client: SYS_STAT failed"),
        2 => Err("fstest-client: stat size wrong"),
        3 => Err("fstest-client: SYS_OPEN failed"),
        4 => Err("fstest-client: SYS_READ_FILE wrong length"),
        5 => Err("fstest-client: read content mismatch"),
        6 => Err("fstest-client: null-capability open was NOT rejected"),
        100 => Err("fstest-client: no Filesystem capability granted"),
        _ => Err("fstest-client: unknown failure"),
    }
}

// ============================================================
//  test_virtio_net — VirtIO-net driver TX/RX round-trip (Phase 4.0)
// ============================================================

/// Test the VirtIO-net driver end-to-end by ARP-resolving the slirp gateway.
///
/// Brings up the NIC, registers it, transmits a broadcast ARP request for the
/// user-mode-networking gateway (10.0.2.2), and polls the receive path for the
/// gateway's ARP reply. A correct reply proves the whole driver works: feature
/// negotiation, both virtqueues, TX (frame consumed by the device) and polled RX
/// (a frame delivered into a pre-posted buffer), and the 12-byte VirtIO-net
/// header handling (a wrong header length would misalign the parsed EtherType).
fn test_virtio_net() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use alloc::vec;
    use crate::drivers::virtio::net::VirtioNet;
    use crate::net::device;
    use crate::sched;

    // Find the VirtIO network device through the transport-neutral seam.
    let dev = virtio::first_of_kind(VirtioKind::Net)
        .ok_or("no VirtIO network device")?;
    let nic = VirtioNet::init(&dev).map_err(|_| "VirtioNet init failed")?;

    // Register it and fetch it back through the registry.
    let index = device::register("virtio-net0", Box::new(nic));
    let netdev = device::get(index).ok_or("net registry lookup failed")?;

    let mac = netdev.mac();
    if mac == [0u8; 6] {
        return Err("device reports an all-zero MAC");
    }
    if netdev.mtu() < 576 {
        return Err("device reports an implausible MTU");
    }

    // --- Build an ARP request: "who has 10.0.2.2?" (the slirp gateway) ---
    // Ethernet header (14 bytes) + ARP (28 bytes) = 42 bytes.
    let mut frame = vec![0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]); // dst = broadcast
    frame[6..12].copy_from_slice(&mac); // src = our MAC
    frame[12..14].copy_from_slice(&[0x08, 0x06]); // EtherType = ARP
    frame[14..16].copy_from_slice(&[0x00, 0x01]); // htype = Ethernet
    frame[16..18].copy_from_slice(&[0x08, 0x00]); // ptype = IPv4
    frame[18] = 6; // hlen
    frame[19] = 4; // plen
    frame[20..22].copy_from_slice(&[0x00, 0x01]); // op = request
    frame[22..28].copy_from_slice(&mac); // sender hardware addr
    frame[28..32].copy_from_slice(&[10, 0, 2, 15]); // sender protocol addr
    // target hardware addr stays zeroed (unknown)
    frame[38..42].copy_from_slice(&[10, 0, 2, 2]); // target protocol addr = gateway

    netdev.transmit(&frame).map_err(|_| "ARP transmit failed")?;

    // --- Poll the receive path for the gateway's ARP reply ---
    let mut rxbuf = [0u8; 2048];
    let mut got_reply = false;
    for _ in 0..8000 {
        let n = netdev.receive(&mut rxbuf).map_err(|_| "receive failed")?;
        if n >= 42 {
            let is_arp = rxbuf[12] == 0x08 && rxbuf[13] == 0x06;
            let is_reply = rxbuf[20] == 0x00 && rxbuf[21] == 0x02;
            let sender_is_gateway = rxbuf[28..32] == [10, 0, 2, 2];
            if is_arp && is_reply && sender_is_gateway {
                got_reply = true;
                break;
            }
        }
        // Yield so the round-trip has time to complete (RX is polled).
        sched::yield_now();
    }

    if !got_reply {
        return Err("no ARP reply from gateway — TX/RX round-trip failed");
    }
    Ok(())
}

// ============================================================
//  test_net_service — kernel net service frame bridge (Phase 4.1)
// ============================================================

/// Test the kernel net service by playing the role of the ring-3 net server.
///
/// Brings up a NIC, starts the net service on it, then drives the service purely
/// through IPC `ipc_call`s (as the ring-3 server will): transmits an ARP request
/// via `MSG_TX_FRAME` (frame staged in the TX shared region) and polls with
/// `MSG_POLL` until the gateway's ARP reply comes back in the RX shared region.
/// Also checks the `MSG_POLL` reply carries a monotonic, non-decreasing timestamp
/// (the same tick source `SYS_UPTIME_MS` exposes). Exercises the whole pull-based
/// bridge — endpoint, both shared regions, RX buffering, and TX — end to end.
fn test_net_service() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::arch::time as idt;
    use crate::drivers::virtio::net::VirtioNet;
    use crate::ipc::{self, IpcMessage};
    use crate::net::device::{self, NetDevice};
    use crate::net::net_service::{self, MSG_POLL, MSG_TX_FRAME, STATUS_OK};
    use crate::sched;

    // Bring up a fresh NIC and start the net service on it. (Re-initialising the
    // VirtIO device resets it cleanly; any driver from an earlier test is
    // orphaned but unused.)
    let dev = virtio::first_of_kind(VirtioKind::Net)
        .ok_or("no VirtIO network device")?;
    let nic = VirtioNet::init(&dev).map_err(|_| "VirtioNet init failed")?;
    let mac = nic.mac();
    let index = device::register("virtio-net-svc", Box::new(nic));
    let handle = net_service::start(index).ok_or("net_service start failed")?;

    // Wait until the service task is parked in `ipc_receive`. It is a kernel task rather
    // than a ring-3 server, but it parks on an endpoint just the same, so the same
    // readiness question applies.
    await_server_ready(handle.endpoint, "net service never reached its receive loop")?;

    // --- Stage an ARP request for the gateway in the TX shared region ---
    {
        // SAFETY: kernel-side access to the shared region via the HHDM.
        let tx = unsafe { handle.tx_region.as_slice_mut() };
        tx[..42].fill(0);
        tx[0..6].copy_from_slice(&[0xff; 6]); // dst = broadcast
        tx[6..12].copy_from_slice(&mac); // src = our MAC
        tx[12..14].copy_from_slice(&[0x08, 0x06]); // EtherType = ARP
        tx[14..16].copy_from_slice(&[0x00, 0x01]); // htype = Ethernet
        tx[16..18].copy_from_slice(&[0x08, 0x00]); // ptype = IPv4
        tx[18] = 6;
        tx[19] = 4;
        tx[20..22].copy_from_slice(&[0x00, 0x01]); // op = request
        tx[22..28].copy_from_slice(&mac);
        tx[28..32].copy_from_slice(&[10, 0, 2, 15]);
        tx[38..42].copy_from_slice(&[10, 0, 2, 2]);
    }
    let reply = ipc::ipc_call(handle.endpoint, IpcMessage::new([MSG_TX_FRAME, 42, 0, 0]), 0)
        .map_err(|_| "MSG_TX_FRAME call failed")?;
    if reply.words[0] != STATUS_OK {
        return Err("net service refused to transmit the frame");
    }

    // --- Poll the service for the gateway's ARP reply ---
    let mut got_reply = false;
    let mut last_ts = 0u64;
    for _ in 0..8000 {
        let r = ipc::ipc_call(handle.endpoint, IpcMessage::new([MSG_POLL, 0, 0, 0]), 0)
            .map_err(|_| "MSG_POLL call failed")?;
        // Timestamp (word2) must never go backwards.
        if r.words[2] < last_ts {
            return Err("net service timestamp went backwards");
        }
        last_ts = r.words[2];

        let n = r.words[1] as usize;
        if n >= 42 {
            // SAFETY: kernel-side access to the RX shared region via the HHDM.
            let rx = unsafe { handle.rx_region.as_slice_mut() };
            let is_arp = rx[12] == 0x08 && rx[13] == 0x06;
            let is_reply = rx[20] == 0x00 && rx[21] == 0x02;
            let sender_is_gateway = rx[28..32] == [10, 0, 2, 2];
            if is_arp && is_reply && sender_is_gateway {
                got_reply = true;
                break;
            }
        }
        sched::yield_now();
    }

    if !got_reply {
        return Err("no ARP reply via the net service — bridge round-trip failed");
    }
    // By now the timer has ticked; the timestamp source must be live.
    if last_ts == 0 && idt::tick_count() > 0 {
        return Err("net service reported a zero timestamp after ticks elapsed");
    }
    Ok(())
}

// ============================================================
//  test_net_server_stack — ring-3 smoltcp stack round-trip (Phase 4.2)
// ============================================================

/// Test the real ring-3 net server (smoltcp) end to end by playing the role of
/// the kernel net service.
///
/// Spawns the net server wired to test-controlled endpoint + shared regions,
/// then acts as the service: on the server's first `MSG_POLL`, inject an ARP
/// request "who has 10.0.2.15?" (the server's configured IP); the server's
/// smoltcp stack must process it and `MSG_TX_FRAME` an ARP *reply* carrying the
/// server's MAC and IP. Proves the whole 4.2 path — the net server boots in ring
/// 3, initialises the Interface, and the IPC Device moves a frame in (MSG_POLL)
/// and out (MSG_TX_FRAME) with smoltcp processing in between.
fn test_net_server_stack() -> Result<(), &'static str> {
    use crate::arch::time as idt;
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::net::net_service::{MSG_POLL, MSG_TX_FRAME, STATUS_OK};
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // Play the net service: allocate the RX/TX frame regions and an endpoint.
    let rx_region = SharedRegion::alloc(2048).ok_or("rx region alloc failed")?;
    let tx_region = SharedRegion::alloc(2048).ok_or("tx region alloc failed")?;
    let svc_ep = ipc::create_endpoint("test-net-svc");
    let fs_ep = ipc::create_endpoint("test-net-server-fs");

    // The MAC the net server will use (packed into arg1); smoltcp answers ARP for
    // 10.0.2.15 with this MAC.
    let mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];
    let packed_mac = {
        let mut v = 0u64;
        for (i, b) in mac.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        v
    };

    spawn_server(ServerConfig {
        name: "net-server",
        binary: embedded::NET_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: 0,
        shared: Some(rx_region),
        client_shared: Some(tx_region),
        heap_bytes: 8 * 1024 * 1024,
        arg0: svc_ep,
        arg1: packed_mac,
        filesystem_mount: None,
        grant_management: false,
    });

    // An ARP request from the gateway asking for the net server's IP.
    let sender_mac = [0x52u8, 0x55, 0x0a, 0x00, 0x02, 0x02];

    let mut injected = false;
    let mut got_reply = false;
    for _ in 0..20000 {
        // Serve one request from the net server (blocks until it polls us).
        let req = match ipc::ipc_receive(svc_ep) {
            Ok(m) => m,
            Err(_) => {
                sched::yield_now();
                continue;
            }
        };
        let now = idt::tick_count().wrapping_mul(10);
        match req.words[0] {
            MSG_POLL => {
                if !injected {
                    // SAFETY: kernel-side access to the RX region via the HHDM.
                    let b = unsafe { rx_region.as_slice_mut() };
                    b[..42].fill(0);
                    b[0..6].copy_from_slice(&[0xff; 6]); // dst broadcast
                    b[6..12].copy_from_slice(&sender_mac); // src
                    b[12..14].copy_from_slice(&[0x08, 0x06]); // ARP
                    b[14..16].copy_from_slice(&[0x00, 0x01]); // htype
                    b[16..18].copy_from_slice(&[0x08, 0x00]); // ptype
                    b[18] = 6;
                    b[19] = 4;
                    b[20..22].copy_from_slice(&[0x00, 0x01]); // op = request
                    b[22..28].copy_from_slice(&sender_mac); // sha
                    b[28..32].copy_from_slice(&[10, 0, 2, 2]); // spa (gateway)
                    b[38..42].copy_from_slice(&[10, 0, 2, 15]); // tpa (net server)
                    injected = true;
                    let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 42, now, 0]));
                } else {
                    let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, now, 0]));
                }
            }
            MSG_TX_FRAME => {
                let len = req.words[1] as usize;
                // SAFETY: kernel-side access to the TX region via the HHDM.
                let b = unsafe { tx_region.as_slice_mut() };
                if len >= 42
                    && b[12] == 0x08
                    && b[13] == 0x06 // ARP
                    && b[20] == 0x00
                    && b[21] == 0x02 // reply
                    && b[28..32] == [10, 0, 2, 15] // sender IP = net server
                    && b[22..28] == mac
                // sender MAC = net server MAC
                {
                    got_reply = true;
                }
                let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, 0, 0]));
            }
            _ => {
                let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, 0, 0]));
            }
        }
        if got_reply {
            break;
        }
    }

    if !got_reply {
        return Err("net server did not answer ARP for its IP — stack round-trip failed");
    }
    Ok(())
}

// ============================================================
//  test_net_icmp_echo — ring-3 smoltcp answers ICMP echo (Phase 4.3)
// ============================================================

/// Standard 16-bit one's-complement Internet checksum.
fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Test IPv4/ICMP: inject a ping (ICMP echo request) to the net server's IP and
/// verify its smoltcp stack answers with a correct echo reply.
///
/// Plays the net service (like `test_net_server_stack`). First injects an ARP
/// request for the server's IP (which both draws an ARP reply and seeds the
/// server's neighbour cache with the sender's MAC), then injects an ICMP echo
/// request from 10.0.2.2 to the server's 10.0.2.15; the server auto-replies with
/// an ICMP echo reply, transmitted straight back. Proves Ethernet + ARP + IPv4 +
/// ICMP end to end through the ring-3 stack.
fn test_net_icmp_echo() -> Result<(), &'static str> {
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use crate::arch::time as idt;
    use crate::ipc::{self, IpcMessage};
    use crate::mm::shared::SharedRegion;
    use crate::net::net_service::{MSG_POLL, MSG_TX_FRAME, STATUS_OK};
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    let rx_region = SharedRegion::alloc(2048).ok_or("rx region alloc failed")?;
    let tx_region = SharedRegion::alloc(2048).ok_or("tx region alloc failed")?;
    let svc_ep = ipc::create_endpoint("test-icmp-svc");
    let fs_ep = ipc::create_endpoint("test-icmp-fs");

    let net_mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];
    let gw_mac = [0x52u8, 0x55, 0x0a, 0x00, 0x02, 0x02];
    let packed_mac = {
        let mut v = 0u64;
        for (i, b) in net_mac.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        v
    };

    spawn_server(ServerConfig {
        name: "net-server",
        binary: embedded::NET_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: 0,
        shared: Some(rx_region),
        client_shared: Some(tx_region),
        heap_bytes: 8 * 1024 * 1024,
        arg0: svc_ep,
        arg1: packed_mac,
        filesystem_mount: None,
        grant_management: false,
    });

    // Frame 1: ARP request "who has 10.0.2.15?" from the gateway (seeds cache).
    let mut arp = vec![0u8; 42];
    arp[0..6].copy_from_slice(&[0xff; 6]);
    arp[6..12].copy_from_slice(&gw_mac);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    arp[14..16].copy_from_slice(&[0x00, 0x01]);
    arp[16..18].copy_from_slice(&[0x08, 0x00]);
    arp[18] = 6;
    arp[19] = 4;
    arp[20..22].copy_from_slice(&[0x00, 0x01]);
    arp[22..28].copy_from_slice(&gw_mac);
    arp[28..32].copy_from_slice(&[10, 0, 2, 2]);
    arp[38..42].copy_from_slice(&[10, 0, 2, 15]);

    // Frame 2: ICMP echo request from 10.0.2.2 to 10.0.2.15.
    let mut icmp = vec![0u8; 42];
    icmp[0..6].copy_from_slice(&net_mac);
    icmp[6..12].copy_from_slice(&gw_mac);
    icmp[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
    icmp[14] = 0x45; // version 4, IHL 5
    icmp[16..18].copy_from_slice(&28u16.to_be_bytes()); // total length (20 + 8)
    icmp[22] = 64; // TTL
    icmp[23] = 1; // protocol = ICMP
    icmp[26..30].copy_from_slice(&[10, 0, 2, 2]); // src IP
    icmp[30..34].copy_from_slice(&[10, 0, 2, 15]); // dst IP
    let ip_csum = inet_checksum(&icmp[14..34]);
    icmp[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    icmp[34] = 8; // ICMP type = echo request
    icmp[38..40].copy_from_slice(&0x1234u16.to_be_bytes()); // identifier
    icmp[40..42].copy_from_slice(&1u16.to_be_bytes()); // sequence
    let icmp_csum = inet_checksum(&icmp[34..42]);
    icmp[36..38].copy_from_slice(&icmp_csum.to_be_bytes());

    let mut inject: VecDeque<Vec<u8>> = VecDeque::new();
    inject.push_back(arp);
    inject.push_back(icmp);

    let mut got_reply = false;
    for _ in 0..20000 {
        let req = match ipc::ipc_receive(svc_ep) {
            Ok(m) => m,
            Err(_) => {
                sched::yield_now();
                continue;
            }
        };
        let now = idt::tick_count().wrapping_mul(10);
        match req.words[0] {
            MSG_POLL => {
                if let Some(frame) = inject.pop_front() {
                    // SAFETY: kernel-side access to the RX region via the HHDM.
                    let b = unsafe { rx_region.as_slice_mut() };
                    let n = frame.len().min(b.len());
                    b[..n].copy_from_slice(&frame[..n]);
                    let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, n as u64, now, 0]));
                } else {
                    let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, now, 0]));
                }
            }
            MSG_TX_FRAME => {
                let len = req.words[1] as usize;
                // SAFETY: kernel-side access to the TX region via the HHDM.
                let b = unsafe { tx_region.as_slice_mut() };
                // ICMP echo reply: IPv4, protocol ICMP, type 0, from us to gateway.
                if len >= 42
                    && b[12] == 0x08
                    && b[13] == 0x00 // IPv4
                    && b[23] == 1 // protocol ICMP
                    && b[34] == 0 // ICMP echo reply (20-byte IP header → ICMP at 34)
                    && b[26..30] == [10, 0, 2, 15] // src IP = net server
                    && b[30..34] == [10, 0, 2, 2] // dst IP = gateway
                {
                    got_reply = true;
                }
                let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, 0, 0]));
            }
            _ => {
                let _ = ipc::ipc_reply(svc_ep, req.reply_token, IpcMessage::new([STATUS_OK, 0, 0, 0]));
            }
        }
        if got_reply {
            break;
        }
    }

    if !got_reply {
        return Err("net server did not answer ICMP echo — IPv4/ICMP round-trip failed");
    }
    Ok(())
}

// ============================================================
//  test_dhcp — DHCPv4 address acquisition end to end (Phase 4.4)
// ============================================================

/// Test the DHCPv4 client by bringing the full stack up against QEMU's slirp
/// DHCP server, exactly as the live boot does.
///
/// Unlike the earlier net-server tests (which *play* the kernel service and feed
/// scripted frames), this test wires the real ring-3 net server to the **real**
/// kernel net service on a real NIC and lets it run — so its smoltcp DHCP client
/// exchanges DISCOVER/OFFER/REQUEST/ACK with slirp's built-in DHCP server. When
/// the lease is acquired the server reports it via `MSG_CONFIG`, which the net
/// service records in [`net_service::status`]. The test polls that status until
/// the interface is configured, then checks slirp's well-known assignment
/// (`10.0.2.15`, gateway `10.0.2.2`). Proves address/gateway acquisition and the
/// whole config-reporting path end to end.
fn test_dhcp() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::virtio::net::VirtioNet;
    use crate::net::{self, device, net_service};
    use crate::net::device::NetDevice;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    // Bring up a fresh NIC and start the real net service on it.
    let dev = virtio::first_of_kind(VirtioKind::Net)
        .ok_or("no VirtIO network device")?;
    let nic = VirtioNet::init(&dev).map_err(|_| "VirtioNet init failed")?;
    let mac = nic.mac();
    let index = device::register("virtio-net-dhcp", Box::new(nic));
    let handle = net_service::start(index).ok_or("net_service start failed")?;

    // Wait until the service task is parked, which is after it has published MAC/MTU.
    await_server_ready(handle.endpoint, "net service never reached its receive loop")?;

    // Spawn the real ring-3 net server in DHCP mode. arg1 packs the MAC in the
    // low 48 bits with NET_ARG_DHCP (bit 48) set — the same wiring `boot_net`
    // uses live, so this exercises the production DHCP path.
    let fs_ep = crate::ipc::create_endpoint("test-dhcp-fs");
    let packed_mac = {
        let mut v = 0u64;
        for (i, b) in mac.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        v
    };
    spawn_server(ServerConfig {
        name: "net-server",
        binary: embedded::NET_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: 0,
        shared: Some(handle.rx_region),
        client_shared: Some(handle.tx_region),
        heap_bytes: 8 * 1024 * 1024,
        arg0: handle.endpoint,
        arg1: packed_mac | net::NET_ARG_DHCP,
        filesystem_mount: None,
        grant_management: false,
    });

    // Drive the scheduler until the DHCP client acquires a lease. slirp answers
    // DISCOVER immediately, so acquisition takes a handful of poll round-trips;
    // the budget is generous to absorb scheduling jitter.
    let mut acquired = false;
    for _ in 0..300_000 {
        let cfg = net_service::status().config;
        if cfg.configured && cfg.addr != [0, 0, 0, 0] {
            // slirp's built-in DHCP server hands out 10.0.2.15 with gateway
            // 10.0.2.2. Anything else means the acquisition path is wrong.
            if cfg.addr != [10, 0, 2, 15] {
                return Err("DHCP acquired an unexpected address");
            }
            match cfg.gateway {
                Some([10, 0, 2, 2]) => {}
                _ => return Err("DHCP did not configure the expected gateway"),
            }
            acquired = true;
            break;
        }
        sched::yield_now();
    }

    if !acquired {
        return Err("net server did not acquire a DHCP lease from slirp");
    }
    Ok(())
}

// ============================================================
//  Socket API tests (Phase 4.5)
// ============================================================

/// Wait until `ready()` reports true, giving up after `timeout_ticks` have elapsed
/// on the 100 Hz monotonic tick (one tick ≈ 10 ms). Returns whether it succeeded.
///
/// **Why a tick deadline and not an iteration count.** The obvious way to write a
/// bounded wait in this suite is `for _ in 0..300_000 { … sched::yield_now() }`, but
/// that is not a *time* bound at all: how long 300k yields take depends entirely on
/// how fast the host is and how many other tasks are runnable. On a fast dev box such
/// a loop expires in under a second; on a loaded CI runner, with a net server also
/// competing for the CPU, the same loop can run for the better part of a minute. That
/// is long enough to consume the harness's whole-suite budget, at which point a merely
/// slow wait is reported as a QEMU timeout and reads exactly like a wedged kernel.
/// (This is precisely how the amd64 suite flaked on the Phase 7.0b PR.)
///
/// Bounding by the tick makes "wait up to N seconds" mean the same thing on every
/// host, so a wait that really does fail returns a clean, fast test failure instead of
/// silently eating the budget.
fn wait_ticks(timeout_ticks: u64, mut ready: impl FnMut() -> bool) -> bool {
    use crate::arch::time::tick_count;
    use crate::sched;

    // Backstop against the tick source itself stalling (timer masked, ISR wedged):
    // without this the deadline below could never expire and we would spin forever,
    // reintroducing the hang we are trying to remove.
    //
    // Sized so it can actually fire *inside* the harness's QEMU budget, using a
    // measured cost rather than an assumed one: `sched::yield_now()` is a full pass
    // through the scheduler and was benchmarked at **174 µs idle and 279 µs under 4×
    // host CPU load** in this suite — not the ~10 µs one might assume. At that rate
    // 100,000 iterations is roughly 17–28 s, which fits inside the 180 s budget with
    // most of the suite already spent. Earlier values of 50M and 1M needed ~500 s and
    // ~175–280 s respectively, i.e. the harness would kill QEMU first and the
    // backstop could never fire — indistinguishable from having no backstop at all,
    // which is exactly the outcome it exists to prevent.
    const MAX_SPINS: u64 = 100_000;

    let start = tick_count();
    let mut spins: u64 = 0;
    loop {
        if ready() {
            return true;
        }
        // wrapping_sub so a (theoretical) tick wrap still yields a sane elapsed count.
        if tick_count().wrapping_sub(start) >= timeout_ticks {
            return false;
        }
        spins += 1;
        if spins >= MAX_SPINS {
            return false;
        }
        sched::yield_now();
    }
}

/// How long to wait for a freshly spawned server to reach its receive loop.
///
/// 100 Hz tick, so 1000 ticks is 10 s. Generous on purpose: a ring-3 server has to be
/// scheduled, run `_start` (heap init), and block in `SYS_RECEIVE`, and some parse a
/// SquashFS or ext2 superblock on the way — measured at over a second on a loaded CI
/// runner. It is still two orders of magnitude inside the harness's whole-suite budget, so
/// exceeding it is a real failure rather than a slow host.
const SERVER_READY_TIMEOUT_TICKS: u64 = 1_000;

/// Wait until a task is parked in `ipc_receive` on `endpoint`, or fail.
///
/// ## The bug this exists to remove
///
/// Every server test used to guess, with `for _ in 0..N { sched::yield_now() }` followed
/// by a blocking `ipc_call`. The iteration count is not a time bound — `wait_ticks`' own
/// docs above explain why — but the failure here is worse than a slow wait, because of
/// what comes *after* it: if N yields were not enough and the server is not yet parked,
/// the `ipc_call` blocks **forever**. There is no deadline on it and no second sender to
/// wake it.
///
/// So a merely slow host did not produce a slow test or a failing test. It produced a
/// hung kernel, reported by the harness as a QEMU timeout, which is indistinguishable
/// from a genuine deadlock — and arrives with no `[FAIL]` line naming the test.
///
/// ## It does not apply to polling servers
///
/// `endpoint_has_receiver` reports tasks parked in `ipc_receive`. A server that drives its
/// endpoint with `SYS_TRY_RECEIVE` instead — the net server, which must also pump RX
/// frames and smoltcp timers — never parks there, so this would wait out its full
/// deadline on a healthy server. Such a site keeps a head start and says so; the hang this
/// guards against cannot happen to it anyway, because a sender to a polling server is
/// picked up on the next poll rather than waiting for a rendezvous.
///
/// Measured, not theorised: `test_overlay_server` hung the amd64 suite in CI at
/// `46f6044`, whose kernel code is identical to the green run before it (the commit
/// between them changes one paragraph of `CLAUDE.md`), and `test_fs_syscalls` hung the
/// aarch64 suite locally on a loaded machine after passing throughout 8.6. Same shape,
/// different tests, both architectures.
///
/// ## Why asking is better than waiting longer
///
/// Raising N would have made the window smaller without closing it, and would have cost
/// every fast run the extra yields. `ipc::endpoint_has_receiver` answers the actual
/// question — *is the server parked?* — so the common case returns as soon as it is true,
/// and the bad case ends in a named failure at a fixed wall-clock bound.
fn await_server_ready(endpoint: u64, what: &'static str) -> Result<(), &'static str> {
    if wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        crate::ipc::endpoint_has_receiver(endpoint)
    }) {
        Ok(())
    } else {
        Err(what)
    }
}

/// Bring up a NIC + kernel net service + ring-3 net server, map the socket
/// payload region, and register the kernel socket router — the same wiring
/// `boot_net` does. Returns the net server's request endpoint. `dhcp` selects
/// DHCP vs the static fallback address.
fn spawn_net_server_with_sockets(dhcp: bool, nic_name: &'static str) -> Result<u64, &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::virtio::net::VirtioNet;
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::net::device::NetDevice;
    use crate::net::{self, device, net_service, socket};
    use crate::process::server::{spawn_server, ServerConfig, SERVER_SOCKET_BYTES, SERVER_SOCKET_VIRT};
    use crate::process::{self, embedded};
    use crate::sched;

    let dev = virtio::first_of_kind(VirtioKind::Net)
        .ok_or("no VirtIO network device")?;
    let nic = VirtioNet::init(&dev).map_err(|_| "VirtioNet init failed")?;
    let mac = nic.mac();
    let index = device::register(nic_name, Box::new(nic));
    let handle = net_service::start(index).ok_or("net_service start failed")?;
    await_server_ready(handle.endpoint, "net service never reached its receive loop")?;

    let fs_ep = crate::ipc::create_endpoint("test-sock-net");
    let mut packed = 0u64;
    for (i, b) in mac.iter().enumerate() {
        packed |= (*b as u64) << (8 * i);
    }
    if dhcp {
        packed |= net::NET_ARG_DHCP;
    }

    let pid = spawn_server(ServerConfig {
        name: "net-server",
        binary: embedded::NET_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: 0,
        shared: Some(handle.rx_region),
        client_shared: Some(handle.tx_region),
        heap_bytes: 8 * 1024 * 1024,
        arg0: handle.endpoint,
        arg1: packed,
        filesystem_mount: None,
        grant_management: false,
    });

    // Map the socket payload region and register the router (as boot_net does).
    let sock_region = SharedRegion::alloc(SERVER_SOCKET_BYTES).ok_or("socket region alloc failed")?;
    process::with_address_space(pid, |a| {
        sock_region.map_into(a, VirtAddr::new(SERVER_SOCKET_VIRT));
    })
    .ok_or("map socket region failed")?;
    socket::init(fs_ep, sock_region);

    // Let the net server reach its poll/serve loop.
    // **Deliberately NOT `await_server_ready` — the net server is a polling server.**
    //
    // It drives its request endpoint with `SYS_TRY_RECEIVE` (`servers/net-server`'s loop
    // is `if let Some(req) = syscall::try_receive(socket_ep)`), because it must also pump
    // RX frames and smoltcp timers rather than parking on one endpoint. So it never
    // enters `ipc_receive` and never appears in an endpoint's receiver queue:
    // `endpoint_has_receiver` is structurally blind to it and would time out after ten
    // seconds on a perfectly healthy server. Measured — converting this site turned five
    // passing amd64 tests into "net-server never reached its receive loop".
    //
    // It also does not need the barrier that `await_server_ready` provides. The hang it
    // prevents is a blocking `ipc_call` to a server that never parks; a sender to a
    // *polling* server is picked up on its next poll instead of waiting for a rendezvous
    // that never comes. So this stays a head start rather than a precondition, and the
    // tests downstream carry their own tick-bounded waits (DHCP, DNS reply) for the
    // things that actually have to happen.
    for _ in 0..500 {
        sched::yield_now();
    }
    Ok(fs_ep)
}

/// Test the capability-checked socket API: a process holding the network
/// authority can create/bind/close a UDP socket; one without it is denied at
/// `sys_socket`; a wrong-type capability is also denied; and a socket capability
/// is revoked on close. Mirrors `test_vfs_capability` for the socket layer.
///
/// Deterministic — no external network is needed to create/bind/close a socket
/// (the round-trip is exercised separately by `test_udp_echo`).
fn test_socket_capability() -> Result<(), &'static str> {
    use crate::cap::{CapHandle, CapRights, CapType, Capability, SOCKET_FACTORY};
    use crate::net::socket::{self, SockError};
    use crate::process;

    let _fs_ep = spawn_net_server_with_sockets(false, "virtio-net-sock")?;

    // --- A process WITH the network authority can create/bind/close a socket ---
    let (pid, _) = process::create_process("sock-test", None);
    let factory = process::with_cspace_mut(pid, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Socket { socket_id: SOCKET_FACTORY },
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert factory cap failed")?;

    let sh_raw = socket::sys_socket(pid, factory, socket::SOCK_TYPE_UDP, 15)
        .map_err(|_| "sys_socket denied for an authorized process")?;
    let sh = CapHandle::from_raw(sh_raw);
    socket::sys_bind(pid, sh, [0, 0, 0, 0], 12345, 16).map_err(|_| "sys_bind failed")?;
    socket::sys_close(pid, sh, 19).map_err(|_| "sys_close failed")?;

    // The socket capability is revoked on close: reusing it is denied.
    match socket::sys_bind(pid, sh, [0, 0, 0, 0], 12345, 16) {
        Err(SockError::PermissionDenied) => {}
        _ => return Err("bind on a closed socket should be PermissionDenied"),
    }

    // --- A process WITHOUT the authority is denied at sys_socket ---
    let (pid2, _) = process::create_process("sock-noperm", None);
    match socket::sys_socket(pid2, CapHandle::NULL, socket::SOCK_TYPE_UDP, 15) {
        Err(SockError::PermissionDenied) => {}
        _ => return Err("sys_socket without capability should be PermissionDenied"),
    }
    // A wrong-type capability must not authorize socket creation either.
    let bogus = process::with_cspace_mut(pid2, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Endpoint { endpoint_id: 1, badge: 0 },
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert bogus cap failed")?;
    match socket::sys_socket(pid2, bogus, socket::SOCK_TYPE_UDP, 15) {
        Err(SockError::PermissionDenied) => {}
        _ => return Err("sys_socket with a wrong-type cap should be PermissionDenied"),
    }

    process::destroy_process(pid);
    process::destroy_process(pid2);
    Ok(())
}

/// Test the `sockets` listing path (`OP_SOCK_LIST`) and the ICMP socket /
/// ping-send plumbing (`OP_SOCK_PING`), both introduced in sub-phase 4.7.
///
/// Deterministic: it only opens sockets, binds, lists, and *emits* one ICMP echo
/// request — none of which needs an external peer or an inbound frame (so it does
/// not compete with `test_api_server` for the NIC). Whether an echo *reply* comes
/// back is left to the best-effort `ping` shell command (slirp's ICMP proxy may
/// lack host privileges); here we assert the send is accepted, which exercises the
/// whole ICMP socket build/bind/emit path in the ring-3 stack.
fn test_socket_list() -> Result<(), &'static str> {
    use crate::net::socket;

    // Static-config server (10.0.2.15/24, gateway 10.0.2.2) — no DHCP needed.
    let _fs_ep = spawn_net_server_with_sockets(false, "virtio-net-list")?;

    // Open one socket of each kind through the kernel-internal path.
    let udp = socket::ksocket_open().map_err(|_| "ksocket_open (udp) failed")?;
    socket::ksocket_bind(udp, [0, 0, 0, 0], 40001).map_err(|_| "ksocket_bind (udp) failed")?;
    let tcp = socket::ksocket_open_tcp().map_err(|_| "ksocket_open_tcp failed")?;
    let icmp = socket::ksocket_open_icmp().map_err(|_| "ksocket_open_icmp failed")?;

    // The listing must show all three, with the right kinds and the bound UDP port.
    let list = socket::ksocket_list().map_err(|_| "ksocket_list failed")?;
    if list.len() < 3 {
        return Err("ksocket_list returned fewer than the three open sockets");
    }
    let udp_e = list.iter().find(|s| s.id == udp).ok_or("udp socket missing from listing")?;
    if udp_e.kind != 0 {
        return Err("udp socket reported wrong kind code");
    }
    if udp_e.local_port != 40001 {
        return Err("udp socket reported wrong bound local port");
    }
    let tcp_e = list.iter().find(|s| s.id == tcp).ok_or("tcp socket missing from listing")?;
    if tcp_e.kind != 1 {
        return Err("tcp socket reported wrong kind code");
    }
    let icmp_e = list.iter().find(|s| s.id == icmp).ok_or("icmp socket missing from listing")?;
    if icmp_e.kind != 2 {
        return Err("icmp socket reported wrong kind code");
    }

    // Emit one echo request to the gateway. The send is accepted (buffered) even
    // though no reply may arrive in CI — this exercises OP_SOCK_PING end to end.
    socket::ksocket_ping(icmp, [10, 0, 2, 2], 1).map_err(|_| "ksocket_ping send rejected")?;
    // Give the poll loop a chance to emit the frame; a reply is best-effort, so we
    // only require that recv does not hard-error (WouldBlock is the normal result).
    for _ in 0..2000 {
        match socket::ksocket_ping_recv(icmp) {
            Ok(_) => break,                                   // a reply came back
            Err(socket::SockError::WouldBlock) => crate::sched::yield_now(),
            Err(_) => return Err("ksocket_ping_recv hard-errored"),
        }
    }

    let _ = socket::ksocket_close(udp);
    let _ = socket::ksocket_close(tcp);
    let _ = socket::ksocket_close(icmp);
    Ok(())
}

/// Test the Phase 5.0 ELF loader end to end: load the embedded `elf-smoke` ELF
/// into a fresh process, build its initial stack with a known argv, map a result
/// page, run it in ring 3, and verify it wrote the expected proof words back.
///
/// This validates the whole loader path — ELF header/phdr parsing, `PT_LOAD`
/// segment mapping (W^X), the SysV initial stack (argc + argv pointers), and a
/// clean ring-3 entry + `SYS_EXIT` — using the **native** ABI, independent of the
/// Linux syscall personality (5.1). Deterministic: no external I/O.
fn test_elf_exec() -> Result<(), &'static str> {
    use crate::linux::elf::{self, SliceSource};
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded};
    use crate::sched;

    // Must match elf-smoke: the result page vaddr, magic, and the argv we pass.
    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0xE1FC_0DE1_2345_6789;

    // --- Malformed ELF is rejected without a fault ---
    let (bad_pid, _) = process::create_process("elf-bad", None);
    if elf::load_into(bad_pid, &SliceSource(&[0x7f, b'E', 0, 0, 1, 2, 3, 4])).is_ok() {
        return Err("loader accepted a malformed ELF");
    }
    process::destroy_process(bad_pid);

    // --- Load and run the real smoke-test ELF ---
    let (pid, _) = process::create_process("elf-smoke", None);
    let img = elf::load_into(pid, &SliceSource(embedded::ELF_SMOKE))
        .map_err(|_| "elf load_into failed")?;
    // argv = ["elf-smoke", "AB"] → argc must come back as 2, argv[0][0] as 'e'.
    let rsp = elf::build_initial_stack(pid, &img, &["elf-smoke", "AB"], &[])
        .map_err(|_| "build_initial_stack failed")?;

    // Map a shared result page at the fixed vaddr the binary writes to. The kernel
    // reads the same frames back via the region's HHDM alias.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;

    process::set_user_entry(pid, img.entry, rsp);
    crate::linux::spawn_loaded("elf-smoke", pid);

    // Yield until the binary signals (magic written) or we give up.
    let mut signalled = false;
    for _ in 0..200_000 {
        // SAFETY: kernel-owned region frames; the guest writes the same physical
        // memory via its RESULT_VADDR mapping.
        let s = unsafe { region.as_slice_mut() };
        let magic = u64::from_le_bytes(s[0..8].try_into().unwrap());
        if magic == RESULT_MAGIC {
            let argc = u64::from_le_bytes(s[8..16].try_into().unwrap());
            let argv0_c = u64::from_le_bytes(s[16..24].try_into().unwrap());
            if argc != 2 {
                return Err("elf-smoke saw wrong argc (initial stack incorrect)");
            }
            if argv0_c != b'e' as u64 {
                return Err("elf-smoke saw wrong argv[0][0] (argv pointers incorrect)");
            }
            signalled = true;
            break;
        }
        sched::yield_now();
    }
    process::destroy_process(pid);
    if !signalled {
        return Err("elf-smoke did not run (no magic written to the result page)");
    }
    Ok(())
}

/// Test the Phase 5.1 Linux syscall personality end to end: load the `linux-smoke`
/// ELF, mark the process `Personality::Linux`, run it, and verify it self-checked
/// the core Linux syscall surface — `arch_prctl(SET_FS)` + `%fs` TLS, `brk` growth,
/// anonymous `mmap`, and `write` — reporting success to a result page.
///
/// This exercises: the personality branch in the syscall dispatcher, per-task
/// FS-base save/restore, and the write/brk/mmap/arch_prctl translators. The probe
/// speaks the Linux ABI (`write`=1, `exit_group`=231, etc.), so a native process
/// would misinterpret those numbers — proving the personality routing works.
/// Deterministic: no external I/O.
fn test_linux_exec() -> Result<(), &'static str> {
    use crate::linux::elf::{self, SliceSource};
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded, Personality};
    use crate::sched;

    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x5A11_D0C5_10AD_ED11;

    let (pid, _) = process::create_process("linux-smoke", None);
    let img = elf::load_into(pid, &SliceSource(embedded::LINUX_SMOKE))
        .map_err(|_| "linux-smoke elf load failed")?;
    let rsp = elf::build_initial_stack(pid, &img, &["linux-smoke"], &[])
        .map_err(|_| "linux-smoke stack build failed")?;

    // The probe writes its result (and uses a TLS slot at +0x800) in this page.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;

    process::set_user_entry(pid, img.entry, rsp);
    // The distinguishing step for 5.1: route this process's syscalls through the
    // Linux table.
    process::set_personality(pid, Personality::Linux);
    crate::linux::spawn_loaded("linux-smoke", pid);

    let mut result_code: Option<u64> = None;
    for _ in 0..300_000 {
        // SAFETY: kernel-owned region frames; the guest writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        let magic = u64::from_le_bytes(s[0..8].try_into().unwrap());
        if magic == RESULT_MAGIC {
            result_code = Some(u64::from_le_bytes(s[8..16].try_into().unwrap()));
            break;
        }
        sched::yield_now();
    }
    process::destroy_process(pid);

    match result_code {
        None => Err("linux-smoke did not run (no magic written)"),
        Some(0) => Ok(()),
        // **The TLS check is the one whose mechanism differs per architecture**, so the
        // message names neither (8.9). x86 sets the thread pointer with
        // `arch_prctl(ARCH_SET_FS)`, which exists because ring 3 cannot write `FS_BASE`
        // without `CR4.FSGSBASE`; aarch64 has no `arch_prctl` at all, because `TPIDR_EL0`
        // is RW at EL0 and userspace just writes it. The property asserted is the same on
        // both — the thread pointer is established and survives scheduling — and the
        // aarch64 payload earns the second half explicitly with a `sched_yield` between
        // the write and the read-back, which the x86 payload does not.
        //
        // What it proves is the frame path, not a scheduler save: `arch::aarch64::
        // exceptions`' stubs carry `TPIDR_EL0` in each task's own exception frame, so an
        // EL0 write returns on `eret` whatever the scheduler did in between. 8.9 briefly
        // added a save to the context switch on the opposite assumption and removed it
        // when deleting it again left this test green. See the payload's module docs.
        Some(1) => Err("linux-smoke: TLS check failed (code 1)"),
        Some(2) => Err("linux-smoke: brk growth check failed"),
        Some(3) => Err("linux-smoke: anonymous mmap check failed"),
        Some(_) => Err("linux-smoke: unknown failure code"),
    }
}

/// Unit-test the security-critical Linux path resolver (Phase 5.2): `..` must be
/// clamped at the root so a container path can never escape its rootfs.
///
/// Arch-neutral since 8.4c — the resolver lives in [`crate::path`], not in the x86-gated
/// Linux personality.
fn test_path_resolve() -> Result<(), &'static str> {
    use crate::path::resolve_path;
    let cases: &[(&str, &str, &str)] = &[
        ("/", "/hello.txt", "/hello.txt"),
        ("/", "hello.txt", "/hello.txt"),
        // Escape attempts clamp at the root — the whole point.
        ("/", "../../../hello.txt", "/hello.txt"),
        ("/", "..", "/"),
        ("/", "../..", "/"),
        ("/foo", "bar", "/foo/bar"),
        ("/foo/bar", "../baz", "/foo/baz"),
        ("/", "a/./b/../c", "/a/c"),
        ("/x", "/etc/../y", "/y"),
        ("/a/b/c", "../../../../../etc/passwd", "/etc/passwd"),
    ];
    for (cwd, path, expect) in cases {
        let got = resolve_path(cwd, path);
        if got != *expect {
            crate::println!("  resolve_path({:?}, {:?}) = {:?}, want {:?}", cwd, path, got, expect);
            return Err("path resolution mismatch (possible container escape)");
        }
    }
    Ok(())
}

/// Test the Phase 5.2 Linux filesystem syscalls end to end: stage a file on an
/// ext2 mount, use it as a Linux process's container rootfs, and run `fs-smoke`,
/// which `openat`/`read`s the file and checks path clamping. Verifies the bytes
/// the container read match what we staged.
fn test_linux_fs() -> Result<(), &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc;
    use crate::linux::elf::{self, SliceSource};
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded, Personality};
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0xF5C0_DE55_10AD_ED55;
    const CONTENT: &[u8] = b"THEMELIOS_FS_OK\n"; // 16 bytes staged at /hello.txt

    // --- Bring up an ext2 server on the ext2 disk and register it as a mount ---
    let mut ext2_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(2, &mut buf).is_ok() && buf[56] == 0x53 && buf[57] == 0xEF {
            ext2_index = Some(block::register("ext2-disk-linuxfs", Box::new(blk)));
            break;
        }
    }
    let idx = ext2_index.ok_or("no ext2 disk found")?;
    let block_handle = block_server::start(idx);
    let client = SharedRegion::alloc(128 * 1024).ok_or("client region alloc failed")?;
    let fs_ep = ipc::create_endpoint("ext2-linuxfs");
    spawn_server(ServerConfig {
        name: "ext2-server",
        binary: embedded::EXT2_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(fs_ep, "ext2-server never reached its receive loop")?;
    let mount = crate::fs::register_mount(fs_ep, client);

    // --- Stage /hello.txt with known content (overwrite if it already exists) ---
    let fd = match crate::fs::kcreate(mount, b"/hello.txt") {
        Ok(fd) => fd,
        Err(_) => crate::fs::kopen(mount, b"/hello.txt").map_err(|_| "stage: open hello.txt")?,
    };
    crate::fs::kwrite(mount, fd, 0, CONTENT).map_err(|_| "stage: kwrite hello.txt")?;
    let _ = crate::fs::kclose(mount, fd);

    // --- Run fs-smoke with this mount as its rootfs ---
    let (pid, _) = process::create_process("fs-smoke", None);
    let img = elf::load_into(pid, &SliceSource(embedded::FS_SMOKE))
        .map_err(|_| "fs-smoke elf load failed")?;
    let rsp = elf::build_initial_stack(pid, &img, &["fs-smoke"], &[])
        .map_err(|_| "fs-smoke stack build failed")?;
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;
    process::set_user_entry(pid, img.entry, rsp);
    process::set_personality(pid, Personality::Linux);
    process::set_rootfs_mount(pid, mount);
    crate::linux::spawn_loaded("fs-smoke", pid);

    let mut done: Option<(u64, u64, u64)> = None; // (code, first8, len)
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the guest writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            done = Some((
                u64::from_le_bytes(s[8..16].try_into().unwrap()),
                u64::from_le_bytes(s[16..24].try_into().unwrap()),
                u64::from_le_bytes(s[24..32].try_into().unwrap()),
            ));
            break;
        }
        sched::yield_now();
    }
    process::destroy_process(pid);

    match done {
        None => Err("fs-smoke did not run (no magic written)"),
        Some((1, _, _)) => Err("fs-smoke: openat(/hello.txt) failed"),
        Some((2, _, _)) => Err("fs-smoke: read(/hello.txt) failed/empty"),
        Some((3, _, _)) => Err("fs-smoke: '..' clamp broke (clamped-open failed)"),
        Some((4, _, _)) => Err("fs-smoke: nonexistent path opened (phantom file)"),
        Some((0, first8, len)) => {
            let expect = u64::from_le_bytes(CONTENT[0..8].try_into().unwrap());
            if first8 != expect {
                return Err("fs-smoke: read wrong file content");
            }
            if len < CONTENT.len() as u64 {
                return Err("fs-smoke: short read");
            }
            Ok(())
        }
        Some(_) => Err("fs-smoke: unknown failure code"),
    }
}

/// Test the Phase 5.3 threads + futex path end to end: run `threads-smoke`, which
/// `clone`s a thread (sharing the address space, with its own TLS), has the child
/// write a magic and `exit`, then **joins** by `futex`-waiting on the
/// `CLONE_CHILD_CLEARTID` word until the kernel clears + wakes it on thread exit.
///
/// A green result exercises: `clone(CLONE_THREAD)` + the thread trampoline
/// (ring-3 entry with `rax=0` on the child stack), per-task FS base, the
/// address-keyed `futex` WAIT/WAKE queue, and `CLONE_CHILD_SETTID`/`CLEARTID`.
/// Deterministic.
fn test_linux_threads() -> Result<(), &'static str> {
    use crate::linux::elf::{self, SliceSource};
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded, Personality};
    use crate::sched;

    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x7C0D_E57C_0DE5_7C01;

    let (pid, _) = process::create_process("threads-smoke", None);
    let img = elf::load_into(pid, &SliceSource(embedded::THREADS_SMOKE))
        .map_err(|_| "threads-smoke elf load failed")?;
    let rsp = elf::build_initial_stack(pid, &img, &["threads-smoke"], &[])
        .map_err(|_| "threads-smoke stack build failed")?;
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;
    process::set_user_entry(pid, img.entry, rsp);
    process::set_personality(pid, Personality::Linux);
    crate::linux::spawn_loaded("threads-smoke", pid);

    let mut code: Option<u64> = None;
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the guest threads write the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            code = Some(u64::from_le_bytes(s[8..16].try_into().unwrap()));
            break;
        }
        sched::yield_now();
    }
    process::destroy_process(pid);

    match code {
        None => Err("threads-smoke did not finish (no magic; possible futex-join hang)"),
        Some(0) => Ok(()),
        Some(1) => Err("threads-smoke: child thread did not run (clone/trampoline)"),
        Some(2) => Err("threads-smoke: clone/mmap failed"),
        // **The falsifiability check 8.9 added**, and the reason it exists rather than
        // leaning on the join: `clone` is the one syscall whose argument *positions* differ
        // between the architectures (arm64 selects `CONFIG_CLONE_BACKWARDS`, so `tls` and
        // `child_tid` trade places), and `sys_clone` carries that as a `#[cfg]`. Read in
        // the wrong order, the kernel writes the child TID through the pointer the caller
        // meant as its TLS base.
        //
        // The join would have caught that only by a race: under the swap the join word is
        // never written, so the parent's first read finds 0, concludes the child already
        // exited, and the verdict then depends on scheduling order. Code 3 asserts the
        // positive fact instead — `CLONE_CHILD_SETTID` wrote the TID that `clone` returned,
        // at the address passed as `child_tid` — which is deterministic in both directions
        // because the payload gates the child until the parent has read it.
        Some(3) => Err("threads-smoke: CLONE_CHILD_SETTID wrote the TID elsewhere \
                        (clone arg 3/4 order)"),
        Some(_) => Err("threads-smoke: unknown failure code"),
    }
}

/// Build one 512-byte USTAR header for `name`/`size`/`typeflag` (test helper).
fn tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    let n = nb.len().min(100);
    h[..n].copy_from_slice(&nb[..n]);
    h[100..108].copy_from_slice(b"0000644\0"); // mode
    h[108..116].copy_from_slice(b"0000000\0"); // uid
    h[116..124].copy_from_slice(b"0000000\0"); // gid
    // size: 11 octal digits + NUL
    let s = alloc::format!("{:011o}\0", size);
    h[124..136].copy_from_slice(s.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0"); // mtime
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    // checksum: spaces in the field, sum all bytes, then write "%06o\0 ".
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let cs = alloc::format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(cs.as_bytes());
    h
}

/// Assemble a tar archive from `(name, data, typeflag)` entries (test helper).
fn make_tar(entries: &[(&str, &[u8], u8)]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    for (name, data, tf) in entries {
        out.extend_from_slice(&tar_header(name, data.len(), *tf));
        out.extend_from_slice(data);
        // pad the data to a 512-byte block
        let pad = (512 - (data.len() % 512)) % 512;
        out.extend(core::iter::repeat(0u8).take(pad));
    }
    // two zero blocks terminate the archive
    out.extend(core::iter::repeat(0u8).take(1024));
    out
}

/// Test the Phase 5.4 OCI / docker-save image unpacker: synthesize a bundle
/// in-memory (manifest + config + uncompressed layer tars), unpack it, and verify
/// the assembled rootfs files, the parsed runtime config, and whiteout handling.
///
/// Deterministic and self-contained — no `docker`, no disk. Exercises the tar
/// reader, the JSON parser, and the layer/whiteout assembly that the ring-3
/// `oci-server` will use in 5.5.
fn test_oci_unpack() -> Result<(), &'static str> {
    use crate::oci;

    const HELLO: &[u8] = b"#!hello binary\n";
    const MOTD: &[u8] = b"welcome to the container\n";
    const WORLD: &[u8] = b"#!world binary\n";

    // Layer 0: /bin/hello, /etc (dir), /etc/motd.
    let layer0 = make_tar(&[
        ("bin/hello", HELLO, b'0'),
        ("etc/", b"", b'5'),
        ("etc/motd", MOTD, b'0'),
    ]);
    // Layer 1: whiteout /bin/hello and add /bin/world.
    let layer1 = make_tar(&[
        ("bin/.wh.hello", b"", b'0'),
        ("bin/world", WORLD, b'0'),
    ]);
    let config = br#"{"config":{"Entrypoint":["/bin/world","--flag"],"Cmd":["arg1"],"Env":["PATH=/bin","TERM=linux"],"WorkingDir":"/root"}}"#;
    let manifest = br#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer0.tar","layer1.tar"]}]"#;
    let bundle = make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer0.tar", &layer0, b'0'),
        ("layer1.tar", &layer1, b'0'),
    ]);

    let image = oci::unpack(&bundle).map_err(|_| "oci::unpack failed on a valid bundle")?;

    // --- Files: layer1 whiteout removed hello; world + motd remain ---
    let find = |p: &str| image.files.iter().find(|f| f.path == p);
    if find("/bin/hello").is_some() {
        return Err("whiteout did not remove /bin/hello");
    }
    let world = find("/bin/world").ok_or("/bin/world missing from assembled rootfs")?;
    if world.data != WORLD {
        return Err("/bin/world has wrong contents");
    }
    let motd = find("/etc/motd").ok_or("/etc/motd missing from assembled rootfs")?;
    if motd.data != MOTD {
        return Err("/etc/motd has wrong contents");
    }
    match find("/etc") {
        Some(d) if d.is_dir => {}
        _ => return Err("/etc directory missing from assembled rootfs"),
    }

    // --- Config parsed correctly ---
    let c = &image.config;
    if c.entrypoint != ["/bin/world", "--flag"] {
        return Err("image entrypoint parsed incorrectly");
    }
    if c.cmd != ["arg1"] {
        return Err("image cmd parsed incorrectly");
    }
    if !c.env.iter().any(|e| e == "PATH=/bin") {
        return Err("image env missing PATH");
    }
    if c.cwd != "/root" {
        return Err("image WorkingDir parsed incorrectly");
    }

    // --- A garbage bundle is rejected, not a panic ---
    if oci::unpack(b"not a tar at all, just bytes").is_ok() {
        return Err("unpack accepted a non-tar bundle");
    }

    Ok(())
}

/// Bring up an ext2 server on the ext2 disk and register it as a VFS mount,
/// returning the mount id. Shared by the FS/container tests.
///
/// Arch-neutral as of 8.10. It was x86-gated because its only callers were the five
/// container tests, and that is the whole of the port: the body spawns an `ext2-server`
/// at ring 3 and registers a mount, both of which aarch64 has had since 8.5d and 8.6
/// respectively — `test_ext2_read` and friends have been driving the same code from their
/// own open-coded copies of this sequence since then.
fn bring_up_ext2_mount(block_name: &'static str, ep_name: &'static str) -> Result<u64, &'static str> {
    use alloc::boxed::Box;
    use crate::drivers::block::BlockDevice;
    use crate::drivers::virtio::blk::VirtioBlk;
    use crate::drivers::{block, block_server};
    use crate::ipc;
    use crate::mm::shared::SharedRegion;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched;

    let mut ext2_index = None;
    for dev in virtio::devices_of_kind(VirtioKind::Block) {
        let blk = match VirtioBlk::init(&dev) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut buf = [0u8; 512];
        if blk.read_blocks(2, &mut buf).is_ok() && buf[56] == 0x53 && buf[57] == 0xEF {
            ext2_index = Some(block::register(block_name, Box::new(blk)));
            break;
        }
    }
    let idx = ext2_index.ok_or("no ext2 disk found")?;
    let block_handle = block_server::start(idx);
    let client = SharedRegion::alloc(128 * 1024).ok_or("client region alloc failed")?;
    let fs_ep = ipc::create_endpoint(ep_name);
    spawn_server(ServerConfig {
        name: "ext2-server",
        binary: embedded::EXT2_SERVER,
        fs_endpoint: fs_ep,
        block_endpoint: block_handle.endpoint,
        shared: Some(block_handle.region),
        client_shared: Some(client),
        heap_bytes: 2 * 1024 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    // Wait until the server is parked in SYS_RECEIVE rather than guessing a
    // yield count; see `await_server_ready`.
    await_server_ready(fs_ep, "ext2-server never reached its receive loop")?;
    Ok(crate::fs::register_mount(fs_ep, client))
}

/// An ext2 mount for tests that do not need one of their own. Brought up by whichever of them
/// runs first.
///
/// Block servers never exit and the kernel has slots for 16, which the suite would otherwise
/// go past. The tests that share this must not depend on what another one left on the disk.
fn shared_ext2_mount() -> Result<u64, &'static str> {
    use core::sync::atomic::{AtomicU64, Ordering};
    static MOUNT: AtomicU64 = AtomicU64::new(u64::MAX);

    let existing = MOUNT.load(Ordering::SeqCst);
    if existing != u64::MAX {
        return Ok(existing);
    }
    let mount = bring_up_ext2_mount("ext2-disk-shared", "ext2-shared")?;
    MOUNT.store(mount, Ordering::SeqCst);
    Ok(mount)
}

/// Test the Phase 5.5 container runtime end to end: synthesize an image whose
/// entrypoint `/init` is a real Linux ELF, assemble its rootfs on an ext2 mount,
/// launch it as a capability-isolated Linux container, and verify it ran and
/// exited cleanly.
///
/// This is the payoff of Phases 5.0–5.4: the entrypoint ELF round-trips **image
/// bundle → written to the rootfs → loaded back from the rootfs via the VFS →
/// run as a Linux process rooted at that rootfs**. The `linux-smoke` probe serves
/// as the entrypoint (it self-checks the Linux syscall surface and reports to a
/// result page), so a green run also proves syscalls work inside the container.
fn test_container_run() -> Result<(), &'static str> {
    use crate::container;
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded};
    use crate::sched;

    // linux-smoke's result page + success magic (it is our entrypoint here).
    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x5A11_D0C5_10AD_ED11;

    let mount = bring_up_ext2_mount("ext2-disk-container", "ext2-container")?;

    // Build an image bundle whose single layer contains /init = the linux-smoke
    // ELF, with an Entrypoint of ["/init"].
    let layer = make_tar(&[("init", embedded::LINUX_SMOKE, b'0')]);
    let config = br#"{"config":{"Entrypoint":["/init"],"Env":["PATH=/bin"],"WorkingDir":"/"}}"#;
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    let bundle = make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer.tar", &layer, b'0'),
    ]);

    // Assemble the rootfs + create the container process (not yet running).
    let pid = container::create(&bundle, mount).map_err(|_| "container::create failed")?;

    // Map the entrypoint's result page before launch.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;

    container::start(pid);

    // Wait for the container to signal success on its result page.
    let mut signalled = false;
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the container writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            if u64::from_le_bytes(s[8..16].try_into().unwrap()) != 0 {
                process::destroy_process(pid);
                return Err("container entrypoint reported a failure code");
            }
            signalled = true;
            break;
        }
        sched::yield_now();
    }
    if !signalled {
        process::destroy_process(pid);
        return Err("container entrypoint did not run (loaded from rootfs?)");
    }

    // The exit status was captured by exit_group — once the container has actually reached
    // it. The result page is written before `exit_group`, so wait for the exit rather than
    // reading the status once; see the same fix in `test_container_registry` (Phase 9.2).
    let _ = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || process::exit_status(pid).is_some());
    let status = process::exit_status(pid);
    process::destroy_process(pid);
    match status {
        Some(0) => Ok(()),
        Some(_) => Err("container exit status was non-zero"),
        None => Err("container exit status was not captured"),
    }
}

/// Container isolation is *enforced*, not incidental (Phase 5.7). Runs the
/// `isolation-smoke` probe as a container `/init` over a bundle that also stages
/// `/only` (known bytes). The probe (see `servers/isolation-smoke`) asserts, from
/// inside the container:
///   1. it can read its own rootfs file (`/only`) — positive control;
///   2. `openat("../../../../only")` **succeeds and returns the same bytes** —
///      the `..` clamp is live on the syscall path (not a vacuous `-ENOENT`);
///   3. a genuinely-absent path fails;
///   4. `socket(AF_INET, SOCK_DGRAM, 0)` returns exactly `-EPERM` — the container
///      holds no `SOCKET_FACTORY` capability.
/// The probe reports code 0 only if *all four* hold; any failure carries a
/// distinct code (see the probe's module doc). We assert code 0.
fn test_container_isolation() -> Result<(), &'static str> {
    use crate::container;
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded};
    use crate::sched;

    // isolation-smoke's result page + success magic.
    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x1501_A710_0ADE_D011;

    let mount = bring_up_ext2_mount("ext2-disk-isolation", "ext2-isolation")?;

    // Bundle: /init = the isolation probe, /only = a known >=8-byte payload (the
    // probe reads an 8-byte word and byte-compares the direct vs clamped reads).
    let layer = make_tar(&[
        ("init", embedded::ISOLATION_SMOKE, b'0'),
        ("only", b"ISOLATED\n", b'0'),
    ]);
    let config = br#"{"config":{"Entrypoint":["/init"],"Env":["PATH=/bin"],"WorkingDir":"/"}}"#;
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    let bundle = make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer.tar", &layer, b'0'),
    ]);

    let pid = container::create(&bundle, mount).map_err(|_| "container::create failed")?;

    // Map the probe's result page before launch.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;

    container::start(pid);

    let mut code: Option<u64> = None;
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the container writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            code = Some(u64::from_le_bytes(s[8..16].try_into().unwrap()));
            break;
        }
        sched::yield_now();
    }

    // Tear the container down regardless of outcome (also exercises the teardown
    // path on an already-Exited process).
    process::destroy_process(pid);

    match code {
        Some(0) => Ok(()),
        Some(1) => Err("isolation: positive-control open(/only) failed"),
        Some(2) => Err("isolation: positive-control read(/only) failed"),
        Some(3) => Err("isolation: clamped open/read of ../../../../only failed"),
        Some(4) => Err("isolation: escape read != direct read (clamp not live)"),
        Some(5) => Err("isolation: an absent path opened (phantom file)"),
        Some(6) => Err("isolation: socket() was ALLOWED (capability bypass!)"),
        Some(7) => Err("isolation: socket() denied but not with -EPERM"),
        Some(_) => Err("isolation: probe reported an unknown code"),
        None => Err("isolation probe did not run"),
    }
}

/// Per-container rootfs confinement (Phase 6.1b). Proves both halves of the
/// boundary against a container confined to `/c/conftest` on a mount that also
/// holds a real `/host_secret` at its root:
///   - **assembly-time clamp**: a malicious image path (`../../evil`) is clamped
///     *into* the base, not written at the mount root, and `/host_secret` is not
///     clobbered;
///   - **runtime confinement**: the `confine-smoke` probe reads its own `/only`
///     but cannot open `/host_secret` (directly or via `..` escape).
fn test_container_confinement() -> Result<(), &'static str> {
    use crate::container;
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self, embedded};
    use crate::sched;

    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0xC0F1_110E_0ADE_D011;

    let mount = bring_up_ext2_mount("ext2-disk-confine", "ext2-confine")?;

    // Stage a real secret at the MOUNT ROOT (outside any container base). If
    // confinement were broken, the probe would open this and the test would fail —
    // so the test is non-vacuous.
    let fd = crate::fs::kcreate(mount, b"/host_secret").map_err(|_| "stage /host_secret failed")?;
    crate::fs::kwrite(mount, fd, 0, b"HOSTDATA").map_err(|_| "write /host_secret failed")?;
    let _ = crate::fs::kclose(mount, fd);

    // Image: /init = confine-smoke, its own /only, and a MALICIOUS layer path
    // `../../evil` that tries to escape the base at assembly time.
    let layer = make_tar(&[
        ("init", embedded::CONFINE_SMOKE, b'0'),
        ("only", b"OK", b'0'),
        ("../../evil", b"PWNED", b'0'),
    ]);
    let config = br#"{"config":{"Entrypoint":["/init"],"Env":["PATH=/bin"],"WorkingDir":"/"}}"#;
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    let bundle = make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer.tar", &layer, b'0'),
    ]);

    let base = "/c/conftest";
    let (pid, _) =
        container::create_confined(&bundle, mount, Some(base)).map_err(|_| "create_confined failed")?;

    // ASSEMBLY CLAMP: `../../evil` must have been clamped INTO the base, not written
    // at the mount root; `/host_secret` must be intact.
    if crate::fs::kstat(mount, b"/evil").is_ok() {
        process::destroy_process(pid);
        return Err("assembly escape: /evil written at the mount root");
    }
    if crate::fs::kstat(mount, b"/c/conftest/evil").is_err() {
        process::destroy_process(pid);
        return Err("assembly: clamped file not found under the base");
    }
    match crate::fs::kstat(mount, b"/host_secret") {
        Ok((8, false)) => {}
        _ => {
            process::destroy_process(pid);
            return Err("/host_secret clobbered or wrong size");
        }
    }

    // RUNTIME CONFINEMENT: run the probe; map its result page first.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;
    container::start(pid);

    let mut code: Option<u64> = None;
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the container writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            code = Some(u64::from_le_bytes(s[8..16].try_into().unwrap()));
            break;
        }
        sched::yield_now();
    }
    process::destroy_process(pid);
    match code {
        Some(0) => Ok(()),
        Some(1) => Err("confine: positive-control open(/only) failed"),
        Some(2) => Err("confine: /host_secret was OPENABLE (confinement broken!)"),
        Some(3) => Err("confine: `..` escape to /host_secret succeeded"),
        Some(_) => Err("confine: probe reported an unknown code"),
        None => Err("confine probe did not run"),
    }
}

/// Test SHA-256 against known FIPS 180-4 vectors (used for registry blob digest
/// verification, Phase 5.6).
fn test_sha256() -> Result<(), &'static str> {
    use crate::oci::sha256;
    if sha256::hex(&sha256::sha256(b"")) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
        return Err("sha256(\"\") mismatch");
    }
    if sha256::hex(&sha256::sha256(b"abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
        return Err("sha256(\"abc\") mismatch");
    }
    // A message spanning multiple blocks (56 bytes → padding crosses a block).
    let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    if sha256::hex(&sha256::sha256(msg)) != "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" {
        return Err("sha256(multi-block) mismatch");
    }
    if !sha256::verify(b"abc", "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        return Err("sha256::verify accepted-form failed");
    }
    if sha256::verify(b"abc", "sha256:0000000000000000000000000000000000000000000000000000000000000000") {
        return Err("sha256::verify accepted a wrong digest");
    }
    Ok(())
}

/// Wrap `data` in a minimal RFC-1952 gzip member (test helper).
///
/// The DEFLATE body uses **stored (uncompressed) blocks** (BTYPE=00) rather than
/// an actual compressor: `miniz_oxide::deflate::CompressorOxide` is ~100 KiB and
/// blows the 16 KiB kernel test stack, whereas emitting stored blocks needs no
/// working state. This still fully exercises the production `pull` decompress
/// path — `gzip::decompress` parses the RFC-1952 header and inflates via
/// `miniz_oxide::inflate` (which handles stored blocks like any other).
fn make_gzip(data: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]); // header (FLG=0)
    // DEFLATE stored blocks: one per <=65535-byte chunk. Each block header byte is
    // BFINAL (bit 0) | BTYPE=00 (bits 1-2); a stored block then byte-aligns and is
    // LEN(2, LE) NLEN(2, LE = ~LEN) followed by LEN literal bytes.
    if data.is_empty() {
        out.push(0x01); // a single final, empty stored block
        out.extend_from_slice(&[0, 0, 0xff, 0xff]);
    } else {
        let mut chunks = data.chunks(0xFFFF).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            out.push(if last { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&[0, 0, 0, 0]); // CRC32 (not checked by our decompressor)
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // ISIZE
    out
}

/// Test the Phase 5.6 registry pull pipeline end to end over a mock HTTP
/// connection: manifest v2 + digest-verified config/gzipped-layer blobs → an
/// assembled [`Image`]. Exercises the HTTP response parser, SHA-256 verification,
/// gzip decompression, and registry-format layer assembly — deterministically,
/// with no live network. (The live TCP `Connection` + a `guestfwd` registry is a
/// documented follow-up.)
///
/// **Portable as of Phase 8.5d.** Nothing here was ever architecture-specific: the
/// pipeline is pure byte-shuffling over an in-memory mock, and the one thing keeping it
/// x86-only was that the layer's payload was `LINUX_SMOKE`, an ELF that exists only in the
/// amd64 staging directory. The test never *runs* that payload — it is a file the pull
/// must reproduce byte-for-byte — so it is now `ELF_SMOKE`, which is staged for both.
///
/// Note what that swap does and does not change. It keeps the property the test is for
/// (bytes in = bytes out through gzip, tar and digest verification) and keeps the payload
/// a real, non-trivial file rather than a synthetic one. It does not make this a test of
/// the Linux personality; it never was.
fn test_registry_pull() -> Result<(), &'static str> {
    use crate::oci::{self, registry, sha256};
    use crate::process::embedded;
    use alloc::string::String;
    use alloc::vec::Vec;

    // Build the blobs: an image config, and a gzipped single-layer tar with /init.
    let config_blob = br#"{"config":{"Entrypoint":["/init"],"Env":["PATH=/bin"],"WorkingDir":"/"}}"#.to_vec();
    let layer_tar = make_tar(&[("init", embedded::ELF_SMOKE, b'0')]);
    let layer_blob = make_gzip(&layer_tar);

    let cfg_digest = alloc::format!("sha256:{}", sha256::hex(&sha256::sha256(&config_blob)));
    let layer_digest = alloc::format!("sha256:{}", sha256::hex(&sha256::sha256(&layer_blob)));

    let manifest = alloc::format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"{cfg}"}},"layers":[{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"{lyr}"}}]}}"#,
        cfg = cfg_digest,
        lyr = layer_digest,
    )
    .into_bytes();

    // Wrap a body in a minimal HTTP/1.1 200 response.
    let http = |body: &[u8]| -> Vec<u8> {
        let mut r = alloc::format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        r.extend_from_slice(body);
        r
    };

    // A mock Connection that answers by the request path.
    struct MockConn {
        manifest: Vec<u8>,
        config: Vec<u8>,
        layer: Vec<u8>,
        cfg_digest: String,
        layer_digest: String,
    }
    impl registry::Connection for MockConn {
        fn request(&mut self, request: &[u8]) -> Option<Vec<u8>> {
            let s = core::str::from_utf8(request).ok()?;
            if s.contains("/manifests/") {
                Some(self.manifest.clone())
            } else if s.contains(&self.cfg_digest) {
                Some(self.config.clone())
            } else if s.contains(&self.layer_digest) {
                Some(self.layer.clone())
            } else {
                None
            }
        }
    }

    // Sanity-check the HTTP response parser directly.
    let (status, body) = registry::http_body(&http(b"hello")).ok_or("http_body parse failed")?;
    if status != 200 || body != b"hello" {
        return Err("http_body returned wrong status/body");
    }

    let mut conn = MockConn {
        manifest: http(&manifest),
        config: http(&config_blob),
        layer: http(&layer_blob),
        cfg_digest,
        layer_digest,
    };

    let image = registry::pull(&mut conn, "registry.local", "library/demo", "latest")
        .map_err(|_| "registry::pull failed")?;

    // The layer's /init survived gunzip + untar + digest verification.
    let init = image
        .files
        .iter()
        .find(|f| f.path == "/init")
        .ok_or("/init missing from pulled image")?;
    if init.data != embedded::ELF_SMOKE {
        return Err("/init contents wrong after registry pull");
    }
    if image.config.entrypoint != ["/init"] {
        return Err("pulled image entrypoint wrong");
    }

    // A tampered layer blob must fail digest verification.
    let mut bad_layer = image_bad_layer(&layer_blob);
    conn.layer = http(&bad_layer);
    bad_layer.clear();
    match registry::pull(&mut conn, "registry.local", "library/demo", "latest") {
        Err(oci::OciError::DigestMismatch) => {}
        _ => return Err("registry::pull accepted a tampered (wrong-digest) layer"),
    }
    Ok(())
}

/// Flip a byte in a copy of a blob (to break its digest), test helper.
fn image_bad_layer(blob: &[u8]) -> alloc::vec::Vec<u8> {
    let mut b = blob.to_vec();
    if let Some(x) = b.last_mut() {
        *x ^= 0xff;
    }
    b
}

/// Registry-input hardening (Phase 5.6, Momus review): the manifest/config JSON
/// and layer blobs are **untrusted** — a hostile registry controls both — so the
/// parsers must fail closed on hostile shapes instead of exhausting the stack,
/// exhausting the heap, or panicking. This locks in the fixes:
///
/// - **Deep JSON** (`[[[[…`) must return `None` (bounded recursion), not overflow
///   the kernel stack.
/// - **Content-Length overflow** (`Content-Length: <usize::MAX>`) must return
///   `None`, not panic on `body_start + n` (debug-build overflow check).
fn test_registry_hardening() -> Result<(), &'static str> {
    use crate::oci::{json, registry};
    use alloc::vec::Vec;

    // Deeply-nested JSON well past MAX_DEPTH (64): must reject, not crash.
    let mut deep = Vec::new();
    for _ in 0..500 {
        deep.push(b'[');
    }
    for _ in 0..500 {
        deep.push(b']');
    }
    if json::parse(&deep).is_some() {
        return Err("json::parse accepted 500-deep nesting (should bound recursion)");
    }
    // A modestly-nested valid document still parses (depth well under the limit).
    if json::parse(br#"{"a":{"b":{"c":[1,2,3]}}}"#).is_none() {
        return Err("json::parse rejected a shallow valid document");
    }

    // Absurd Content-Length must yield None (no arithmetic-overflow panic), not a
    // truncated/over-read body.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nhi".to_vec();
    if registry::http_body(&resp).is_some() {
        return Err("http_body accepted an overflowing Content-Length");
    }
    // A sane Content-Length still parses.
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
    match registry::http_body(&ok) {
        Some((200, body)) if body == b"hi" => Ok(()),
        _ => Err("http_body mis-parsed a valid response"),
    }
}

/// HTTP request parser (Phase 6.0): parse a GET with a Docker version prefix +
/// query and a POST with a JSON body, then confirm hostile/malformed inputs fail
/// closed (return `None`, never panic/hang).
fn test_http_request() -> Result<(), &'static str> {
    use crate::http;
    use alloc::string::String;

    // GET with a `/v1.43` version prefix + query string + headers.
    let get = b"GET /v1.43/containers/json?all=1&limit=5 HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\r\n";
    let r = http::parse_request(get).ok_or("GET parse failed")?;
    if r.method != "GET" {
        return Err("GET method wrong");
    }
    if r.path != "/containers/json" {
        return Err("version prefix not stripped from path");
    }
    if r.api_version.as_deref() != Some("1.43") {
        return Err("api_version wrong");
    }
    if r.query != "all=1&limit=5" {
        return Err("query wrong");
    }
    if r.query_param("all") != Some("1") || r.query_param("limit") != Some("5") {
        return Err("query_param wrong");
    }
    if r.query_param("missing").is_some() {
        return Err("query_param matched a missing key");
    }
    if r.header("host") != Some("localhost") {
        return Err("case-insensitive header lookup failed");
    }
    if r.header("Accept") != Some("application/json") {
        return Err("header value wrong");
    }
    if !r.body.is_empty() {
        return Err("GET body should be empty");
    }

    // POST with a JSON body via Content-Length (no version prefix).
    let payload = br#"{"Image":"busybox"}"#;
    let mut post = String::from("POST /containers/create HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: ");
    post.push_str(&alloc::format!("{}", payload.len()));
    post.push_str("\r\n\r\n");
    let mut bytes = post.into_bytes();
    bytes.extend_from_slice(payload);
    let r = http::parse_request(&bytes).ok_or("POST parse failed")?;
    if r.method != "POST" || r.path != "/containers/create" {
        return Err("POST request line wrong");
    }
    if r.api_version.is_some() {
        return Err("POST reported a spurious api_version");
    }
    if &r.body[..] != &payload[..] {
        return Err("POST body mismatch");
    }

    // Malformed / hostile inputs must return None (fail closed), never panic.
    if http::parse_request(b"not an http request at all").is_some() {
        return Err("garbage (no CRLFCRLF) was accepted");
    }
    // Content-Length beyond MAX_BODY -> reject.
    if http::parse_request(b"POST / HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n").is_some() {
        return Err("oversized Content-Length accepted");
    }
    // Content-Length present but the body is truncated -> reject.
    if http::parse_request(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\nshort").is_some() {
        return Err("truncated body accepted");
    }
    // Chunked transfer-encoding is unsupported -> reject.
    if http::parse_request(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").is_some() {
        return Err("chunked transfer-encoding accepted");
    }
    // Too many headers -> reject.
    let mut flood = String::from("GET / HTTP/1.1\r\n");
    for i in 0..(http::MAX_HEADERS + 2) {
        flood.push_str(&alloc::format!("X-H{i}: v\r\n"));
    }
    flood.push_str("\r\n");
    if http::parse_request(flood.as_bytes()).is_some() {
        return Err("header flood accepted");
    }

    Ok(())
}

/// JSON serializer (Phase 6.0): exact compact output, correct escaping, and a
/// parse → serialize round-trip (used to build Docker Engine API responses).
fn test_json_serialize() -> Result<(), &'static str> {
    use crate::oci::json::{self, Value};
    use alloc::string::String;
    use alloc::vec;

    // Exact compact output, keys in insertion order.
    let v = Value::Object(vec![
        (String::from("Id"), Value::Str(String::from("abc123"))),
        (String::from("Running"), Value::Bool(true)),
        (String::from("ExitCode"), Value::Num(0.0)),
        (
            String::from("Names"),
            Value::Array(vec![Value::Str(String::from("/web"))]),
        ),
    ]);
    let expect = br#"{"Id":"abc123","Running":true,"ExitCode":0,"Names":["/web"]}"#;
    if &v.to_bytes()[..] != &expect[..] {
        return Err("object serialization mismatch");
    }

    // String escaping: quote, backslash, newline, tab.
    let s = Value::Str(String::from("a\"b\\c\nd\te"));
    if &s.to_bytes()[..] != &br#""a\"b\\c\nd\te""#[..] {
        return Err("string escaping wrong");
    }
    // A control character escapes to \u00XX (U+0001 -> the 8 bytes: backslash-u-0-0-0-1 in quotes).
    if &Value::Str(String::from("\u{1}")).to_bytes()[..] != b"\"\\u0001\"" {
        return Err("control-char escaping wrong");
    }
    // A non-integer number keeps a decimal; an integer-valued one does not.
    if &Value::Num(42.0).to_bytes()[..] != b"42" {
        return Err("integer number serialization wrong");
    }

    // Round-trip: a compact document parses and re-serializes byte-for-byte.
    let doc = br#"{"a":1,"b":[true,false,null],"c":"x y","n":42}"#;
    let parsed = json::parse(doc).ok_or("round-trip parse failed")?;
    if &parsed.to_bytes()[..] != &doc[..] {
        return Err("round-trip mismatch");
    }

    Ok(())
}

/// Container metadata registry (Phase 6.1): create two containers, verify the
/// table + id-prefix/name lookup + metadata, drive the state machine, run one
/// end-to-end so a real exit updates its row, then remove a row.
fn test_container_registry() -> Result<(), &'static str> {
    use crate::container::registry::{self, ContainerState};
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self};
    use crate::sched;

    // linux-smoke (the demo /init) reports to this page and exits 0.
    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x5A11_D0C5_10AD_ED11;

    let mount = bring_up_ext2_mount("ext2-disk-registry", "ext2-registry")?;

    // Two containers from the demo image, with explicit names.
    let id1 = registry::create_on_mount("demo", "web", mount).map_err(|_| "create web failed")?;
    let id2 = registry::create_on_mount("demo", "db", mount).map_err(|_| "create db failed")?;
    if id1 == id2 {
        return Err("two containers got the same id");
    }

    // The table lists both; look up by id-prefix and by name; a miss returns None.
    let list = registry::list();
    if list.iter().filter(|c| c.id == id1 || c.id == id2).count() != 2 {
        return Err("both containers not listed");
    }
    let by_prefix = registry::lookup(&id1[..8]).ok_or("id-prefix lookup failed")?;
    if by_prefix.id != id1 {
        return Err("id-prefix resolved to the wrong container");
    }
    let by_name = registry::lookup("db").ok_or("name lookup failed")?;
    if by_name.id != id2 {
        return Err("name lookup resolved to the wrong container");
    }
    if registry::lookup("nonesuch-xyz").is_some() {
        return Err("lookup matched a nonexistent container");
    }

    // Metadata is captured: image, a non-empty command, and state Created.
    let web = registry::lookup(&id1).ok_or("web vanished")?;
    if web.image != "demo" || web.name != "web" {
        return Err("web metadata wrong");
    }
    if web.command.is_empty() {
        return Err("command not captured");
    }
    if web.state != ContainerState::Created {
        return Err("new container not in Created state");
    }

    // State machine (pure table ops): Created -> Running -> Exited.
    registry::set_state(&id1, ContainerState::Running);
    if registry::lookup(&id1).unwrap().state != ContainerState::Running {
        return Err("set_state(Running) not reflected");
    }
    registry::note_exit(web.pid, 7);
    if registry::lookup(&id1).unwrap().state != ContainerState::Exited(7) {
        return Err("note_exit not reflected");
    }
    // The web process was created but never started; free it.
    process::destroy_process(web.pid);

    // Run the db container end-to-end so a *real* exit updates its row.
    let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
    process::with_address_space(by_name.pid, |a| {
        region.map_into(a, VirtAddr::new(RESULT_VADDR));
    })
    .ok_or("mapping result region failed")?;
    registry::set_state(&id2, ContainerState::Running);
    crate::container::start(by_name.pid);

    let mut ran = false;
    for _ in 0..400_000 {
        // SAFETY: kernel-owned region; the container writes the same memory.
        let s = unsafe { region.as_slice_mut() };
        if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
            ran = true;
            break;
        }
        sched::yield_now();
    }
    if !ran {
        process::destroy_process(by_name.pid);
        return Err("db container did not run");
    }
    // Wait for the exit itself, not just the result. The payload writes `RESULT_MAGIC`
    // and its stdout line *before* it calls `exit_group`, so the loop above can see the
    // magic while the task is still running. Reading `exit_status` once at that moment
    // found `None`, skipped `note_exit`, and left the row `Running`. That was observed in
    // a Phase 9.2 aarch64 run under load: `linux-smoke ok` printed, no `exit_group` line,
    // then `db row not Exited(0)`. A pre-existing race, not a 9.2 regression.
    //
    // **And no `registry::note_exit` by hand any more (Phase 9.3).** This test used to call
    // it itself after reading the exit status, which is why it passed while a container
    // started through the management API sat at `running` in `docker ps` forever: the
    // kernel's own exit path never told the registry. `exit_group` now does, through
    // `process::record_exit`, so the row must reach `Exited` with nobody's help.
    if !wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        matches!(registry::lookup(&id2).map(|m| m.state), Some(ContainerState::Exited(_)))
    }) {
        process::destroy_process(by_name.pid);
        return Err("db container exited but its registry row never left Running");
    }
    process::destroy_process(by_name.pid);
    if registry::lookup(&id2).unwrap().state != ContainerState::Exited(0) {
        return Err("db row not Exited(0) after a real exit");
    }

    // Removal (docker rm): the row is gone; the other remains.
    if !registry::remove(&id2) {
        return Err("remove returned false for an existing container");
    }
    if registry::lookup(&id2).is_some() {
        return Err("removed container still resolvable");
    }
    if registry::lookup(&id1).is_none() {
        return Err("removing one container dropped another");
    }

    Ok(())
}

/// Per-container stdout/stderr capture (Phase 6.2). Runs the demo container (whose
/// `/init`, linux-smoke, writes `"linux-smoke ok\n"` to fd 1), then reads the
/// capture buffer back — proving output is captured per-container, **survives the
/// process** (the pid is destroyed before the read), is **independent** across two
/// containers, and is dropped on removal.
fn test_container_logs() -> Result<(), &'static str> {
    use crate::container::registry;
    use crate::mm::addr::VirtAddr;
    use crate::mm::shared::SharedRegion;
    use crate::process::{self};
    use crate::sched;

    const RESULT_VADDR: u64 = 0x0600_0000;
    const RESULT_MAGIC: u64 = 0x5A11_D0C5_10AD_ED11;
    const MARKER: &[u8] = b"linux-smoke ok";

    // Run a demo container to completion, returning its id. The result page must be
    // mapped (linux-smoke writes to it before exiting).
    fn run_demo(mount: u64, name: &str) -> Result<alloc::string::String, &'static str> {
        let id = registry::create_on_mount("demo", name, mount).map_err(|_| "create failed")?;
        let pid = registry::lookup(&id).ok_or("row missing")?.pid;
        let region = SharedRegion::alloc(4096).ok_or("region alloc failed")?;
        process::with_address_space(pid, |a| {
            region.map_into(a, VirtAddr::new(RESULT_VADDR));
        })
        .ok_or("map region failed")?;
        registry::set_state(&id, registry::ContainerState::Running);
        crate::container::start(pid);
        let mut ran = false;
        for _ in 0..400_000 {
            // SAFETY: kernel-owned region; the container writes the same memory.
            let s = unsafe { region.as_slice_mut() };
            if u64::from_le_bytes(s[0..8].try_into().unwrap()) == RESULT_MAGIC {
                ran = true;
                break;
            }
            sched::yield_now();
        }
        if !ran {
            process::destroy_process(pid);
            return Err("demo container did not run");
        }
        if let Some(code) = process::exit_status(pid) {
            registry::note_exit(pid, code);
        }
        // Destroy the process — the log must remain readable afterwards.
        process::destroy_process(pid);
        Ok(id)
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
    }

    let mount = bring_up_ext2_mount("ext2-disk-logs", "ext2-logs")?;

    let id1 = run_demo(mount, "logA")?;
    // Captured, and readable AFTER the process is gone (buffer keyed by id, not pid).
    let log1 = registry::logs(&id1, None).ok_or("logs(id1) returned None")?;
    if !contains(&log1, MARKER) {
        return Err("container stdout was not captured");
    }

    // A second container's buffer is independent.
    let id2 = run_demo(mount, "logB")?;
    let log2 = registry::logs(&id2, None).ok_or("logs(id2) returned None")?;
    if !contains(&log2, MARKER) {
        return Err("second container's stdout not captured");
    }

    // Removing one drops its log but not the other's (independent storage).
    if !registry::remove(&id1) {
        return Err("remove(id1) returned false");
    }
    if registry::logs(&id1, None).is_some() {
        return Err("removed container's log still present");
    }
    if registry::logs(&id2, None).is_none() {
        return Err("removing one container dropped another's log");
    }

    // A non-container / unknown id yields None (no buffer allocated for it).
    if registry::logs("no-such-container", None).is_some() {
        return Err("logs() returned a buffer for an unknown container");
    }

    Ok(())
}

/// Management ABI capability gate (Phase 6.3). Proves the security property the
/// sub-phase adds: the container control surface is *ambient-authority-free*. A
/// process holding the [`CapType::Management`] sentinel reaches every management op
/// (list/inspect/create/start/stop/logs/node_info + open a listener); a process
/// **without** it — or holding a wrong-type capability — is denied at *every* op,
/// before any work happens. Also checks the argument/lookup validation
/// (empty-image → InvalidArgument, missing container → NotFound), the lifecycle
/// guards (`start` only from `Created`; `stop` refuses an already-`Exited`
/// container), and that ops emit `ApiAccess` audit entries.
///
/// Deliberately **fast and self-contained**: it spawns no servers and runs no
/// container binary, so it adds negligible time to the suite's 90 s wall-clock
/// budget (an earlier version that brought up an ext2 mount + ran a container
/// tipped the whole run over that ceiling in CI). Registry rows are injected in a
/// chosen state via a test-only helper, which is enough because the guards reject
/// on state *before* touching the backing process. The positive create→start→run→
/// exit lifecycle is covered end-to-end by `test_container_registry`; the positive
/// `listen` (real inbound-TCP listener) is covered in Phase 6.4.
fn test_management_capability() -> Result<(), &'static str> {
    use crate::cap::{CapHandle, CapRights, CapType, Capability};
    use crate::container::registry::{self, ContainerState};
    use crate::mgmt::{self, MgmtError};
    use crate::process::{self};

    fn is_array(b: &[u8]) -> bool {
        b.first() == Some(&b'[')
    }
    fn is_object(b: &[u8]) -> bool {
        b.first() == Some(&b'{')
    }
    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
    }

    // The api-server stand-in: a process holding the Management authority.
    let (api, _) = process::create_process("mgmt-api", None);
    let mgmt_cap = process::with_cspace_mut(api, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Management,
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert management cap failed")?;

    // Snapshot the audit sequence so we can prove ApiAccess entries were logged.
    let seq_before = crate::audit::current_seq();

    // ===== CAP GATE (the heart): without the cap, EVERY op is denied =====
    // resolve_management runs first, so these deny before touching fs/net/registry.
    // A process with no capability at all (NULL handle) and one holding a
    // wrong-type cap must both be rejected uniformly — `listen` included, which is
    // how its cap gate is proven (the denial never reaches the socket layer).
    let (noperm, _) = process::create_process("mgmt-noperm", None);
    let bogus = process::with_cspace_mut(noperm, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Endpoint { endpoint_id: 1, badge: 0 },
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert bogus cap failed")?;

    for &h in &[CapHandle::NULL, bogus] {
        let denied = matches!(mgmt::list(noperm, h), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::inspect(noperm, h, "x"), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::create(noperm, h, "demo", "x"), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::start(noperm, h, "x"), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::stop(noperm, h, "x"), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::logs(noperm, h, "x", None), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::node_info(noperm, h), Err(MgmtError::PermissionDenied))
            && matches!(mgmt::listen(noperm, h, 9000), Err(MgmtError::PermissionDenied));
        if !denied {
            return Err("a management op was permitted without the Management cap");
        }
    }

    // ===== WITH the cap: read ops reach the ABI and return JSON =====
    let list_json = mgmt::list(api, mgmt_cap).map_err(|_| "list denied for the cap holder")?;
    if !is_array(&list_json) {
        return Err("list did not return a JSON array");
    }
    let info_json = mgmt::node_info(api, mgmt_cap).map_err(|_| "node_info denied")?;
    if !is_object(&info_json) || !contains(&info_json, b"\"Containers\"") {
        return Err("node_info did not return the expected object");
    }

    // create: the cap holder reaches the ABI; an empty image is rejected there
    // (argument validation happens before any rootfs work).
    match mgmt::create(api, mgmt_cap, "", "") {
        Err(MgmtError::InvalidArgument) => {}
        _ => return Err("create with an empty image should be InvalidArgument"),
    }

    // inspect / logs of a missing container: reached (not denied), resolved NotFound.
    match mgmt::inspect(api, mgmt_cap, "no-such-container") {
        Err(MgmtError::NotFound) => {}
        _ => return Err("inspect of a missing container should be NotFound"),
    }
    match mgmt::logs(api, mgmt_cap, "no-such-container", None) {
        Err(MgmtError::NotFound) => {}
        _ => return Err("logs of a missing container should be NotFound"),
    }

    // ===== lifecycle guards (injected registry rows; no mount, no process) =====
    // A Created row: inspect resolves it and carries the /name.
    registry::insert_test_meta("mgmt-created", "created-box", "demo", ContainerState::Created);
    let inspect_json = mgmt::inspect(api, mgmt_cap, "created-box").map_err(|_| "inspect denied")?;
    if !contains(&inspect_json, b"/created-box") {
        return Err("inspect response missing the container name");
    }
    // logs is readable (empty buffer) for a real row.
    mgmt::logs(api, mgmt_cap, "created-box", None).map_err(|_| "logs denied for a real row")?;
    // list now shows it.
    if !contains(&mgmt::list(api, mgmt_cap).unwrap(), b"/created-box") {
        return Err("list did not include the created container");
    }

    // start rejects a missing container...
    match mgmt::start(api, mgmt_cap, "no-such-container") {
        Err(MgmtError::NotFound) => {}
        _ => return Err("start of a missing container should be NotFound"),
    }
    // ...and rejects a non-Created one. A Running row and an Exited row both refuse
    // start (double-start / restart-after-exit are unsupported); the guard rejects
    // on state before it would ever spawn the backing task.
    registry::insert_test_meta("mgmt-running", "running-box", "demo", ContainerState::Running);
    match mgmt::start(api, mgmt_cap, "running-box") {
        Err(MgmtError::InvalidState) => {}
        _ => return Err("start of a Running container should be InvalidState"),
    }
    registry::insert_test_meta("mgmt-exited", "exited-box", "demo", ContainerState::Exited(0));
    match mgmt::start(api, mgmt_cap, "exited-box") {
        Err(MgmtError::InvalidState) => {}
        _ => return Err("start of an Exited container should be InvalidState"),
    }
    // stop refuses an already-Exited container (rejects on state before terminate).
    match mgmt::stop(api, mgmt_cap, "exited-box") {
        Err(MgmtError::InvalidState) => {}
        _ => return Err("stop of an Exited container should be InvalidState"),
    }

    // Clean up the injected rows so they don't leak into later `ps`/`list` output.
    registry::remove(&registry::lookup("created-box").unwrap().id);
    registry::remove(&registry::lookup("running-box").unwrap().id);
    registry::remove(&registry::lookup("exited-box").unwrap().id);

    // ===== audit: the cap-holder's ops logged ApiAccess entries =====
    let after = crate::audit::last_entries(256);
    let api_events = after
        .iter()
        .filter(|e| e.seq >= seq_before)
        .filter(|e| e.operation == crate::audit::AuditOp::ApiAccess && e.source_pid == api)
        .count();
    if api_events == 0 {
        return Err("no ApiAccess audit entries were recorded for management ops");
    }

    process::destroy_process(api);
    process::destroy_process(noperm);
    Ok(())
}

/// Build a minimal DNS A-record query for "example.com" (29 bytes).
fn build_dns_query() -> [u8; 29] {
    let mut q = [0u8; 29];
    q[0] = 0x12; // transaction id (high)
    q[1] = 0x34; // transaction id (low)
    q[2] = 0x01; // flags: recursion desired
    q[5] = 0x01; // QDCOUNT = 1
    // QNAME: 7"example" 3"com" 0
    q[12] = 7;
    q[13..20].copy_from_slice(b"example");
    q[20] = 3;
    q[21..24].copy_from_slice(b"com");
    q[24] = 0;
    q[26] = 0x01; // QTYPE = A
    q[28] = 0x01; // QCLASS = IN
    q
}

/// Test UDP send/receive through the socket API end to end.
///
/// Brings the stack up with DHCP, then creates a UDP socket, binds it, and sends
/// a DNS query to slirp's DNS server (10.0.2.3:53). The **send path** — socket
/// creation, bind, and datagram transmission through the kernel router and the
/// ring-3 net server — is the hard assertion. The **reply** is best-effort:
/// slirp's DNS proxy resolves via the host, which a sandboxed CI may not permit;
/// the UDP transport round-trip itself is already proven deterministically by
/// `test_dhcp` (DHCP is UDP). When a reply does arrive it is validated.
fn test_udp_echo() -> Result<(), &'static str> {
    use crate::net::{net_service, socket};

    let _fs_ep = spawn_net_server_with_sockets(true, "virtio-net-udp")?;

    // Wait for DHCP so the interface has an address and default route. 10 s is far
    // more than a healthy lease exchange needs (test_dhcp, which ran earlier, does
    // the same handshake) while still bounding a stuck stack in wall-clock terms.
    const DHCP_TIMEOUT_TICKS: u64 = 1_000; // 100 Hz → 10 s
    if !wait_ticks(DHCP_TIMEOUT_TICKS, || {
        net_service::status().config.configured
    }) {
        return Err("DHCP did not configure before the UDP test");
    }

    // Create + bind a UDP socket via the kernel-internal socket API.
    let id = socket::ksocket_open().map_err(|_| "ksocket_open failed")?;
    socket::ksocket_bind(id, [0, 0, 0, 0], 5353).map_err(|_| "ksocket_bind failed")?;

    // Send a DNS query to slirp's DNS server. The send must be fully accepted.
    let query = build_dns_query();
    let sent = socket::ksocket_sendto(id, &query, [10, 0, 2, 3], 53)
        .map_err(|_| "ksocket_sendto failed")?;
    if sent != query.len() {
        return Err("sendto did not accept the whole datagram");
    }

    // Best-effort: try to receive the DNS response (see the doc comment). This one is
    // explicitly allowed to come back empty — a sandboxed CI may block slirp's DNS
    // proxy entirely — so keep the window short rather than spending suite budget
    // waiting for a reply that is not required to arrive.
    const DNS_REPLY_TIMEOUT_TICKS: u64 = 200; // 100 Hz → 2 s
    let mut buf = [0u8; 512];
    let mut got = false;
    wait_ticks(DNS_REPLY_TIMEOUT_TICKS, || {
        match socket::ksocket_recvfrom(id, &mut buf) {
            Ok((n, ip, port)) if n > 0 => {
                // First datagram decides it, matching the original single-shot check.
                got = ip == [10, 0, 2, 3]
                    && port == 53
                    && n >= 12
                    && buf[0] == query[0]
                    && buf[1] == query[1]
                    && (buf[2] & 0x80) != 0;
                true
            }
            _ => false,
        }
    });
    let _ = socket::ksocket_close(id);

    if got {
        crate::println!("  [test_udp_echo] DNS round-trip via slirp OK");
    } else {
        crate::println!(
            "  [test_udp_echo] send OK; no DNS reply (best-effort — transport proven by test_dhcp)"
        );
    }
    Ok(())
}

// ============================================================
//  test_tcp_client — outbound TCP connect through the socket API (Phase 4.6)
// ============================================================

/// Test the TCP client path end to end: create a TCP socket, connect out, and
/// drive the handshake through the net server + smoltcp.
///
/// Brings the stack up with DHCP, then drives an outbound TCP connect to
/// slirp's DNS address (10.0.2.3:53) and probes it, exercising the full client
/// plumbing: socket create, `connect`, and the non-blocking send/recv state
/// machine routed through the kernel router and the ring-3 net server.
///
/// The **hard assertions** are that every socket call returns a *sensible* result
/// (never a plumbing error) and drives the smoltcp state machine — connect is
/// accepted, and the send probe returns `WouldBlock` while the handshake is in
/// flight. The connection *outcome* is best-effort: slirp has no general TCP
/// listener and its DNS proxy does not answer TCP SYNs, so establishment /
/// refusal / a silently-dropped SYN are all acceptable (a deterministic TCP
/// round-trip against a real listener lands with the server path in 4.7). The
/// probe budget is bounded so a dropped SYN cannot hang the test.
fn test_tcp_client() -> Result<(), &'static str> {
    use crate::net::socket::SockError;
    use crate::net::{net_service, socket};
    use crate::sched;

    let _fs_ep = spawn_net_server_with_sockets(true, "virtio-net-tcp")?;

    // Wait for DHCP so the interface has an address and default route.
    let mut configured = false;
    for _ in 0..300_000 {
        if net_service::status().config.configured {
            configured = true;
            break;
        }
        sched::yield_now();
    }
    if !configured {
        return Err("DHCP did not configure before the TCP test");
    }

    // Create a TCP socket and begin connecting to slirp's DNS address over TCP.
    let id = socket::ksocket_open_tcp().map_err(|_| "ksocket_open_tcp failed")?;
    socket::ksocket_connect(id, [10, 0, 2, 3], 53).map_err(|_| "ksocket_connect failed")?;

    // Probe the connection with a small bounded budget. Each probe is a full IPC
    // round-trip to the net server, so the budget is kept modest — it is ample
    // for a real handshake to complete (a few round-trips) while a silently
    // dropped SYN just exhausts it quickly. Every reply must be one of the
    // expected outcomes: a plumbing error fails the test; `WouldBlock` (handshake
    // in flight) is expected and required at least once.
    let mut established = false;
    let mut refused = false;
    let mut saw_wouldblock = false;
    for _ in 0..2_000 {
        match socket::ksocket_send(id, &[]) {
            Ok(_) => {
                established = true;
                break;
            }
            Err(SockError::WouldBlock) => {
                saw_wouldblock = true;
                sched::yield_now();
            }
            Err(SockError::ConnectionRefused) => {
                refused = true;
                break;
            }
            Err(_) => {
                let _ = socket::ksocket_close(id);
                return Err("TCP send probe returned an unexpected error (bad plumbing)");
            }
        }
    }

    if established {
        // Established — attempt a best-effort DNS-over-TCP round-trip.
        let query = build_dns_query();
        let mut framed = [0u8; 31];
        framed[0..2].copy_from_slice(&(query.len() as u16).to_be_bytes());
        framed[2..].copy_from_slice(&query);
        let mut sent = 0usize;
        for _ in 0..2_000 {
            match socket::ksocket_send(id, &framed[sent..]) {
                Ok(n) => {
                    sent += n;
                    if sent >= framed.len() {
                        break;
                    }
                }
                Err(SockError::WouldBlock) => sched::yield_now(),
                Err(_) => break,
            }
        }
        let mut buf = [0u8; 512];
        let mut got = 0usize;
        for _ in 0..2_000 {
            match socket::ksocket_recv(id, &mut buf) {
                Ok(n) if n > 0 => {
                    got = n;
                    break;
                }
                Ok(_) => break,
                Err(SockError::WouldBlock) => sched::yield_now(),
                Err(_) => break,
            }
        }
        crate::println!("  [test_tcp_client] TCP established to 10.0.2.3:53; reply {} bytes", got);
    } else if refused {
        crate::println!("  [test_tcp_client] slirp refused TCP :53; client path + refusal detection OK");
    } else {
        // The send probe must have exercised the non-blocking path at least once.
        if !saw_wouldblock {
            let _ = socket::ksocket_close(id);
            return Err("TCP send probe never returned WouldBlock (state machine not advancing)");
        }
        crate::println!("  [test_tcp_client] no TCP listener at 10.0.2.3:53 (SYN dropped); client plumbing OK");
    }

    let _ = socket::ksocket_close(id);
    Ok(())
}

// ============================================================
//  test_api_server — ring-3 Docker Engine API over TCP (Phase 6.5)
// ============================================================

/// Prove the ring-3 `api-server` end to end: accept → HTTP parse → route → mgmt
/// ABI → JSON → reply. Supersedes `test_ring3_tcp_echo` — the api-server is now the
/// ring-3 inbound-TCP proof (it opens its listener via the same `mgmt::listen`
/// path), and this test folds in the fail-closed grant control.
///
/// Three phases:
/// 1. **Fail-closed control (cheap; no net-server).** Spawn the api-server *without*
///    the Management grant. Its `mgmt_listen` is denied (`PermissionDenied`) before
///    any NIC access, so it reports `DENIED`.
/// 2. **Routing/auth/JSON self-test (deterministic; no net-server).** Spawn the
///    api-server *with* the grant and the `SELF_TEST_FLAG` bit set in `arg1`. It runs
///    a fixed set of requests through `route` in-process (no TCP), records each HTTP
///    status, and exits. The kernel asserts the statuses are
///    `[200, 401, 401, 200, 400, 500, 409]` — each ≠ the catch-all 404, so this
///    proves the real GET/POST routing, bearer-token auth (no-token/wrong-token → 401,
///    correct-token → 200 on the same route), the untrusted request-body JSON parse,
///    `Image` extraction, and the create/start write verbs, without depending on the
///    timing-sensitive inbound-TCP path. A `Running` container is injected first so
///    the authed `start` request hits the state guard (409).
/// 3. **Live inbound smoke.** Bring the stack up with DHCP, spawn the api-server
///    *with* the grant on port 7 in serve-then-exit mode; the host peer (hostfwd
///    `127.0.0.1:15007 → guest:7`) sends a single authenticated `GET /containers/json`
///    (correct `Authorization: Bearer` header). The server parses, authenticates,
///    routes, replies, and closes the socket; the kernel asserts via the result page
///    that it served the request (count-based — this is a *transport* check that the
///    header round-trips over TCP; the auth *logic* is proven deterministically in
///    phase 2).
///
/// Registered before the other persistent net-server tests so it is the only
/// interface draining the NIC when it runs.
fn test_api_server() -> Result<(), &'static str> {
    use crate::container::registry;
    use crate::container::registry::ContainerState;
    use crate::ipc;
    use crate::mm::shared::SharedRegion;
    use crate::net::net_service;
    use crate::process::embedded;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::process::{self, ProcessId};
    use crate::sched;

    // Result-page contract shared with servers/api-server (commit word last).
    // Words: [0]=magic [1]=state [2]=served [3+i]=HTTP status of request i.
    const RESULT_MAGIC: u64 = 0x_4150_4953_5256_0000;
    const STATUS_SERVING: u64 = 1;
    const STATUS_DENIED: u64 = 2;
    const STATUS_ARRAY_OFF: usize = 3;
    // The api-server test listens on port 7 (reuses the existing hostfwd rule).
    const API_PORT: u64 = 7;
    // `arg1` top bit → the api-server runs its in-process self-test and exits (matches
    // `SELF_TEST_FLAG` in servers/api-server).
    const SELF_TEST_FLAG: u64 = 1 << 63;
    // Container id the self-test's `start` request targets; injected `Running` so the
    // start verb returns InvalidState → 409 (matches `SELF_TEST_CONTAINER`).
    const SELFTEST_ID: &str = "selftest-run";
    // The statuses the self-test's canned requests must elicit, in order:
    // GET /_ping=200 (auth-exempt); GET /containers/json no-token=401, wrong-token=401,
    // correct-token=200 (bearer auth, 6.6); POST create {}=400, {"Image":..}=500,
    // start=409 (all authed). Each ≠ the catch-all 404; the 401/200 contrast on the
    // same /containers/json route proves auth is enforced and a valid token passes.
    const SELFTEST_STATUS: [u64; 7] = [200, 401, 401, 200, 400, 500, 409];
    // Phase 3 live smoke: the host peer sends exactly one GET /_ping on one
    // connection; the server serves it then exits. Count-based (no content assert).
    const INBOUND_SERVED: u64 = 1;

    // Read the api-server's result page: Some((state, served)) once committed.
    fn read_result(region: &SharedRegion) -> Option<(u64, u64)> {
        // SAFETY: kernel-owned region, HHDM-aliased; in-bounds u64 slots.
        let base = unsafe { region.as_slice_mut() }.as_ptr() as *const u64;
        let magic = unsafe { core::ptr::read_volatile(base) };
        if magic != RESULT_MAGIC {
            return None;
        }
        let state = unsafe { core::ptr::read_volatile(base.add(1)) };
        let served = unsafe { core::ptr::read_volatile(base.add(2)) };
        Some((state, served))
    }

    // Read the recorded HTTP status of request `i` from the result page.
    fn read_status(region: &SharedRegion, i: usize) -> u64 {
        let base = unsafe { region.as_slice_mut() }.as_ptr() as *const u64;
        unsafe { core::ptr::read_volatile(base.add(STATUS_ARRAY_OFF + i)) }
    }

    // Spawn the api-server with a fresh result region mapped as its `shared` region.
    // `grant` selects the Management-cap grant; arg0 pins the listen port; `arg1`
    // carries either the serve-then-exit count or the SELF_TEST_FLAG bit.
    fn spawn_api(
        grant: bool,
        name: &'static str,
        ep_name: &'static str,
        arg1: u64,
    ) -> Result<(ProcessId, SharedRegion), &'static str> {
        let region = SharedRegion::alloc(4096).ok_or("result region alloc failed")?;
        let ep = ipc::create_endpoint(ep_name);
        let pid = spawn_server(ServerConfig {
            name,
            binary: embedded::API_SERVER,
            fs_endpoint: ep,
            block_endpoint: 0,
            shared: Some(region),
            client_shared: None,
            heap_bytes: 256 * 1024,
            arg0: API_PORT,
            arg1,
            filesystem_mount: None,
            grant_management: grant,
        });
        Ok((pid, region))
    }

    fn await_result(region: &SharedRegion, max: u32) -> Option<(u64, u64)> {
        for _ in 0..max {
            if let Some(res) = read_result(region) {
                return Some(res);
            }
            crate::sched::yield_now();
        }
        None
    }

    // --- Phase 1: fail-closed control (no net-server needed) ---
    let (noperm_pid, noperm_region) = spawn_api(false, "api-noperm", "api-ep-noperm", 0)?;
    let ctrl = await_result(&noperm_region, 400_000);
    process::destroy_process(noperm_pid);
    match ctrl {
        Some((STATUS_DENIED, _)) => {}
        Some((_, _)) => return Err("fail-closed control did not report DENIED"),
        None => return Err("fail-closed control never reported (server hung?)"),
    }

    // --- Phase 2: routing/JSON self-test (deterministic; no net-server) ---
    // Inject a Running container so the self-test's `start` request hits the state
    // guard (InvalidState → 409). The row's pid is a placeholder never dereferenced
    // on this guard-negative path. Removed after the assertion so it doesn't leak
    // into later list-based tests.
    registry::insert_test_meta(SELFTEST_ID, "selftest-box", "demo", ContainerState::Running);
    let (st_pid, st_region) = spawn_api(true, "api-selftest", "api-ep-selftest", SELF_TEST_FLAG)?;
    let st_result = await_result(&st_region, 2_000_000);
    let mut st_got = [0u64; SELFTEST_STATUS.len()];
    for (i, slot) in st_got.iter_mut().enumerate() {
        *slot = read_status(&st_region, i);
    }
    process::destroy_process(st_pid);
    registry::remove(SELFTEST_ID);
    match st_result {
        Some((STATUS_SERVING, served)) if served == SELFTEST_STATUS.len() as u64 => {}
        Some((_, served)) => {
            crate::println!(
                "  [test_api_server] self-test served {} (want {})",
                served,
                SELFTEST_STATUS.len()
            );
            return Err("api-server self-test did not run all canned requests");
        }
        None => return Err("api-server self-test never reported (server hung?)"),
    }
    if st_got != SELFTEST_STATUS {
        crate::println!(
            "  [test_api_server] self-test status mismatch: got {:?}, expected {:?}",
            st_got,
            SELFTEST_STATUS
        );
        return Err("api-server self-test returned unexpected response statuses");
    }
    crate::println!(
        "  [test_api_server] routing/auth/JSON self-test passed: statuses {:?}",
        st_got
    );

    // --- Phase 3: live inbound smoke ---
    let _fs_ep = spawn_net_server_with_sockets(true, "virtio-net-api")?;
    let mut configured = false;
    for _ in 0..300_000 {
        if net_service::status().config.configured {
            configured = true;
            break;
        }
        sched::yield_now();
    }
    if !configured {
        return Err("DHCP did not configure before the api-server test");
    }

    let (api_pid, api_region) = spawn_api(true, "api-server", "api-ep", INBOUND_SERVED)?;
    // The host peer sends one GET /_ping; the server serves it, closes its listener,
    // and exits. Wait until it is served (count-based; the response *content* is
    // already proven in phase 2) before tearing the server down.
    let mut served_ok = false;
    for _ in 0..2_000_000 {
        if let Some((state, served)) = read_result(&api_region) {
            if state == STATUS_SERVING && served >= INBOUND_SERVED {
                served_ok = true;
                break;
            }
        }
        sched::yield_now();
    }
    if !served_ok {
        process::destroy_process(api_pid);
        return Err("api-server did not serve the inbound request (inbound path?)");
    }
    process::destroy_process(api_pid);
    crate::println!(
        "  [test_api_server] live inbound smoke served {} request(s)",
        INBOUND_SERVED
    );
    Ok(())
}

// ============================================================
//  test_userspace_fault_kills_task — Phase 9.2
// ============================================================

/// How many userspace faults the whole suite provokes, and therefore what `RECOVERED`
/// must read at the end of a run.
///
/// The harness (`xtask`'s `check_suite_serial`) reads this constant **out of this file**
/// and fails the run unless the kernel's printed `RECOVERED:` equals it — the number comes
/// from the live counter, the expectation from the source, and neither can quietly follow
/// the other. A test that provokes a fault must raise this in the same commit, exactly as
/// a new test must raise `SUITE_SIZE`.
///
/// 3 before 9.5, one for each of its six `test_fault_*`, and five from
/// `test_dead_processes_leave_no_frames`, which runs a faulting process once per round.
const EXPECTED_FAULTS_RECOVERED: usize = 14;

// The two ring-3 payloads, one per fault class, assembled rather than hand-encoded (the
// `process::init` mechanism). Each is loaded as a flat server binary at the server code
// address and entered at its first byte. Neither makes a syscall, so neither depends on a
// syscall table; each faults on its first or second instruction, and what follows the
// faulting instruction is a second, different fault — so a kernel that resumed the task
// past the first one instead of killing it would be caught by the class and count checks
// rather than by luck.
//
// The memory fault stores to virtual address 0. No server maps page 0, on either
// architecture, so this is a not-present / translation fault from userspace.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
.section .rodata
.balign 16
.globl fault_payload_mem_start
.globl fault_payload_mem_end
.globl fault_payload_ud_start
.globl fault_payload_ud_end
fault_payload_mem_start:
    mov qword ptr [0], 0x5A
    ud2
fault_payload_mem_end:
fault_payload_ud_start:
    ud2
    mov qword ptr [0], 0x5A
fault_payload_ud_end:
"#
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
.section .rodata
.balign 16
.globl fault_payload_mem_start
.globl fault_payload_mem_end
.globl fault_payload_ud_start
.globl fault_payload_ud_end
fault_payload_mem_start:
    mov  x1, xzr
    str  x1, [x1]
    udf  #0
fault_payload_mem_end:
fault_payload_ud_start:
    udf  #0
    mov  x1, xzr
    str  x1, [x1]
fault_payload_ud_end:
"#
);

unsafe extern "C" {
    static fault_payload_mem_start: u8;
    static fault_payload_mem_end: u8;
    static fault_payload_ud_start: u8;
    static fault_payload_ud_end: u8;
}

/// The bytes between two `global_asm!` labels.
fn asm_blob(start: *const u8, end: *const u8) -> &'static [u8] {
    // SAFETY: each pair of symbols is defined by the `global_asm!` above and brackets a
    // contiguous run of bytes in `.rodata`, which lives for the whole kernel lifetime.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// Provoke one userspace fault and check, from outside the faulting task, that it was
/// recovered from by killing that task — **M1(a) and (b)** of the Phase 9 plan.
///
/// The assertions, and the failure each one catches:
///
/// * The recovery counter rises by **exactly one**. `>=` would pass a fault storm — a task
///   resumed into its faulting instruction, re-faulting forever while the node "lives".
///   Checked twice: once when the fault is recorded, and again after a settling period,
///   so a storm that starts *after* the first read is caught too.
/// * The record names this process and the expected class (and, for the memory fault,
///   address 0), with a PC inside the payload — so the counter cannot be satisfied by some
///   *other* fault elsewhere in the system.
/// * The task's state is **read out of the scheduler**: `Dead`, or its slot already
///   reclaimed (which `cleanup_dead_tasks` does only to dead tasks), and not in the ready
///   queue. Death is read, never inferred from "the suite carried on".
/// * The process is gone: the reaper ran `destroy_process` on it.
fn provoke_userspace_fault(
    name: &'static str,
    binary: &'static [u8],
    expect: crate::fault::FaultClass,
    expect_raw: u64,
) -> Result<(), &'static str> {
    use crate::fault;
    use crate::process;
    use crate::process::server::{spawn_server, ServerConfig};
    use crate::sched::{self, task::TaskState};

    /// Where `spawn_server` loads a flat binary (`process::server::SERVER_CODE_VIRT`).
    const CODE_VIRT: u64 = 0x0020_0000;

    let before = fault::faults_recovered();
    let pid = spawn_server(ServerConfig {
        name,
        binary,
        fs_endpoint: 0,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 0,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // Wait for the fault to be recorded *and* the reaper to have torn the process down.
    let done = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        fault::record_for_process(pid).is_some() && !process::exists(pid)
    });
    let record = fault::record_for_process(pid);
    if !done {
        return Err(match record {
            None => "the payload never faulted, or the fault was not recovered (no record)",
            Some(_) => "the fault was recorded but the reaper never destroyed the process",
        });
    }
    let record = record.unwrap();

    if fault::faults_recovered() != before + 1 {
        return Err("faults_recovered did not rise by exactly one for one provoked fault");
    }
    if record.class != expect {
        return Err("the recorded fault has the wrong class");
    }
    if record.raw != expect_raw {
        return Err("the recorded fault has the wrong vector / exception class");
    }
    if expect == fault::FaultClass::Memory && record.addr != 0 {
        return Err("the memory fault did not report address 0 (CR2 / FAR_EL1)");
    }
    if !(CODE_VIRT..CODE_VIRT + binary.len() as u64).contains(&record.pc) {
        return Err("the recorded PC is outside the payload — some other fault was counted");
    }

    match sched::task_state(record.task) {
        None | Some(TaskState::Dead) => {}
        Some(_) => return Err("the faulting task is not Dead in the scheduler"),
    }
    if sched::is_queued(record.task) {
        return Err("the faulting task is still in the ready queue");
    }

    // Settle, then re-check the counter: a storm that begins after the first read (a dead
    // task resumed later) shows up here as a second increment.
    let _ = wait_ticks(10, || false);
    if fault::faults_recovered() != before + 1 {
        return Err("faults_recovered kept rising after the kill — a fault storm");
    }
    match sched::task_state(record.task) {
        None | Some(TaskState::Dead) => Ok(()),
        Some(_) => Err("the faulting task came back to life after the kill"),
    }
}

/// A userspace fault kills the faulting task, not the node — Phase 9.2's acceptance.
///
/// Before 9.2 this test could not exist: either payload halted the machine on both
/// architectures (amd64 `FATAL — halting CPU`, a hang to the harness; aarch64 `panic!`, a
/// death mid-suite). Its passing line is therefore the node surviving two hardware faults
/// raised by userspace — one per class the recovery path distinguishes:
///
/// * **memory** — a store to an unmapped address (`#PF` / data abort from EL0);
/// * **instruction** — an undefined instruction (`#UD` / EC `0x00`). This is the case the
///   v1 plan's predicate got wrong on amd64: `#UD` pushes no error code, so the `#PF`
///   U/S bit it keyed on reads 0, "kernel", and halts.
fn test_userspace_fault_kills_task() -> Result<(), &'static str> {
    use crate::fault::FaultClass;
    // Taking a raw pointer to an extern static needs no `unsafe`; reading through it does,
    // and `asm_blob` carries that.
    let mem = asm_blob(&raw const fault_payload_mem_start, &raw const fault_payload_mem_end);
    let ud = asm_blob(&raw const fault_payload_ud_start, &raw const fault_payload_ud_end);
    // The raw cause each payload must produce: amd64 vector numbers, aarch64 `ESR.EC`s.
    #[cfg(target_arch = "x86_64")]
    let (mem_raw, ud_raw) = (14, 6); // #PF, #UD
    #[cfg(target_arch = "aarch64")]
    let (mem_raw, ud_raw) = (0x24, 0x00); // data abort from a lower EL, unknown reason
    provoke_userspace_fault("fault-mem", mem, FaultClass::Memory, mem_raw)?;
    provoke_userspace_fault("fault-ud", ud, FaultClass::Instruction, ud_raw)?;
    destroy_moves_off_installed_root()
}

/// Destroying a process whose root the CPU is still translating through moves the CPU
/// off it first (the `AddressSpace::destroy` guard, Phase 9.2).
///
/// The reaper is what makes this the common case: switching from a fault-killed task to a
/// kernel task never touches CR3 / `TTBR0_EL1`, so the dead process's root is normally
/// still installed when it is torn down. Freeing it there is a use-after-free that the
/// fault test above **cannot** see — measured: deleting the guard leaves that test and
/// the whole suite green, because a freed table frame keeps its contents until something
/// reuses it. So the property is checked directly instead: install a fresh process's
/// root, destroy the process, and read the hardware register back.
///
/// Interrupts are masked throughout, or a context switch between the install and the
/// destroy could move the CPU off the root by itself and make this pass vacuously.
fn destroy_moves_off_installed_root() -> Result<(), &'static str> {
    use crate::process;

    let (pid, _) = process::create_process("root-guard", None);
    #[cfg(target_arch = "x86_64")]
    let root = process::with_address_space(pid, |a| a.root_phys().as_u64())
        .ok_or("root-guard process has no address space")?;
    #[cfg(target_arch = "aarch64")]
    let (root, asid) = process::with_address_space(pid, |a| (a.root_phys().as_u64(), a.asid()))
        .ok_or("root-guard process has no address space")?;

    #[cfg(target_arch = "x86_64")]
    let installed_root = crate::arch::paging::current_root;
    #[cfg(target_arch = "aarch64")]
    let installed_root = crate::arch::paging::current_user_root;

    crate::arch::irq::disable();
    // SAFETY: a fresh user root. On x86 its upper half is a copy of the kernel's, so the
    // running code stays mapped; on aarch64 it governs only the (unused) low half.
    #[cfg(target_arch = "x86_64")]
    unsafe { crate::arch::paging::activate(root) };
    #[cfg(target_arch = "aarch64")]
    unsafe { crate::arch::paging::activate_user(root, asid) };
    let took = installed_root() == root;
    let destroyed = process::destroy_process(pid);
    let still_on_it = installed_root() == root;
    crate::arch::irq::enable();

    if !took {
        return Err("could not install the root-guard process's root (test is vacuous)");
    }
    if !destroyed {
        return Err("destroy_process refused the root-guard process");
    }
    if still_on_it {
        return Err("destroy_process freed the address space the CPU is translating through");
    }
    Ok(())
}

// ============================================================
//  Phase 9.3 — the fault-kill is observable from outside the kernel
// ============================================================

/// A container whose `/init` faults is reported as **exited, code 139**, through the
/// management ABI, within this test: Phase 9.3's acceptance criterion.
///
/// The provocation needs no new payload. The demo image's `/init` is `LINUX_SMOKE`, a test
/// fixture that writes its result to a page the kernel is meant to map at `0x0600_0000`.
/// This test deliberately maps nothing, so `/init` takes a translation fault on its first
/// store, which is what the shell's `run` command has done since Phase 5.
///
/// Every assertion is read through a channel outside the faulting task:
///
/// * `SYS_MGMT` **inspect** reports `"Status":"exited"` and `"ExitCode":139`, and **list**
///   includes the container as `exited`. This is the criterion: without it, every other
///   check in the phase passes for a node whose `docker ps` lies.
/// * The registry row is `Exited(139)`: SIGSEGV, as `fault::exit_code_for` maps a memory
///   fault. It must not be `Running`, which is what the row said before 9.3.
/// * `stop` now answers `InvalidState`, as for any exited container. It does not try to
///   tear down a process that is already gone.
/// * An `AuditOp::FaultKill` entry names the container's process, and the recovery counter
///   rose by exactly one.
fn test_container_fault_reports_exit() -> Result<(), &'static str> {
    use crate::audit::{self, AuditOp};
    use crate::cap::{CapRights, CapType, Capability};
    use crate::container::registry::{self, ContainerState};
    use crate::fault;
    use crate::mgmt::{self, MgmtError};
    use crate::process;

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
    }

    let mount = bring_up_ext2_mount("ext2-disk-cfault", "ext2-cfault")?;
    let id = registry::create_on_mount("demo", "faulty-init", mount)
        .map_err(|_| "create faulty-init failed")?;
    let pid = registry::lookup(&id).ok_or("row missing")?.pid;

    // A management-cap holder to drive the ABI, as the api-server would.
    let (api, _) = process::create_process("cfault-api", None);
    let cap = process::with_cspace_mut(api, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Management,
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert management cap failed")?;

    let recovered_before = fault::faults_recovered();
    let seq_before = audit::current_seq();

    mgmt::start(api, cap, "faulty-init").map_err(|_| "mgmt start failed")?;

    // Wait for the terminal state *and* the teardown, so the checks below see the
    // finished picture rather than a moment in between.
    let done = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        matches!(registry::lookup(&id).map(|m| m.state), Some(ContainerState::Exited(_)))
            && !process::exists(pid)
    });
    let state = registry::lookup(&id).map(|m| m.state);
    if !done {
        process::destroy_process(api);
        return Err(match state {
            Some(ContainerState::Running) => {
                "the container's /init faulted but the registry still says running"
            }
            _ => "the container never reached a terminal state, or was never reaped",
        });
    }
    if state != Some(ContainerState::Exited(139)) {
        process::destroy_process(api);
        return Err("the fault-killed container is not Exited(139)");
    }

    let inspect = mgmt::inspect(api, cap, "faulty-init").map_err(|_| "inspect failed")?;
    if !contains(&inspect, b"\"Status\":\"exited\"") || !contains(&inspect, b"\"ExitCode\":139") {
        process::destroy_process(api);
        return Err("SYS_MGMT inspect does not report exited / 139");
    }
    let list = mgmt::list(api, cap).map_err(|_| "list failed")?;
    let row = list
        .windows(b"/faulty-init".len())
        .position(|w| w == b"/faulty-init")
        .ok_or("SYS_MGMT list does not include the container")?;
    // The summary object's fields follow its name; the next `"State"` is this row's.
    let after_name = &list[row..];
    let state_at = after_name
        .windows(b"\"State\":".len())
        .position(|w| w == b"\"State\":")
        .ok_or("list row has no State")?;
    if !after_name[state_at..].starts_with(b"\"State\":\"exited\"") {
        process::destroy_process(api);
        return Err("SYS_MGMT list reports the fault-killed container as not exited");
    }
    match mgmt::stop(api, cap, "faulty-init") {
        Err(MgmtError::InvalidState) => {}
        _ => {
            process::destroy_process(api);
            return Err("stop of the fault-killed container should be InvalidState");
        }
    }

    if fault::faults_recovered() != recovered_before + 1 {
        process::destroy_process(api);
        return Err("faults_recovered did not rise by exactly one for the container fault");
    }
    match fault::record_for_process(pid) {
        Some(r) if r.class == fault::FaultClass::Memory => {}
        _ => {
            process::destroy_process(api);
            return Err("no Memory fault recorded for the container's process");
        }
    }
    let audited = audit::last_entries(512)
        .iter()
        .any(|e| e.seq >= seq_before && e.operation == AuditOp::FaultKill && e.source_pid == pid);
    if !audited {
        process::destroy_process(api);
        return Err("no FaultKill audit entry names the container's process");
    }

    registry::remove(&id);
    process::destroy_process(api);
    Ok(())
}

/// Endpoint the two receiver tasks below block on. A static, because `sched::spawn` takes
/// a plain `fn()` with nothing captured.
static STALE_EP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// What the live receiver got: word 0 of its message, or 0 for nothing yet.
static STALE_GOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A task killed while blocked in `ipc_receive` does not stay queued as a receiver
/// (Phase 9.3, `ipc::forget_task`).
///
/// Before 9.3 it stayed in the queue, and `ipc_send` pops receivers in order: the next
/// message went to the dead task's inbox and was lost, while `ipc_send` returned `Ok`.
/// This test sets that up with a dead receiver queued ahead of a live one. It then checks
/// that the live one gets the message, and that the endpoint has no receiver left. Both
/// fail without the fix, the first one by losing the message.
fn test_killed_task_leaves_no_ipc_waiter() -> Result<(), &'static str> {
    use crate::ipc::{self, IpcMessage};
    use crate::sched::{self, task::TaskState};
    use core::sync::atomic::Ordering;

    const PAYLOAD: u64 = 0x5_1A1E;

    fn receiver_entry() {
        let ep = STALE_EP.load(Ordering::SeqCst);
        if let Ok(msg) = ipc::ipc_receive(ep) {
            STALE_GOT.store(msg.words[0], Ordering::SeqCst);
        }
    }

    let ep = ipc::create_endpoint("stale-recv");
    STALE_EP.store(ep, Ordering::SeqCst);
    STALE_GOT.store(0, Ordering::SeqCst);

    // The receiver that will be killed while it is blocked.
    let doomed = sched::spawn("doomed-recv", receiver_entry);
    if !wait_ticks(SERVER_READY_TIMEOUT_TICKS, || ipc::endpoint_has_receiver(ep)) {
        return Err("the first receiver never blocked on the endpoint");
    }
    if !sched::kill_task(doomed) {
        return Err("kill_task refused the blocked receiver");
    }
    if !matches!(sched::task_state(doomed), None | Some(TaskState::Dead)) {
        return Err("the killed receiver is not Dead");
    }

    // A live receiver, then a message for whoever is first in the queue.
    sched::spawn("live-recv", receiver_entry);
    if !wait_ticks(SERVER_READY_TIMEOUT_TICKS, || ipc::endpoint_has_receiver(ep)) {
        return Err("the live receiver never blocked on the endpoint");
    }
    ipc::ipc_send(ep, IpcMessage::new([PAYLOAD, 0, 0, 0]), 0).map_err(|_| "ipc_send failed")?;
    if !wait_ticks(SERVER_READY_TIMEOUT_TICKS, || STALE_GOT.load(Ordering::SeqCst) == PAYLOAD) {
        return Err("the message went to the killed receiver and was lost");
    }
    if ipc::endpoint_has_receiver(ep) {
        return Err("a receiver is still queued after both were accounted for");
    }
    ipc::destroy_endpoint(ep);
    Ok(())
}

// ============================================================
//  Phase 9.4 — the fault-payload pipeline
// ============================================================

/// An image whose `/init` is `fault-smoke` in its `exit` mode: a container that calls plain
/// `exit(42)` straight away.
fn exit_mode_bundle() -> alloc::vec::Vec<u8> {
    let layer = make_tar(&[("init", crate::process::embedded::FAULT_SMOKE, b'0')]);
    let config = br#"{"config":{"Entrypoint":["/init"],"Cmd":["exit"],"WorkingDir":"/"}}"#;
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config, b'0'),
        ("layer.tar", &layer, b'0'),
    ])
}

/// A process whose last thread calls plain `exit`, not `exit_group`, is recorded as
/// exited, in the process table and in the container registry.
///
/// `thread_exit` got this branch in 9.3, and no payload could reach it: every other smoke
/// binary ends with `exit_group`, and the only threads that call plain `exit`
/// (threads-smoke's children) do so while their parent is alive. `fault-smoke`'s `exit` mode is a
/// single-threaded `exit(42)`. Without the branch, a container like that sits at `running`
/// in `docker ps` forever.
///
/// It is run as a container, from an image whose `Cmd` supplies the mode, so this is also
/// the end-to-end proof that `argv[1]` reaches the payload from an image config. The
/// status must be exactly 42: `fault-smoke` exits with 64 when it is given no mode it
/// knows, and with 65 when a provocation did not fault.
fn test_last_thread_exit_is_recorded() -> Result<(), &'static str> {
    use crate::container::{self, registry::{self, ContainerState}};
    use crate::process;

    /// `EXIT_MODE_STATUS` in `servers/fault-smoke`.
    const EXIT_MODE_STATUS: u64 = 42;
    const ID: &str = "last-thread-exit";

    let mount = bring_up_ext2_mount("ext2-disk-lastexit", "ext2-lastexit")?;
    let bundle = exit_mode_bundle();
    let pid = container::create(&bundle, mount).map_err(|_| "container::create failed")?;

    // The row is `Running` *before* the task starts. The other order would let a payload
    // this short exit first and have its `Exited` overwritten.
    registry::insert_test_meta_for(ID, ID, "fault-smoke", ContainerState::Running, pid);
    container::start(pid);

    // Only the kernel's exit path writes either record; nothing here helps it along.
    let recorded = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        matches!(registry::lookup(ID).map(|m| m.state), Some(ContainerState::Exited(_)))
    });
    let row = registry::lookup(ID).map(|m| m.state);
    let status = process::exit_status(pid);
    process::destroy_process(pid);
    registry::remove(ID);

    if !recorded {
        return Err("the last thread called plain `exit` and the container is still running");
    }
    match row {
        Some(ContainerState::Exited(EXIT_MODE_STATUS)) => {}
        Some(ContainerState::Exited(64)) => {
            return Err("fault-smoke did not recognise its mode (argv[1] lost?)");
        }
        _ => return Err("the container's exit code is not the one its last thread passed"),
    }
    if status != Some(EXIT_MODE_STATUS) {
        return Err("the registry has the exit code but the process table does not");
    }
    Ok(())
}

/// A container that exits before `docker start` has returned stays `exited`.
///
/// `mgmt::start` used to launch the container and only then mark it `Running`. A container
/// that exited in between had its `Exited` overwritten, and was reported as running
/// forever. `LET_EXIT_BEFORE_START_RETURNS` forces that interleaving on every run.
///
/// It also checks that a second start is refused, since the same change made claiming the
/// `Created` state a single step.
fn test_start_keeps_an_early_exit() -> Result<(), &'static str> {
    use crate::cap::{CapRights, CapType, Capability};
    use crate::container::{self, registry::{self, ContainerState}};
    use crate::mgmt::{self, MgmtError};
    use crate::process;
    use core::sync::atomic::Ordering;

    const ID: &str = "early-exit";

    let mount = shared_ext2_mount()?;
    let pid = container::create(&exit_mode_bundle(), mount).map_err(|_| "container::create failed")?;
    registry::insert_test_meta_for(ID, ID, "fault-smoke", ContainerState::Created, pid);

    let (api, _) = process::create_process("early-exit-api", None);
    let cap = process::with_cspace_mut(api, |cs| {
        cs.insert(Capability {
            cap_type: CapType::Management,
            rights: CapRights::READ | CapRights::WRITE,
            parent: None,
        })
    })
    .ok_or("no cspace")?
    .map_err(|_| "insert management cap failed")?;

    container::LET_EXIT_BEFORE_START_RETURNS.store(true, Ordering::SeqCst);
    let started = mgmt::start(api, cap, ID);
    container::LET_EXIT_BEFORE_START_RETURNS.store(false, Ordering::SeqCst);

    let exited_first = process::exit_status(pid).is_some();
    let state = registry::lookup(ID).map(|m| m.state);
    let again = mgmt::start(api, cap, ID);
    process::destroy_process(pid);
    process::destroy_process(api);
    registry::remove(ID);

    if started.is_err() {
        return Err("mgmt start failed");
    }
    if !exited_first {
        return Err("the container had not exited when start returned (test is vacuous)");
    }
    match state {
        Some(ContainerState::Exited(42)) => {}
        Some(ContainerState::Running) => {
            return Err("start overwrote the exit of a container that had already finished");
        }
        _ => return Err("the container is neither running nor exited with its own code"),
    }
    match again {
        Err(MgmtError::InvalidState) => Ok(()),
        _ => Err("a second start of the same container was not refused"),
    }
}

/// No `brk`, `mmap` or `writev` a program can make takes the kernel down.
///
/// `fault-smoke`'s `memory` mode makes them from ring 3. Three of them used to panic the
/// kernel: growing the heap again after shrinking it, any length that overflowed when rounded
/// up to a page, and a `writev` count that overflowed when multiplied. So before the fix this
/// test did not fail, it ended the run.
fn test_hostile_memory_calls() -> Result<(), &'static str> {
    use crate::linux::{self, elf::SliceSource};
    use crate::process::{self, embedded};

    let pid = linux::exec_elf(
        "fault-smoke",
        &SliceSource(embedded::FAULT_SMOKE),
        &["fault-smoke", "memory"],
        &[],
    )
    .map_err(|_| "exec_elf failed")?;
    let _ = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        process::exit_status(pid).is_some() || !process::exists(pid)
    });
    let status = process::exit_status(pid);
    process::destroy_process(pid);
    match status {
        Some(42) => Ok(()),
        None => Err("the payload never exited, or was killed by a fault"),
        Some(10) => Err("brk could not grow the heap"),
        Some(11) => Err("brk could not shrink the heap"),
        Some(12) => Err("brk could not grow the heap again after shrinking it"),
        Some(13) => Err("memory given up to brk and taken back was not zeroed"),
        Some(14) => Err("brk accepted an address that overflows"),
        Some(15) => Err("brk accepted a kernel address, or one past the limit"),
        Some(16) => Err("mmap did not refuse an impossible length with ENOMEM"),
        Some(17) => Err("the memory limit does not cover brk and mmap together"),
        Some(18) => Err("an ordinary mmap failed after the refused ones"),
        Some(19) => Err("writev did not refuse an impossible count with EINVAL"),
        Some(_) => Err("fault-smoke ended with an unexpected status (argv[1] lost?)"),
    }
}

/// A `brk` or `mmap` that runs out of memory part way leaves nothing behind.
///
/// Pages mapped before the failure used to stay mapped while the bookkeeping said they were
/// not, so the *next* request panicked on an address that was already mapped. Memory is made
/// to run out by raising the reserve, not by using it up.
///
/// Interrupts are masked throughout, so nothing else can move the free-frame count.
fn test_memory_exhaustion_is_undone() -> Result<(), &'static str> {
    use crate::linux::syscall::{sys_brk, sys_mmap, TEST_RESERVE_FRAMES};
    use crate::mm::frame::free_frame_count;
    use crate::process::{self, LINUX_BRK_BASE};
    use core::sync::atomic::Ordering;

    const PAGE: u64 = crate::mm::PAGE_SIZE;
    const ENOMEM: u64 = -12i64 as u64;
    /// `MAP_PRIVATE | MAP_ANONYMOUS`.
    const ANON: u64 = 0x22;
    /// Frames each request may take before memory "runs out": enough for the page tables and
    /// some of the pages, and fewer than the 64 pages asked for.
    const BUDGET: usize = 16;

    let (pid, _) = process::create_process("exhaustion", None);

    crate::arch::irq::disable();
    let result = (|| {
        // Map one page of each first, so that the page tables exist and the counts below
        // are of data pages alone.
        let brk = LINUX_BRK_BASE + PAGE;
        if sys_brk(pid, brk) != brk || sys_mmap(pid, PAGE, ANON, 0) >= ENOMEM - 100 {
            return Err("the first one-page requests failed");
        }

        let before = free_frame_count();
        TEST_RESERVE_FRAMES.store(before - BUDGET, Ordering::SeqCst);
        let grown = sys_brk(pid, brk + 64 * PAGE);
        let mapped = sys_mmap(pid, 64 * PAGE, ANON, 0);
        TEST_RESERVE_FRAMES.store(0, Ordering::SeqCst);

        if grown != brk {
            return Err("brk moved the break although memory ran out");
        }
        if mapped != ENOMEM {
            return Err("mmap did not report ENOMEM when memory ran out");
        }
        if free_frame_count() != before {
            return Err("a request that ran out of memory kept the pages it had mapped");
        }
        // The same addresses again: this is where a leftover mapping panics.
        if sys_brk(pid, brk + 64 * PAGE) != brk + 64 * PAGE {
            return Err("brk failed once memory was available again");
        }
        if sys_mmap(pid, 64 * PAGE, ANON, 0) >= ENOMEM - 100 {
            return Err("mmap failed once memory was available again");
        }
        Ok(())
    })();
    crate::arch::irq::enable();

    process::destroy_process(pid);
    result
}

// ============================================================
//  Phase 9.5 — the hostile-userspace suite
// ============================================================
//
// Two classes. `test_fault_*` provoke a hardware exception, and each one raises
// `EXPECTED_FAULTS_RECOVERED`. `test_cap_violations` asks for things it has no right to, and
// must be refused *without* a fault.

/// The raw causes each architecture reports for the faults `fault-smoke` provokes.
///
/// The only architecture-specific part of the `test_fault_*` tests. `xtask` checks that the
/// tests themselves contain no `cfg`, so that a provocation cannot be compiled out.
struct RawCause;

#[cfg(target_arch = "x86_64")]
impl RawCause {
    /// `#PF`.
    const DATA: u64 = 14;
    /// `#PF` again: amd64 does not give instruction fetches their own vector.
    const FETCH: u64 = 14;
    /// `#UD`.
    const UNDEFINED: u64 = 6;
    /// `#GP`.
    const PRIVILEGED: u64 = 13;
}

#[cfg(target_arch = "aarch64")]
impl RawCause {
    /// Data abort from a lower exception level.
    const DATA: u64 = 0x24;
    /// Instruction abort from a lower exception level.
    const FETCH: u64 = 0x20;
    /// "Unknown reason", which is what `udf` raises.
    const UNDEFINED: u64 = 0x00;
    /// A trapped `msr` or `mrs`.
    const PRIVILEGED: u64 = 0x18;
}

/// The entry point of `fault-smoke`, read from its ELF header. Its `write-text` mode stores
/// here, and every other provocation is in the page that follows.
fn fault_smoke_entry() -> u64 {
    let image = crate::process::embedded::FAULT_SMOKE;
    u64::from_le_bytes(image[24..32].try_into().unwrap())
}

/// Run `fault-smoke` in `mode`, and check that it was killed for the fault that mode is
/// supposed to raise. Returns the fault's `(pc, address)` for the caller to check further.
///
/// The caller compares [`faults_recovered`](crate::fault::faults_recovered) before and
/// after. That is left out of here on purpose: `xtask` requires each test to do it itself.
fn run_fault_mode(
    mode: &str,
    class: crate::fault::FaultClass,
    raw: u64,
) -> Result<(u64, u64), &'static str> {
    use crate::linux::{self, elf::SliceSource};
    use crate::process::{self, embedded};
    use crate::sched::{self, task::TaskState};

    let pid = linux::exec_elf(
        "fault-smoke",
        &SliceSource(embedded::FAULT_SMOKE),
        &["fault-smoke", mode],
        &[],
    )
    .map_err(|_| "exec_elf failed")?;

    // A killed process also has an exit status, for the moment between the reaper recording it
    // and removing the process. So a status ends the wait only if no fault is on record.
    let _ = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || {
        !process::exists(pid)
            || (process::exit_status(pid).is_some()
                && crate::fault::record_for_process(pid).is_none())
    });
    if process::exists(pid) {
        let status = process::exit_status(pid);
        process::destroy_process(pid);
        return Err(match status {
            Some(65) => "the provocation did not fault",
            Some(64) => "fault-smoke did not recognise its mode (argv[1] lost?)",
            Some(_) => "fault-smoke exited instead of faulting",
            None => "the faulting process was never torn down",
        });
    }

    // Long enough for a task resumed into its faulting instruction to fault again.
    let _ = wait_ticks(5, || false);

    let record = crate::fault::record_for_process(pid).ok_or("no fault was recorded")?;
    if record.class != class {
        return Err("the recorded fault has the wrong class");
    }
    if record.raw != raw {
        return Err("the recorded fault has the wrong vector / exception class");
    }
    if !matches!(sched::task_state(record.task), None | Some(TaskState::Dead)) {
        return Err("the faulting task is not Dead in the scheduler");
    }
    if sched::is_queued(record.task) {
        return Err("the faulting task is still in the ready queue");
    }
    Ok((record.pc, record.addr))
}

/// Whether `pc` is in the page of `fault-smoke`'s code that holds the provocations.
fn in_fault_smoke(pc: u64) -> bool {
    (fault_smoke_entry()..fault_smoke_entry() + crate::mm::PAGE_SIZE).contains(&pc)
}

/// Storing to an address nothing is mapped at kills the task.
fn test_fault_store_unmapped() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};

    /// `UNMAPPED_VADDR` in `servers/fault-smoke`.
    const TARGET: u64 = 0x0DEA_D000;

    let before = faults_recovered();
    let (pc, addr) = run_fault_mode("store-unmapped", FaultClass::Memory, RawCause::DATA)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    if !in_fault_smoke(pc) || addr != TARGET {
        return Err("the fault is not the store to the unmapped address");
    }
    Ok(())
}

/// Loading from the kernel's own memory kills the task.
///
/// The address has to be one the kernel *can* read. If nothing were mapped there, this would
/// be `store-unmapped` again and would say nothing about the kernel being protected.
fn test_fault_read_kernel() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};
    use crate::mm::{addr::VirtAddr, page_table};

    /// `KERNEL_VADDR` in `servers/fault-smoke`.
    const TARGET: u64 = 0xFFFF_FFFF_8000_0000;

    let kernel = page_table::kernel_address_space();
    let mapped = kernel.translate(VirtAddr::new(TARGET)).is_some();
    core::mem::forget(kernel);
    if !mapped {
        return Err("the kernel has nothing mapped at the address (test is vacuous)");
    }

    let before = faults_recovered();
    let (pc, addr) = run_fault_mode("read-kernel", FaultClass::Memory, RawCause::DATA)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    if !in_fault_smoke(pc) || addr != TARGET {
        return Err("the fault is not the load from the kernel address");
    }
    Ok(())
}

/// Storing to the program's own code kills the task: code is not writable.
fn test_fault_write_text() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};

    let before = faults_recovered();
    let (pc, addr) = run_fault_mode("write-text", FaultClass::Memory, RawCause::DATA)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    if !in_fault_smoke(pc) || addr != fault_smoke_entry() {
        return Err("the fault is not the store to the program's own code");
    }
    Ok(())
}

/// Jumping to the stack kills the task: the stack is not executable.
fn test_fault_exec_stack() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};

    /// The top of an ELF process's stack, and its size (`linux::elf`).
    const STACK_TOP: u64 = 0x0000_7FFF_FFF0_0000;
    const STACK_BYTES: u64 = 32 * crate::mm::PAGE_SIZE;

    let before = faults_recovered();
    let (pc, addr) = run_fault_mode("exec-stack", FaultClass::Memory, RawCause::FETCH)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    // The PC being the faulting address is what says this was a fetch, on both architectures.
    if pc != addr || !(STACK_TOP - STACK_BYTES..STACK_TOP).contains(&addr) {
        return Err("the fault is not the fetch from the stack");
    }
    Ok(())
}

/// An undefined instruction kills the task.
fn test_fault_undefined() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};

    let before = faults_recovered();
    let (pc, _) = run_fault_mode("undefined", FaultClass::Instruction, RawCause::UNDEFINED)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    if !in_fault_smoke(pc) {
        return Err("the fault is not in the payload's code");
    }
    Ok(())
}

/// A privileged instruction (one that would mask interrupts) kills the task.
fn test_fault_privileged() -> Result<(), &'static str> {
    use crate::fault::{faults_recovered, FaultClass};

    let before = faults_recovered();
    let (pc, _) = run_fault_mode("privileged", FaultClass::Other, RawCause::PRIVILEGED)?;
    if faults_recovered() != before + 1 {
        return Err("one provocation did not recover exactly one fault");
    }
    if !in_fault_smoke(pc) {
        return Err("the fault is not in the payload's code");
    }
    Ok(())
}

/// Processes that come and go leave the number of free frames where it was.
///
/// Until 9.5 a process's own pages were never freed, so a container that kept being
/// restarted would use up the node's memory. Each round runs three processes that between
/// them cover every way a process gets a page of its own: one that faults (ELF image and
/// stack), one that uses `brk` and `mmap`, and a native server (flat image, stack, heap and
/// boot-info page).
///
/// The server also has a region of shared memory, which it does not own. The count must be
/// *equal*: too few free frames is a leak, and too many means that the shared region was
/// freed along with the process.
fn test_dead_processes_leave_no_frames() -> Result<(), &'static str> {
    use crate::linux::{self, elf::SliceSource};
    use crate::mm::{frame::free_frame_count, shared::SharedRegion};
    use crate::process::{self, embedded, server::{spawn_server, ServerConfig}};

    const ROUNDS: usize = 4;

    let endpoint = crate::ipc::create_endpoint("frame-count");
    let region = SharedRegion::alloc(2 * crate::mm::PAGE_SIZE).ok_or("no shared region")?;

    let round = || -> Result<(), &'static str> {
        run_fault_mode("store-unmapped", crate::fault::FaultClass::Memory, RawCause::DATA)?;

        let pid = linux::exec_elf(
            "fault-smoke",
            &SliceSource(embedded::FAULT_SMOKE),
            &["fault-smoke", "memory"],
            &[],
        )
        .map_err(|_| "exec_elf failed")?;
        let _ = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || process::exit_status(pid).is_some());
        let status = process::exit_status(pid);
        process::destroy_process(pid);
        if status != Some(42) {
            return Err("the brk/mmap process did not finish");
        }

        let pid = spawn_server(ServerConfig {
            name: "frame-count",
            binary: embedded::ECHO_SERVER,
            fs_endpoint: endpoint,
            block_endpoint: 0,
            shared: Some(region),
            client_shared: None,
            heap_bytes: 64 * 1024,
            arg0: 0,
            arg1: 0,
            filesystem_mount: None,
            grant_management: false,
        });
        process::destroy_process(pid);
        Ok(())
    };
    // A dead task's stack is freed by a later `schedule()`, so let a few happen first. Frames
    // the kernel heap has taken are added back, since it grows by itself and never shrinks.
    let settled = || {
        let _ = wait_ticks(5, || false);
        free_frame_count() + crate::mm::heap::total_size() / crate::mm::PAGE_SIZE as usize
    };

    round()?;
    let before = settled();
    for _ in 0..ROUNDS {
        round()?;
    }
    let after = settled();
    if after < before {
        println!("[test] {} rounds lost {} frames", ROUNDS, before - after);
        return Err("processes that ended did not give back all of their frames");
    }
    if after > before {
        println!("[test] {} rounds freed {} frames too many", ROUNDS, after - before);
        return Err("a process that ended freed frames it did not own");
    }
    Ok(())
}

/// One capability-checked system call: the syscall number, the `SYS_MGMT` verb (else 0), and
/// the right it needs, if it looks at rights at all.
type CapCheck = (u64, u64, Option<crate::cap::CapRights>);

/// The calls that accept a capability of this type.
///
/// **There is no `_` arm, on purpose.** A new `CapType` does not compile until somebody
/// decides here which calls check for it. Add it to `CAP_SAMPLES` as well, so that every
/// other call is shown to refuse it.
fn calls_accepting(cap: crate::cap::CapType) -> &'static [CapCheck] {
    use crate::arch::syscall::abi::*;
    use crate::cap::{CapRights, CapType, SOCKET_FACTORY};

    const R: Option<CapRights> = Some(CapRights::READ);
    const W: Option<CapRights> = Some(CapRights::WRITE);

    match cap {
        CapType::Filesystem { .. } => &[(SYS_OPEN, 0, R), (SYS_STAT, 0, R)],
        CapType::FileDescriptor { .. } => &[
            (SYS_READ_FILE, 0, R),
            (SYS_WRITE_FILE, 0, W),
            (SYS_CLOSE, 0, R),
            (SYS_READDIR, 0, R),
        ],
        CapType::Socket { socket_id: SOCKET_FACTORY } => &[(SYS_SOCKET, 0, None)],
        CapType::Socket { .. } => &[
            (SYS_BIND, 0, W),
            (SYS_SENDTO, 0, W),
            (SYS_RECVFROM, 0, R),
            (SYS_CONNECT, 0, W),
            (SYS_LISTEN, 0, W),
            (SYS_ACCEPT, 0, R),
            (SYS_TCP_SEND, 0, W),
            (SYS_TCP_RECV, 0, R),
            (SYS_SOCKET_CLOSE, 0, R),
        ],
        CapType::Management => &[
            (SYS_MGMT, MGMT_OP_LISTEN, None),
            (SYS_MGMT, MGMT_OP_LIST, None),
            (SYS_MGMT, MGMT_OP_INSPECT, None),
            (SYS_MGMT, MGMT_OP_NODE_INFO, None),
            (SYS_MGMT, MGMT_OP_CREATE, None),
            (SYS_MGMT, MGMT_OP_START, None),
            (SYS_MGMT, MGMT_OP_STOP, None),
            (SYS_MGMT, MGMT_OP_LOGS, None),
            (SYS_MGMT, MGMT_OP_AUDIT_DENY, None),
        ],
        // **Not enforced.** The IPC calls take a raw endpoint id and never look at the
        // caller's capabilities, so any native process can use any endpoint. That is a gap,
        // and it is recorded as one in the Phase 9 plan (D20).
        CapType::Endpoint { .. } => &[],
        // No system call takes one of these. They are still tried against every call above.
        CapType::Null
        | CapType::Memory { .. }
        | CapType::Process { .. }
        | CapType::Irq { .. }
        | CapType::SharedMemory { .. } => &[],
    }
}

/// Every capability-checked system call refuses every capability that is not the one it
/// needs, with its own "permission denied" error and without anything faulting.
///
/// `cap-probe` makes the calls from ring 3. Each is tried with every other type of
/// capability (holding every right), with handles that name nothing, and with the right type
/// but without the right it needs.
///
/// Then it is tried once with exactly what it needs, and must get *past* the check. The
/// objects named do not exist, so most of those calls fail too, but for a different reason.
/// Without this a kernel that refused everything would pass.
fn test_cap_violations() -> Result<(), &'static str> {
    use crate::arch::syscall::abi;
    use crate::cap::{CapHandle, CapRights, CapType, Capability, SOCKET_FACTORY};
    use crate::ipc::{self, IpcMessage};
    use crate::process::{self, embedded, server::{spawn_server, ServerConfig}};

    /// One capability of each type, and both kinds of `Socket`. None names a real object.
    const CAP_SAMPLES: [CapType; 11] = [
        CapType::Null,
        CapType::Memory { base: 0, page_count: 1 },
        CapType::Endpoint { endpoint_id: u64::MAX, badge: 0 },
        CapType::Process { pid: 0 },
        CapType::Irq { irq_number: 0 },
        CapType::SharedMemory { phys_base: 0, size: 4096, owner_pid: 0 },
        CapType::Filesystem { mount_id: u64::MAX },
        CapType::FileDescriptor { fd: u64::MAX, mount_id: u64::MAX },
        CapType::Socket { socket_id: SOCKET_FACTORY },
        CapType::Socket { socket_id: u64::MAX - 1 },
        CapType::Management,
    ];
    /// `cap-probe`'s answer to a request it does not know.
    const UNKNOWN_REQUEST: u64 = u64::MAX;

    let faults = crate::fault::faults_recovered();
    let endpoint = ipc::create_endpoint("cap-probe");
    let pid = spawn_server(ServerConfig {
        name: "cap-probe",
        binary: embedded::CAP_PROBE,
        fs_endpoint: endpoint,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 64 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });

    // The error this call gives when the capability check, and nothing else, refuses it.
    let denied = |nr| match nr {
        abi::SYS_OPEN..=abi::SYS_READDIR => crate::fs::FsError::PermissionDenied.as_syscall_ret(),
        abi::SYS_MGMT => crate::mgmt::MgmtError::PermissionDenied.as_syscall_ret(),
        _ => crate::net::socket::SockError::PermissionDenied.as_syscall_ret(),
    };
    // Have the probe make the call with a raw handle.
    let with_handle = |(nr, op, _): CapCheck, handle: u64| {
        ipc::ipc_call(endpoint, IpcMessage::new([nr, op, handle, 0]), 0)
            .map(|reply| reply.words[0])
            .map_err(|_| "the probe did not answer")
    };
    // The same with a capability made for this one call.
    let with_cap = |call: CapCheck, cap_type: CapType, rights: CapRights| {
        let handle = process::with_cspace_mut(pid, |cspace| {
            cspace.insert(Capability { cap_type, rights, parent: None })
        })
        .and_then(|inserted| inserted.ok())
        .ok_or("could not give the probe a capability")?;
        let ret = with_handle(call, handle.as_raw() as u64);
        process::with_cspace_mut(pid, |cspace| cspace.remove(handle).is_ok());
        ret
    };

    let result = (|| {
        // A handle that was valid once: its slot is free again.
        let stale: CapHandle = process::with_cspace_mut(pid, |cspace| {
            let handle = cspace
                .insert(Capability {
                    cap_type: CapType::Management,
                    rights: CapRights::ALL,
                    parent: None,
                })
                .ok()?;
            cspace.remove(handle).ok()?;
            Some(handle)
        })
        .flatten()
        .ok_or("could not make a stale handle")?;

        let mut refused = 0;
        for right_type in CAP_SAMPLES {
            for &call in calls_accepting(right_type) {
                let (nr, op, need) = call;
                let deny = denied(nr);

                for wrong_type in CAP_SAMPLES.into_iter().filter(|t| *t != right_type) {
                    let ret = with_cap(call, wrong_type, CapRights::ALL)?;
                    if ret != deny {
                        println!("[test] syscall {}/{} with {:?}: {:#x}", nr, op, wrong_type, ret);
                        return Err("a call did not refuse a capability of the wrong type");
                    }
                    refused += 1;
                }
                for handle in [CapHandle::NULL.as_raw(), stale.as_raw(), u32::MAX] {
                    let ret = with_handle(call, handle as u64)?;
                    if ret != deny {
                        println!("[test] syscall {}/{} with handle {:#x}: {:#x}", nr, op, handle, ret);
                        return Err("a call did not refuse a handle that names no capability");
                    }
                    refused += 1;
                }
                if let Some(need) = need {
                    let rest = CapRights::from_raw(CapRights::ALL.as_raw() & !need.as_raw());
                    let ret = with_cap(call, right_type, rest)?;
                    if ret != deny {
                        println!("[test] syscall {}/{} without {}: {:#x}", nr, op, need, ret);
                        return Err("a call did not refuse a capability without the right it needs");
                    }
                    refused += 1;
                }

                let ret = with_cap(call, right_type, need.unwrap_or(CapRights::NONE))?;
                if ret == deny || ret == UNKNOWN_REQUEST {
                    println!("[test] syscall {}/{} with the right capability: {:#x}", nr, op, ret);
                    return Err("a call refused the capability it needs (test is vacuous)");
                }
            }
        }
        println!("[test] {} capability violations refused", refused);
        Ok(())
    })();

    process::destroy_process(pid);
    result?;
    if crate::fault::faults_recovered() != faults {
        return Err("a refused call raised a hardware fault");
    }
    Ok(())
}

/// `container::terminate` ends a running container, and nothing that is not one.
///
/// The container here never exits by itself, which is the case `docker stop` is for.
fn test_terminate_kills_a_running_container() -> Result<(), &'static str> {
    use crate::container::{self, registry::{self, ContainerState}};
    use crate::linux::{self, elf::SliceSource};
    use crate::process::{self, embedded, ProcessId};
    use crate::sched::{self, task::TaskState};

    const ID: &str = "terminate";

    let pid = linux::exec_elf(
        "fault-smoke",
        &SliceSource(embedded::FAULT_SMOKE),
        &["fault-smoke", "spin"],
        &[],
    )
    .map_err(|_| "exec_elf failed")?;
    let task = process::task_ids(pid).first().copied().ok_or("the process has no task")?;
    let dead = || matches!(sched::task_state(task), None | Some(TaskState::Dead));

    // A Linux process with no root filesystem is not a container, and neither is the kernel.
    let stray = container::terminate(pid) || container::terminate(ProcessId::KERNEL);
    // Now make it one, as `container::create` does.
    process::set_rootfs_mount(pid, u64::MAX);
    registry::insert_test_meta_for(ID, ID, "fault-smoke", ContainerState::Running, pid);

    let _ = wait_ticks(10, || false);
    let was_running = process::exists(pid) && process::exit_status(pid).is_none() && !dead();
    let terminated = container::terminate(pid);
    let row = registry::lookup(ID).map(|m| m.state);
    let survived = process::exists(pid) || !dead() || sched::is_queued(task);
    let twice = container::terminate(pid);
    process::destroy_process(pid);
    registry::remove(ID);

    if stray {
        return Err("terminate accepted something that is not a container");
    }
    if !was_running {
        return Err("the container was not running before terminate (test is vacuous)");
    }
    if !terminated {
        return Err("terminate refused a running container");
    }
    if survived {
        return Err("the container's process or task outlived terminate");
    }
    if row != Some(ContainerState::Exited(137)) {
        return Err("a terminated container is not reported as exited with 137");
    }
    if twice {
        return Err("terminate succeeded twice on the same container");
    }
    Ok(())
}

/// A process whose first thread has exited is still running while another thread is.
///
/// The other half of `test_last_thread_exit_is_recorded`: recording an exit for *any*
/// thread, rather than the last one, passed every test until 9.5.
fn test_first_thread_exit_is_not_the_process() -> Result<(), &'static str> {
    use crate::container::registry::{self, ContainerState};
    use crate::linux::{self, elf::SliceSource};
    use crate::process::{self, embedded};
    use crate::sched::{self, task::TaskState};

    const ID: &str = "first-exits";

    // Masked, so that the first thread is on record before it can run and exit.
    crate::arch::irq::disable();
    let started = linux::exec_elf(
        "fault-smoke",
        &SliceSource(embedded::FAULT_SMOKE),
        &["fault-smoke", "first-exits"],
        &[],
    )
    .map(|pid| {
        registry::insert_test_meta_for(ID, ID, "fault-smoke", ContainerState::Running, pid);
        (pid, process::task_ids(pid))
    });
    crate::arch::irq::enable();
    let (pid, tasks) = started.map_err(|_| "exec_elf failed")?;
    let first = tasks[0];

    let dead = |task| matches!(sched::task_state(task), None | Some(TaskState::Dead));
    let first_exited = wait_ticks(SERVER_READY_TIMEOUT_TICKS, || dead(first));
    let _ = wait_ticks(5, || false);
    let left = process::task_ids(pid);
    let sibling_alive = left.len() == 1 && left[0] != first && !dead(left[0]);
    let status = process::exit_status(pid);
    let row = registry::lookup(ID).map(|m| m.state);
    process::destroy_process(pid);
    registry::remove(ID);

    if !first_exited {
        return Err("the first thread never exited");
    }
    if !sibling_alive {
        return Err("the second thread is not running (test is vacuous)");
    }
    if status.is_some() || row != Some(ContainerState::Running) {
        return Err("the process was reported as exited while a thread was still running");
    }
    Ok(())
}

/// A task does not run again once its process has started to be destroyed.
///
/// `destroy_process` used to remove the process from the table before killing its tasks. A
/// timer tick in between ran the task without its own page tables: on x86_64 it carried on in
/// whichever address space was loaded, which could be another container's.
/// `YIELD_WHILE_DESTROYING` stands in for the tick.
///
/// With the old order this test fails on x86_64 only: `schedule()` gives the task the
/// kernel's page tables, so it faults. An aarch64 task keeps a reference to its own page
/// tables, which are still intact at that point, so there it was harmless.
///
/// The process is a native server because those start at a fixed address. An ELF program's
/// entry point is looked up in the process table, so without a process it never reaches ring 3.
fn test_doomed_task_never_runs() -> Result<(), &'static str> {
    use crate::fault::faults_recovered;
    use crate::process::{self, embedded, server::{spawn_server, ServerConfig}, YIELD_WHILE_DESTROYING};
    use crate::sched::{self, task::TaskState};
    use core::sync::atomic::Ordering;

    let before = faults_recovered();
    let endpoint = crate::ipc::create_endpoint("doomed");

    // Masked until the hook gives up the CPU, so that the task has not run before then.
    crate::arch::irq::disable();
    let pid = spawn_server(ServerConfig {
        name: "doomed",
        binary: embedded::ECHO_SERVER,
        fs_endpoint: endpoint,
        block_endpoint: 0,
        shared: None,
        client_shared: None,
        heap_bytes: 64 * 1024,
        arg0: 0,
        arg1: 0,
        filesystem_mount: None,
        grant_management: false,
    });
    let tasks = process::task_ids(pid);
    YIELD_WHILE_DESTROYING.store(true, Ordering::SeqCst);
    let destroyed = process::destroy_process(pid);
    YIELD_WHILE_DESTROYING.store(false, Ordering::SeqCst);
    crate::arch::irq::enable();

    let _ = wait_ticks(5, || false);
    if tasks.len() != 1 || !destroyed {
        return Err("the process was not there to destroy (test is vacuous)");
    }
    if faults_recovered() != before {
        return Err("a task ran after its process had been removed, and faulted");
    }
    if process::exists(pid)
        || !matches!(sched::task_state(tasks[0]), None | Some(TaskState::Dead))
        || sched::is_queued(tasks[0])
    {
        return Err("the process or its task outlived destroy_process");
    }
    Ok(())
}

/// A file opened through a read-only `Filesystem` capability cannot be written.
///
/// `vfs_open` used to give every descriptor `READ | WRITE`, whatever the mount capability
/// allowed, so read-only access to a mount was no restriction at all.
///
/// The same write is then made through a read-write capability and must succeed. Without
/// that, a filesystem that refuses every write would pass this test too. It writes back the
/// bytes that are already there, so the file is unchanged.
fn test_readonly_mount_opens_readonly_files() -> Result<(), &'static str> {
    use crate::cap::{CapHandle, CapRights, CapType, Capability};
    use crate::fs::{self, FsError};
    use crate::process;

    const PATH: &[u8] = b"/hello.txt";

    let mount_id = shared_ext2_mount()?;
    let (pid, _) = process::create_process("readonly-mount", None);

    let result = (|| {
        let open_with = |rights: CapRights| -> Result<CapHandle, &'static str> {
            let mount = process::with_cspace_mut(pid, |cspace| {
                cspace.insert(Capability {
                    cap_type: CapType::Filesystem { mount_id },
                    rights,
                    parent: None,
                })
            })
            .ok_or("no cspace")?
            .map_err(|_| "could not grant the mount")?;
            fs::vfs_open(pid, mount, PATH)
                .map(CapHandle::from_raw)
                .map_err(|_| "could not open the file")
        };

        let read_only = open_with(CapRights::READ)?;
        let mut before = [0u8; 8];
        if fs::vfs_read(pid, read_only, 0, &mut before) != Ok(before.len()) {
            return Err("a file from a read-only mount could not be read");
        }
        match fs::vfs_write(pid, read_only, 0, &before) {
            Err(FsError::PermissionDenied) => {}
            Ok(_) => return Err("a file from a read-only mount was written"),
            Err(_) => return Err("the write was refused, but not for lack of permission"),
        }

        let read_write = open_with(CapRights::READ | CapRights::WRITE)?;
        if fs::vfs_write(pid, read_write, 0, &before) != Ok(before.len()) {
            return Err("a file from a read-write mount could not be written");
        }
        Ok(())
    })();

    process::destroy_process(pid);
    result
}

/// An ELF whose headers ask for something impossible is refused, before any of it is mapped.
///
/// The image comes from a container image, so its author controls every field. Before the
/// loader checked them, most of these ended the run instead of failing it: an address in the
/// kernel's half or on top of the stack panicked in `map_page`, and a size that overflowed
/// panicked in the loader. A 1 TiB segment kept the kernel busy for minutes, and an unused
/// kernel address was accepted.
///
/// Each case changes `elf-smoke` in one place and names the error it must get, so that a
/// case cannot pass because of some other check. The frame count shows that nothing was
/// mapped, and the unmodified image is loaded last to show that the starting point is valid.
///
/// Interrupts are masked while frames are counted, so nothing else can move the count.
fn test_malformed_elf_is_refused() -> Result<(), &'static str> {
    use crate::linux::elf::{self, ElfError, SliceSource};
    use crate::mm::frame::free_frame_count;
    use crate::process::{self, embedded};
    use alloc::vec::Vec;

    // Offsets in the ELF header, and in a program header.
    const E_ENTRY: usize = 24;
    const E_PHOFF: usize = 32;
    const E_PHNUM: usize = 56;
    const PH_LEN: usize = 56;
    const P_FLAGS: usize = 4;
    const P_OFFSET: usize = 8;
    const P_VADDR: usize = 16;
    const P_FILESZ: usize = 32;
    const P_MEMSZ: usize = 40;

    let good = embedded::ELF_SMOKE;
    let word = |at: usize| u64::from_le_bytes(good[at..at + 8].try_into().unwrap());

    let table = word(E_PHOFF) as usize;
    let count = u16::from_le_bytes([good[E_PHNUM], good[E_PHNUM + 1]]) as usize;
    let loads: Vec<usize> = (0..count)
        .map(|i| table + i * PH_LEN)
        .filter(|&at| good[at..at + 4] == [1, 0, 0, 0])
        .collect();
    if loads.len() < 2 {
        return Err("elf-smoke has fewer than two segments, so none can overlap");
    }
    let (first, second) = (loads[0], loads[1]);
    // A segment that is not executable, so that pointing the entry at it is wrong.
    let data = *loads
        .iter()
        .find(|&&at| good[at + P_FLAGS] & 1 == 0)
        .ok_or("elf-smoke has no segment that is not executable")?;

    let cases: &[(&str, usize, u64, ElfError)] = &[
        ("vaddr in the kernel image", first + P_VADDR, 0xffff_ffff_8000_0000, ElfError::BadAddress),
        ("vaddr at an unused kernel address", first + P_VADDR, 0xffff_f000_0000_0000, ElfError::BadAddress),
        ("vaddr that is not canonical", first + P_VADDR, 0x0000_9000_0000_0000, ElfError::BadAddress),
        ("vaddr on the stack", first + P_VADDR, 0x0000_7fff_ffef_f000, ElfError::BadAddress),
        ("vaddr in the brk heap", first + P_VADDR, process::LINUX_BRK_BASE, ElfError::BadAddress),
        ("vaddr in the mmap region", first + P_VADDR, process::LINUX_MMAP_BASE, ElfError::BadAddress),
        ("vaddr on page zero", first + P_VADDR, 0, ElfError::BadAddress),
        ("vaddr of the next segment", first + P_VADDR, word(second + P_VADDR), ElfError::Overlap),
        ("memsz that overflows", first + P_MEMSZ, u64::MAX, ElfError::BadAddress),
        ("memsz of 1 TiB", first + P_MEMSZ, 1 << 40, ElfError::BadAddress),
        ("filesz above memsz", first + P_FILESZ, word(first + P_MEMSZ) + 1, ElfError::BadSegmentSize),
        ("offset that overflows", first + P_OFFSET, u64::MAX, ElfError::TooSmall),
        ("offset past the end", first + P_OFFSET, good.len() as u64, ElfError::TooSmall),
        ("program headers past the end", E_PHOFF, u64::MAX, ElfError::TooSmall),
        ("entry that is not canonical", E_ENTRY, 0x0000_9000_0000_0000, ElfError::BadEntry),
        ("entry in a data segment", E_ENTRY, word(data + P_VADDR), ElfError::BadEntry),
    ];

    let (pid, _) = process::create_process("malformed-elf", None);
    crate::arch::irq::disable();
    let result = (|| {
        let load = |edits: &[(usize, u64)]| {
            let mut image = good.to_vec();
            for &(at, value) in edits {
                image[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            let before = free_frame_count();
            let result = elf::load_into(pid, &SliceSource(&image)).map(|_| ());
            (result, before - free_frame_count())
        };
        let refused = |what: &str, got: (Result<(), ElfError>, usize), want: ElfError| {
            if got == (Err(want), 0) {
                return Ok(());
            }
            println!("[test] {}: got {:?}, wanted {:?} and no frames taken", what, got, want);
            Err("a malformed ELF was not refused cleanly")
        };

        for &(what, at, value, want) in cases {
            refused(what, load(&[(at, value)]), want)?;
        }

        // Large enough to be over the limit, while staying inside the permitted addresses and
        // clear of the other segments.
        let huge = [(first + P_VADDR, 0x1000_0000), (first + P_MEMSZ, 65 << 20)];
        refused("65 MiB segment", load(&huge), ElfError::TooLarge)?;

        // This one starts near the end of a page, so its first page can be read and its last
        // cannot. No frames taken means that the size of the file was checked up front, and not
        // only when a read failed.
        let past_end = good.len() as u64 + 1;
        let truncated =
            [(first + P_VADDR, 0x1000_0f00), (first + P_OFFSET, 0), (first + P_FILESZ, past_end), (first + P_MEMSZ, past_end)];
        refused("filesz past the end", load(&truncated), ElfError::TooSmall)?;

        // 32 MiB is within the limit, and memory runs out on the way. The pages mapped before
        // that belong to the process, and go when it does.
        use crate::linux::syscall::TEST_RESERVE_FRAMES;
        use core::sync::atomic::Ordering;
        let big = [(first + P_VADDR, 0x1000_0000), (first + P_MEMSZ, 32 << 20)];
        TEST_RESERVE_FRAMES.store(free_frame_count() - 64, Ordering::SeqCst);
        let (result, taken) = load(&big);
        TEST_RESERVE_FRAMES.store(0, Ordering::SeqCst);
        if result != Err(ElfError::OutOfFrames) || taken > 72 {
            println!("[test] out of memory: got {:?} after {} frames", result, taken);
            return Err("loading an ELF used memory kept for the kernel");
        }
        Ok(())
    })();
    crate::arch::irq::enable();
    process::destroy_process(pid);
    result?;

    let (pid, _) = process::create_process("wellformed-elf", None);
    let loaded = elf::load_into(pid, &SliceSource(good)).is_ok();
    process::destroy_process(pid);
    if !loaded {
        return Err("the unmodified image was refused (every case above is vacuous)");
    }
    Ok(())
}

/// Arguments or environment too large for the initial stack page are refused.
///
/// Both come from the image's config, so they can be any length. The kernel writes them
/// downwards from the top of one page, and used to carry on past the bottom of it, which
/// panicked on the subtraction.
///
/// The longest argument that fits is tried as well, and must leave the stack pointer exactly
/// at the bottom of the page. That pins the limit from both sides: one that is too generous
/// writes outside the page, and one that is too strict refuses images that would have worked.
fn test_oversized_args_are_refused() -> Result<(), &'static str> {
    use crate::linux::elf::{build_initial_stack, ElfError, LoadedImage};
    use crate::process;

    // The page holds the string and its NUL, 16 random bytes, and 20 words of vector: argc,
    // one argument, two NULLs, and eight auxv pairs.
    const LONGEST: usize = 4096 - 20 * 8 - 16 - 1;

    let image = LoadedImage { entry: 0, phdr_vaddr: 0, phentsize: 0, phnum: 0 };
    let text = "x".repeat(2 * 4096);
    let build = |args: &[&str], envs: &[&str]| {
        let (pid, _) = process::create_process("oversized-args", None);
        let result = build_initial_stack(pid, &image, args, envs);
        process::destroy_process(pid);
        result
    };

    match build(&[&text[..LONGEST]], &[]) {
        Ok(sp) if sp % 4096 == 0 => {}
        Ok(_) => return Err("the longest argument did not fill the page (LONGEST is wrong)"),
        Err(_) => return Err("an argument that fits in the page was refused"),
    }
    let many = [""; 600];
    let too_large: &[(&[&str], &[&str])] = &[
        (&[&text[..LONGEST + 1]], &[]),
        (&[&text], &[]),
        (&["init"], &[&text]),
        // Short strings, whose pointers alone are more than a page.
        (&many, &[]),
    ];
    for (args, envs) in too_large {
        if build(args, envs) != Err(ElfError::ArgsTooLarge) {
            return Err("arguments larger than the stack page were not refused");
        }
    }
    Ok(())
}

/// An image that cannot be loaded leaves no process behind.
///
/// The process is created before the image is checked, and its pid is returned only on
/// success. So when a load failed, the process and every page mapped for it stayed for good.
///
/// The image's program is valid and its arguments are too long, which is the last thing that
/// can go wrong: by then the whole program has been mapped.
fn test_failed_load_leaves_no_process() -> Result<(), &'static str> {
    use crate::container::{self, RunError};
    use crate::linux::{self, elf::{ElfError, SliceSource}};
    use crate::process::{self, embedded};

    let long = "x".repeat(5000);
    let mount = shared_ext2_mount()?;
    let before = process::process_count();

    let config = alloc::format!(r#"{{"config":{{"Entrypoint":["/init"],"Cmd":["{}"]}}}}"#, long);
    let layer = make_tar(&[("init", embedded::ELF_SMOKE, b'0')]);
    let manifest = br#"[{"Config":"config.json","Layers":["layer.tar"]}]"#;
    let bundle = make_tar(&[
        ("manifest.json", manifest, b'0'),
        ("config.json", config.as_bytes(), b'0'),
        ("layer.tar", &layer, b'0'),
    ]);
    match container::create(&bundle, mount) {
        Err(RunError::Load(ElfError::ArgsTooLarge)) => {}
        _ => return Err("the image was not refused for its arguments (test is vacuous)"),
    }
    if process::process_count() != before {
        return Err("a container that could not be created left its process behind");
    }

    if linux::exec_elf("failed-load", &SliceSource(embedded::ELF_SMOKE), &[&long], &[]).is_ok() {
        return Err("exec_elf accepted arguments that do not fit");
    }
    if process::process_count() != before {
        return Err("exec_elf failed and left its process behind");
    }
    Ok(())
}
