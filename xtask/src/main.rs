//! # ThemeliOS xtask — build and development tooling
//!
//! This binary runs on the host machine (macOS, Linux) and handles:
//! - Cross-compiling the kernel for bare-metal targets
//! - Downloading the Limine bootloader (one-time setup)
//! - Creating bootable ISO images
//! - Launching QEMU for testing
//! - Building documentation
//!
//! ## Usage
//!
//! ```sh
//! cargo xtask build              # Build kernel for x86_64
//! cargo xtask build --arch arm64 # Build kernel for aarch64
//! cargo xtask run                # Build + create ISO + launch QEMU (x86_64)
//! cargo xtask run --arch arm64   # Build + launch QEMU (aarch64)
//! cargo xtask test               # Build + run kernel tests in QEMU
//! cargo xtask docs               # Build mdbook + rustdoc
//! ```
//!
//! The `cargo xt` alias also works (defined in `.cargo/config.toml`).

mod bench;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================
// Build constants
// ============================================================================

/// The `-Zbuild-std` flag for building the kernel. We build `core` (the no_std
/// standard library) and `alloc` (dynamic allocation: Vec, Box, String, etc.)
/// from source for the bare-metal target. This flag must be the same everywhere
/// we invoke `cargo build` or `cargo doc` for the kernel.
const BUILD_STD: &str = "-Zbuild-std=core,alloc";

/// The `-Zbuild-std-features` flag. Enables `compiler-builtins-mem` which
/// provides memory intrinsics (memcpy, memset, etc.) that the compiler may
/// generate calls to. Without this, linking fails on bare-metal targets.
const BUILD_STD_FEATURES: &str = "-Zbuild-std-features=compiler-builtins-mem";

// ============================================================================
// Architecture helpers
// ============================================================================

/// Maps user-facing architecture names to Rust target triples.
/// "x86_64" and "amd64" both map to x86_64-unknown-none, etc.
fn resolve_target(arch: &str) -> &'static str {
    match arch {
        "x86_64" | "amd64" | "x86-64" => "x86_64-unknown-none",
        "aarch64" | "arm64" => "aarch64-unknown-none-softfloat",
        other => {
            eprintln!("Error: unknown architecture '{other}'");
            eprintln!("Supported: x86_64 (amd64), aarch64 (arm64)");
            process::exit(1);
        }
    }
}

/// Returns the QEMU binary name for the given architecture.
fn qemu_binary(arch: &str) -> &'static str {
    match arch {
        "x86_64" | "amd64" | "x86-64" => "qemu-system-x86_64",
        "aarch64" | "arm64" => "qemu-system-aarch64",
        _ => unreachable!(),
    }
}

// ============================================================================
// Path helpers
// ============================================================================

/// Returns the path to the workspace root (the directory containing the
/// top-level Cargo.toml). We find it by walking up from the xtask binary's
/// manifest directory.
fn workspace_root() -> PathBuf {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|_| ".".to_string());
    Path::new(&manifest_dir)
        .parent()
        .expect("xtask must be in a subdirectory of the workspace root")
        .to_path_buf()
}

/// Parsed command-line options shared across subcommands.
struct Options {
    /// Target architecture (default: x86_64).
    arch: String,
    /// Show the QEMU graphical display window instead of running headless.
    display: bool,
}

/// Parses `--arch` and `--display` from the argument list.
///
/// **Anything else is a hard error.** Architecture is selected by exactly one flag, and
/// the failure mode of ignoring an unrecognised one is quiet in the worst way: a
/// `cargo xtask test --arm64` that silently drops the flag builds *amd64*, runs the amd64
/// suite, and prints "all tests passed" — a green result for the architecture you were
/// not testing. Rejecting the flag costs one line and makes the mistake impossible.
///
/// This is also why there is no `--amd64` / `--arm64` shorthand alongside `--arch`: one
/// selector with one spelling cannot drift out of sync with itself.
fn parse_options(args: &[String]) -> Options {
    let mut arch = "x86_64".to_string();
    let mut display = false;
    let mut skip_next = false;

    for (i, arg) in args.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--arch" {
            if let Some(next) = args.get(i + 1) {
                arch = next.clone();
                skip_next = true;
            } else {
                eprintln!("Error: --arch requires a value (amd64, arm64)");
                process::exit(1);
            }
        } else if let Some(value) = arg.strip_prefix("--arch=") {
            arch = value.to_string();
        } else if arg == "--display" {
            display = true;
        } else {
            eprintln!("Error: unknown option {arg:?}");
            eprintln!("Architecture is selected with `--arch amd64` or `--arch arm64`.");
            process::exit(1);
        }
    }

    Options { arch, display }
}

// ============================================================================
// Limine bootloader management
// ============================================================================

/// The git branch for pre-built Limine bootloader binaries.
///
/// **v8 → v10 on 2026-09-24.** v8.x's last binary release is v8.7.0; upstream is on v11.
/// The bump is two major versions of aarch64 and UEFI fixes, and it costs nothing here:
/// v10.8.5 accepts the boot-protocol base revision the `limine` crate (0.5) requests, so no
/// kernel change is needed. Verified on it before landing: both suites, `arm64-smoke`,
/// `arm64-iso-smoke`, `arm64-gicv3-smoke`, and — by hand, because CI does not cover it —
/// the amd64 ISO booted under OVMF, since `cargo xtask test --arch amd64` uses `-cdrom`
/// with no pflash and so exercises SeaBIOS rather than `BOOTX64.EFI`.
///
/// **v11 is the ceiling until the crate moves.** It refuses outright —
/// `PANIC: limine: Base revision 3 is no longer supported for aarch64 (minimum: 6)` —
/// because upstream raised the aarch64 minimum. Going there means bumping the `limine`
/// crate as well, and re-reading what revisions 4-6 changed about the aarch64 handoff.
/// Recorded rather than attempted, so the next person knows the blocker is the crate and
/// not the bootloader.
const LIMINE_BRANCH: &str = "v10.x-binary";

/// File recording which [`LIMINE_BRANCH`] the cached checkout was made from.
const LIMINE_STAMP: &str = ".themelios-limine-branch";

/// Ensure the Limine bootloader binaries are available locally.
///
/// On first run, this clones the Limine binary distribution from GitHub
/// into `target/limine/`. On subsequent runs, it reuses the cached copy.
/// After cloning, it builds the `limine` CLI tool (a small C program used
/// to install BIOS boot sectors on the ISO).
///
/// ## The cached copy is checked against [`LIMINE_BRANCH`], not just for existence
///
/// This used to return early the moment `target/limine/limine` existed, which made
/// [`LIMINE_BRANCH`] a **comment rather than a pin**: editing it did nothing wherever a
/// checkout already existed. That is not a hypothetical on this project — CI caches
/// `target/limine` under a key of `hashFiles('**/Cargo.lock', 'rust-toolchain.toml')`,
/// which does not mention the branch at all, and `restore-keys` falls back to any earlier
/// `-cargo-limine-` entry. So a bootloader bump would have been silently ignored on every
/// warm cache, and the published ISO would have kept shipping the old bootloader while the
/// source said otherwise — with nothing anywhere reporting the mismatch.
///
/// Stamping the checkout and re-cloning on a mismatch fixes it where the fix belongs. The
/// alternative — remembering to bump the cache key — is a convention, and this is the kind
/// of drift that is invisible precisely until someone is debugging a boot failure and
/// reasoning about a bootloader version they are not actually running.
fn ensure_limine(root: &Path) -> PathBuf {
    let limine_dir = root.join("target/limine");

    // A cached checkout of the *wrong* branch is worse than none: it boots, and it is not
    // what the source says. Discard it.
    if limine_dir.exists() {
        let stamped = fs::read_to_string(limine_dir.join(LIMINE_STAMP)).unwrap_or_default();
        if stamped.trim() != LIMINE_BRANCH {
            println!(
                "Cached Limine is {} but {} is pinned — re-fetching.",
                if stamped.trim().is_empty() { "unstamped" } else { stamped.trim() },
                LIMINE_BRANCH
            );
            fs::remove_dir_all(&limine_dir).expect("failed to remove stale Limine checkout");
        }
    }

    if limine_dir.join("limine").exists() || limine_dir.join("limine.exe").exists() {
        // Already set up — the CLI tool exists, at the pinned branch.
        return limine_dir;
    }

    if !limine_dir.exists() {
        println!("Downloading Limine bootloader (one-time setup)...");

        // Clone only the binary distribution branch (pre-compiled bootloader files).
        // --depth=1 avoids downloading the full history.
        let status = Command::new("git")
            .args([
                "clone",
                "https://github.com/limine-bootloader/limine.git",
                &format!("--branch={LIMINE_BRANCH}"),
                "--depth=1",
            ])
            .arg(limine_dir.to_str().unwrap())
            .status()
            .expect("Failed to run git. Is git installed?");

        if !status.success() {
            eprintln!("Failed to clone Limine bootloader.");
            eprintln!("Check your internet connection and try again.");
            process::exit(1);
        }

        // Stamp *after* a successful clone, so an interrupted one is re-fetched rather
        // than inheriting a stamp it did not earn.
        fs::write(limine_dir.join(LIMINE_STAMP), LIMINE_BRANCH)
            .expect("failed to stamp the Limine checkout with its branch");
    }

    // Build the Limine CLI tool. This compiles a single C file (limine.c)
    // into the `limine` binary, which is used to install BIOS boot sectors
    // onto the ISO image. Requires a C compiler (cc/gcc/clang).
    println!("Building Limine CLI tool...");
    let status = Command::new("make")
        .current_dir(&limine_dir)
        .arg("-C")
        .arg(limine_dir.to_str().unwrap())
        .status()
        .expect("Failed to run make. Are build tools (Xcode CLI tools) installed?");

    if !status.success() {
        eprintln!("Failed to build Limine CLI tool.");
        eprintln!("Ensure you have a C compiler installed (Xcode Command Line Tools on macOS).");
        process::exit(1);
    }

    limine_dir
}

// ============================================================================
// Userspace servers
// ============================================================================

/// The Rust target triple the userspace servers are built for, given a kernel target.
///
/// **aarch64 servers are hardfloat**, unlike the kernel. That is not an oversight: there is
/// no soft-float A-profile ABI, and real userspace uses SIMD unconditionally (glibc's base
/// `strlen.S` opens with `ld1`). Phase 8.4e enabled `CPACR_EL1.FPEN` and gave every task a
/// `v0`-`v31` save area precisely so this can be true. The kernel stays softfloat.
fn server_target(kernel_target: &str) -> &'static str {
    match kernel_target {
        "x86_64-unknown-none" => "x86_64-unknown-none",
        "aarch64-unknown-none-softfloat" => "aarch64-unknown-none",
        other => panic!("no server target known for kernel target {other}"),
    }
}

/// Short architecture name used to partition the staging directory.
fn stage_arch(kernel_target: &str) -> &'static str {
    match kernel_target {
        "x86_64-unknown-none" => "amd64",
        "aarch64-unknown-none-softfloat" => "arm64",
        other => panic!("no staging arch known for kernel target {other}"),
    }
}

/// `e_machine` values, for checking a staged ELF really is for the target we asked for.
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

fn expected_e_machine(kernel_target: &str) -> u16 {
    match kernel_target {
        "x86_64-unknown-none" => EM_X86_64,
        "aarch64-unknown-none-softfloat" => EM_AARCH64,
        other => panic!("no e_machine known for kernel target {other}"),
    }
}

/// Read `e_machine` (ELF header offset 18, u16 LE) from a file, or `None` if it cannot be
/// read or is not an ELF — an unreadable file and a non-ELF are deliberately the same
/// answer here, because both mean "cannot vouch for this artifact" and both must fail.
///
/// Flat binaries have no header, which is why this returns an `Option` and why the `.bin`
/// blobs are protected structurally — by the per-arch staging directory and the hash
/// manifests — rather than by this check. Only the detached `.elf` smoke binaries can be
/// verified this way: the same seven on both architectures, per `server_elfs`.
///
/// (`embedded.rs` is still x86-only and names `amd64` in its paths directly. The `#[cfg]`
/// that selects between two staging directories arrives with **8.5d**, which un-gates
/// `mod process` for aarch64; an earlier version of this comment said 8.5b, which came and
/// went without it. Until then the partitioning is enforced on this side alone.)
fn elf_machine(path: &Path) -> Option<u16> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    Some(u16::from_le_bytes([bytes[18], bytes[19]]))
}

/// The userspace server binaries to build and embed in the kernel.
///
/// Each entry is a binary crate in the `servers/` workspace. Built for the server target
/// matching the kernel's (see `server_target`), linked with the server linker script as a
/// flat binary, and copied to `target/servers/<arch>/<name>.bin` where the kernel embeds
/// it via `include_bytes!`. The `<arch>` component is not cosmetic — see `build_servers`.
const SERVER_BINARIES: &[&str] = &[
    "echo-server",
    "api-server",
    "squashfs-server",
    "overlay-server",
    "ext2-server",
    "fstest-client",
    "net-server",
    "cap-probe",
];

/// The eight detached smoke crates, built as real ELFs rather than flat binaries.
///
/// Kept as a named list so `build_servers` and the hash manifest walk the same set; they
/// used to be six open-coded calls, which is how a list drifts from the thing that checks
/// it.
const SERVER_ELFS_X86: &[&str] = &[
    "elf-smoke",        // 5.0 loader test (native ABI)
    "linux-smoke",      // 5.1 Linux-personality test
    "fs-smoke",         // 5.2 Linux FS-syscall test
    "threads-smoke",    // 5.3 threads/futex test
    "isolation-smoke",  // 5.7 container-isolation test
    "confine-smoke",    // 6.1b rootfs-confinement test
    "fault-smoke",      // 9.4 fault provocations, selected by argv[1]
    "load-smoke",       // 9.6 benchmark loads, selected by argv[1]
];

/// The detached smoke crates that build for **aarch64** — all of them, since Phase 8.9.
///
/// `elf-smoke` speaks the native ThemeliOS ABI and got its aarch64 `_start` in 8.5c. The
/// other five issue **Linux personality** syscalls, and until 8.9 they did so by their
/// x86_64 Linux numbers against a `mod linux` that was `#[cfg]`'d to x86_64. 8.9 built the
/// aarch64 number table (`kernel/src/linux/nr/aarch64.rs`) and wrote their aarch64 `_start`
/// routines against it. 9.4's `fault-smoke` was written for both from the start.
///
/// Their aarch64 blocks take the syscall numbers from that kernel table as `const`
/// operands rather than spelling them out, which is why this list and the table cannot
/// drift: a number that is wrong in the table is wrong in one place and fails a test, and
/// a number that is wrong only in a payload is no longer expressible.
const SERVER_ELFS_ARM64: &[&str] = &[
    "elf-smoke",
    "linux-smoke",
    "fs-smoke",
    "threads-smoke",
    "isolation-smoke",
    "confine-smoke",
    "fault-smoke",
    "load-smoke",
];

/// The detached smoke crates to build for a given kernel target.
fn server_elfs(kernel_target: &str) -> &'static [&'static str] {
    match kernel_target {
        "x86_64-unknown-none" => SERVER_ELFS_X86,
        "aarch64-unknown-none-softfloat" => SERVER_ELFS_ARM64,
        other => panic!("no smoke-crate list known for kernel target {other}"),
    }
}

/// Every artifact `build_servers` stages, as `(file name, is_elf)`.
///
/// The manifest and the staging loop are both driven from here so a server added to one
/// cannot be missing from the other.
fn staged_artifacts(kernel_target: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = SERVER_BINARIES
        .iter()
        .map(|n| (format!("{n}.bin"), false))
        .collect();
    out.extend(
        server_elfs(kernel_target)
            .iter()
            .map(|n| (format!("{n}.elf"), true)),
    );
    out
}

/// `--remap-path-prefix` flags that make the built artifacts independent of *this* machine.
///
/// The flat `.bin` servers embed absolute source paths in `.rodata` — panic locations from
/// `core`, from `libthemelios`, and from registry dependencies like `smoltcp` and
/// `linked_list_allocator`. Those paths are `$CARGO_HOME/registry/...` and
/// `<sysroot>/lib/rustlib/src/...`, which differ per machine: `/root/.cargo` in a container,
/// `/home/runner/.cargo` on a GitHub runner. Since `--oformat=binary` emits a raw memory
/// image, a path that differs in *length* shifts everything after it, so one differing
/// prefix moves every hash in the file.
///
/// This was invisible until the manifest ran on a second machine. Worth recording why the
/// pre-existing verification missed it: byte-identity had been checked by rebuilding in a
/// git worktree at a different path, which varies the *project* directory — and cargo
/// already embeds workspace-local paths relatively (`libthemelios/src/lib.rs`). It never
/// varied `$CARGO_HOME` or the sysroot, which are the paths that actually differ in CI. The
/// check was sound and blind to the one variable that mattered.
///
/// Remapping both to fixed placeholders makes the output depend on the source *contents*
/// and the pinned toolchain, not on where either happens to live. `verify_no_host_paths`
/// then asserts the result structurally rather than trusting this to be complete.
fn remap_flags() -> String {
    let cargo_home = env::var("CARGO_HOME").unwrap_or_else(|_| {
        format!(
            "{}/.cargo",
            env::var("HOME").expect("neither CARGO_HOME nor HOME is set")
        )
    });
    let sysroot = Command::new("rustc")
        .arg("--print")
        .arg("sysroot")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .expect("failed to run `rustc --print sysroot`");

    // The placeholders are arbitrary but must be stable; they appear verbatim in the
    // shipped blobs' panic strings, so they are chosen to read sensibly there.
    format!("--remap-path-prefix={cargo_home}=/cargo --remap-path-prefix={sysroot}=/rust")
}

/// The same remapping as [`remap_flags`], as arguments for a **kernel** build.
///
/// The kernel's panic locations carry the same absolute paths into `.rodata`, so without this
/// its size depends on the length of the builder's home directory.
///
/// Passed through `--config` and not `RUSTFLAGS`, because `RUSTFLAGS` replaces the flags in
/// `.cargo/config.toml` and the kernel's linker script is one of them. Cargo joins arrays
/// given with `--config` to the ones in the file.
fn kernel_remap_args(target: &str) -> [String; 2] {
    let flags: Vec<String> = remap_flags().split(' ').map(|f| format!("{f:?}")).collect();
    ["--config".to_string(), format!("target.{target}.rustflags=[{}]", flags.join(", "))]
}

/// The host paths that must not appear in a staged blob.
///
/// Returned as a list so `verify_no_host_paths` can name which one leaked.
fn host_path_prefixes() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(h) = env::var("CARGO_HOME") {
        v.push(h);
    }
    if let Ok(h) = env::var("HOME") {
        v.push(format!("{h}/.cargo"));
        v.push(format!("{h}/.rustup"));
    }
    if let Ok(out) = Command::new("rustc").arg("--print").arg("sysroot").output() {
        v.push(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    v.retain(|s| !s.is_empty() && s != "/");
    v
}

/// Assert that a staged blob carries no path from *this* machine.
///
/// This is what makes cross-machine reproducibility checkable instead of assumed. A hash
/// manifest is only meaningful if the bytes do not depend on the builder, and the way that
/// property breaks is a new dependency, a new panic site, or a toolchain change
/// reintroducing an un-remapped absolute path. Catching it here names the cause; catching
/// it via the manifest on someone else's machine names only the symptom, which is exactly
/// how this was found.
fn verify_no_host_paths(path: &Path, prefixes: &[String]) {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => panic!("failed to read staged {}: {e}", path.display()),
    };
    for prefix in prefixes {
        let needle = prefix.as_bytes();
        if needle.len() <= bytes.len()
            && bytes.windows(needle.len()).any(|w| w == needle)
        {
            eprintln!(
                "{}: contains the host path {prefix}.\n\
                 The blob would hash differently on another machine, making the committed \
                 manifest unusable. Extend `remap_flags` to cover this prefix.",
                path.display()
            );
            process::exit(1);
        }
    }
}

/// Build the userspace server workspace and stage the flat binaries.
///
/// Must run before the kernel build: the kernel `include_bytes!`s these files.
/// Servers are linked with `--oformat binary` (LLD emits the raw memory image,
/// so the kernel needs no ELF parser) against the server linker script, with a
/// static relocation model (they load at a fixed virtual base).
fn build_servers(root: &Path, kernel_target: &str) {
    let target = server_target(kernel_target);
    let servers_dir = root.join("servers");
    let linker_script = servers_dir.join("linker.ld");
    // **Staging is partitioned by architecture, and that is load-bearing.**
    //
    // These used to stage to a flat `target/servers/`, which was fine while only one
    // architecture existed. The moment the target became a parameter it stopped being
    // fine: `embedded.rs` embeds these by fixed path, so an arm64 kernel built after an
    // amd64 build would have embedded **x86 blobs** and failed as an undefined-instruction
    // abort at EL0, arbitrarily far from the cause. `embedded.rs` names `amd64` directly
    // today (it is x86-only); when 8.5b un-gates it the paths become `#[cfg]`'d and must
    // stay in step with `stage_arch`.
    //
    // The directory is emptied first, not merged into: staging with `fs::copy` over
    // whatever is already there would leave an orphan behind if a server is renamed or
    // dropped from `SERVER_BINARIES`, and an orphan is exactly the kind of blob that
    // survives long enough to be embedded by a path that still names it.
    let out_dir = root.join("target/servers").join(stage_arch(kernel_target));
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)
            .unwrap_or_else(|e| panic!("failed to clear {}: {e}", out_dir.display()));
    }
    fs::create_dir_all(&out_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", out_dir.display()));

    // Link flags: place sections per the server linker script, emit a flat
    // binary, and link non-relocatable (fixed load address).
    let rustflags = format!(
        "-C link-arg=-T{} -C link-arg=--oformat=binary -C relocation-model=static {}",
        linker_script.display(),
        remap_flags()
    );

    println!("Building userspace servers for {target}...");
    let status = Command::new("cargo")
        .current_dir(&servers_dir)
        .env("RUSTFLAGS", &rustflags)
        .args([
            "build",
            "--release",
            "--target", target,
            BUILD_STD,
            BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to execute cargo build for servers");
    if !status.success() {
        eprintln!("Server build failed!");
        process::exit(1);
    }

    // Stage each server's flat binary where the kernel embeds it.
    let release_dir = servers_dir.join(format!("target/{target}/release"));
    let host_prefixes = host_path_prefixes();
    for name in SERVER_BINARIES {
        let built = release_dir.join(name);
        let staged = out_dir.join(format!("{name}.bin"));
        fs::copy(&built, &staged).unwrap_or_else(|e| {
            panic!("failed to stage server binary {}: {e}", built.display())
        });
        verify_no_host_paths(&staged, &host_prefixes);
        let size = fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
        println!("  {name}: {size} bytes -> {}", staged.display());
    }

    // Build the Phase 5.0/5.1 smoke-test binaries as real ELFs (not flat
    // binaries), staged where the kernel embeds them.
    for name in server_elfs(kernel_target) {
        build_detached_elf(root, &out_dir, name, kernel_target);
        verify_no_host_paths(&out_dir.join(format!("{name}.elf")), &host_prefixes);
    }
}

/// Build a detached smoke-test crate as a **real ELF** (not a flat binary).
///
/// Unlike the other servers, these are linked with the default object format (no
/// `--oformat=binary`) and forced to a static, non-PIE `ET_EXEC`, so the kernel's
/// ELF loader has genuine ELF headers + `PT_LOAD` segments to parse. Each is a
/// detached crate (own workspace), so `build_servers`' flat-binary flags don't
/// reach it. Staged to `out_dir` — `target/servers/<arch>/<name>.elf`.
fn build_detached_elf(root: &Path, out_dir: &Path, name: &str, kernel_target: &str) {
    let target = server_target(kernel_target);
    let crate_dir = root.join("servers").join(name);
    // Static reloc + no-PIE keeps the output ET_EXEC with fixed segment vaddrs.
    //
    // These carry no host paths today (they are tiny, with no registry dependencies),
    // which is why they were the ones that *matched* across machines when the seven flat
    // servers did not. They are remapped anyway: the property should hold by construction
    // rather than by their staying small, and `verify_no_host_paths` checks it either way.
    let rustflags = format!("-C relocation-model=static -C link-arg=-no-pie {}", remap_flags());

    println!("Building {name} (real ELF)...");
    let status = Command::new("cargo")
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", &rustflags)
        .args([
            "build",
            "--release",
            "--target",
            target,
            "-Zbuild-std=core",
        ])
        .status()
        .unwrap_or_else(|e| panic!("Failed to execute cargo build for {name}: {e}"));
    if !status.success() {
        eprintln!("{name} build failed!");
        process::exit(1);
    }

    let built = crate_dir.join(format!("target/{target}/release/{name}"));

    // Verify the artifact is for the architecture we asked for, *before* staging it.
    //
    // What this actually catches is narrower than "wrong architecture", because cargo's
    // own output path is already target-qualified (`target/<triple>/release/`) and a
    // cross-arch artifact cannot land there by ordinary operation. What *can* happen is a
    // `cargo build` that reports success without relinking over an output that was
    // truncated, replaced or deleted out from under it — verified by doing exactly that,
    // after which cargo printed no `Compiling` line and this check was the only thing
    // between the tampered file and the kernel image.
    //
    // The flat `.bin` servers cannot be checked *from the staged artifact*:
    // `--oformat=binary` means there is no ELF header to read. Reading `e_machine` out of
    // the `liblibthemelios.rlib` left in the same directory would look like a fix and is
    // not one — it proves the workspace was built for the right triple, which the
    // target-qualified path already guarantees, and says nothing about whether any
    // individual binary was relinked. Their protection is the per-arch staging directory
    // plus the hash manifest (`verify-servers`), not a header check.
    let want = expected_e_machine(kernel_target);
    match elf_machine(&built) {
        Some(got) if got == want => {}
        Some(got) => {
            eprintln!(
                "{name}: built ELF is for e_machine {got}, expected {want} ({target}). \
                 A stale artifact from another architecture would be embedded in the \
                 kernel and fault at its first instruction in userspace."
            );
            process::exit(1);
        }
        None => {
            eprintln!("{name}: {} is not an ELF", built.display());
            process::exit(1);
        }
    }

    let staged = out_dir.join(format!("{name}.elf"));
    fs::copy(&built, &staged)
        .unwrap_or_else(|e| panic!("failed to stage {name}: {e} ({})", built.display()));
    let size = fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
    println!("  {name}.elf: {size} bytes -> {}", staged.display());
}

// ============================================================================
// Virtual disks
// ============================================================================

/// Ensure a scratch VirtIO block disk exists, returning its path.
///
/// Phase 3 needs at least one VirtIO block device attached to QEMU so the
/// kernel's PCI scan (sub-phase 3.0) and VirtIO-blk driver (sub-phase 3.2) have
/// something to discover and drive. For now this is a small zero-filled raw
/// image; sub-phase 3.9 ("image creation tooling") replaces it with real
/// SquashFS and ext2 images.
///
/// The disk is created once and reused — it is only regenerated if missing, so
/// repeated `cargo xtask run`/`test` invocations don't rewrite it.
/// Magic in sector 0 of the scratch disk.
///
/// The kernel's destructive block tests probe for this before writing, so they can never
/// target the SquashFS root or the ext2 data volume regardless of what order discovery
/// returns devices in. Kept in sync with `SCRATCH_SIGNATURE` in `kernel/src/test_runner.rs`.
const SCRATCH_SIGNATURE: &[u8] = b"THEMELIOS-SCRATCH-V1";

// `ensure_filler_disk` lived here until 8.6. It made up the device *count*
// `test_virtio_discovery` asserts on aarch64 with two blank images, so that 8.3 could
// attach three disks without making `mksquashfs`/`mkfs.ext2` prerequisites of the arm64
// CI job for content no test on that architecture could read. 8.6 un-gates `mod fs` and
// the storage tests, so both slots now carry the real SquashFS and ext2 images and the
// fillers have no remaining caller. Deleted rather than left behind `allow(dead_code)`:
// a second, *unsigned* disk-creation path is exactly the kind of thing that later gets
// reached for by accident, and `open_scratch_disk`'s signature probe is what keeps
// destructive tests off the wrong disk.


fn ensure_scratch_disk(root: &Path) -> PathBuf {
    let disk_path = root.join("target/themelios-scratch.img");

    // Rewrite when the image is missing **or** unsigned. Checking only for existence
    // would leave a scratch image created before the signature landed (8.1) permanently
    // unsigned, and the destructive block tests would then fail with "no scratch disk
    // found" on any tree that had run the suite before — a confusing failure whose cause
    // is an old file rather than the code under test.
    let needs_write = match fs::read(&disk_path) {
        Ok(existing) => !existing.starts_with(SCRATCH_SIGNATURE),
        Err(_) => true,
    };
    if needs_write {
        // 4 MiB of zeros. Enough for the driver to report a sane capacity and
        // for round-trip read/write sector tests in sub-phase 3.2.
        const SIZE_BYTES: usize = 4 * 1024 * 1024;
        let mut img = vec![0u8; SIZE_BYTES];

        // Signature in sector 0, so the destructive block tests can *identify* the
        // disk they are licensed to overwrite instead of trusting enumeration order.
        //
        // Before 8.1 those tests took "the first block device" and relied on this
        // image being attached first, which put it in the lowest PCI slot. That is a
        // silent contract between the harness's argument order and the kernel's
        // discovery order, and it does not survive aarch64: QEMU `virt` maps `-device`
        // arguments to virtio-mmio slots with *decreasing* base addresses, so a kernel
        // scanning slots upward finds this disk last and "the first block device"
        // becomes the ext2 data volume. The writes below would then land in ext2's
        // block/inode bitmaps, and the damage would surface several sub-phases later
        // looking exactly like an ext2 bug.
        //
        // The other two images are already identified by content — SquashFS by `hsqs`,
        // ext2 by 0xEF53 — so this simply gives the scratch disk the same property.
        img[..SCRATCH_SIGNATURE.len()].copy_from_slice(SCRATCH_SIGNATURE);

        fs::write(&disk_path, &img)
            .expect("Failed to create scratch disk image");
        println!("Created scratch VirtIO disk: {}", disk_path.display());
    }

    disk_path
}

/// Append the QEMU flags that attach `disk_path` as a VirtIO block device.
///
/// Uses the explicit two-part form rather than the `if=virtio` shorthand so the
/// device shows up as a `virtio-blk-pci` function on the Q35 PCI bus, which is
/// what the kernel's PCI enumeration expects to find:
/// - `-drive ...,if=none,id=<id>`: define the backing image without auto-
///   attaching it to any controller.
/// - `-device virtio-blk-pci,drive=<id>`: create the VirtIO block PCI device.
///
/// `disable-legacy=on` forces the modern (VirtIO 1.0+) PCI interface (device ID
/// 1af4:1042), which advertises its registers through PCI capabilities in MMIO
/// BARs — the only interface the kernel's VirtIO transport speaks. `readonly`
/// attaches the drive read-only (used for the immutable SquashFS root).
///
/// Devices are assigned PCI slots in command-line order, so callers control
/// discovery order by the order they emit these arg groups.
fn virtio_disk_args(disk_path: &Path, id: &str, readonly: bool) -> Vec<String> {
    let ro = if readonly { ",readonly=on" } else { "" };
    vec![
        "-drive".to_string(),
        format!("file={},format=raw,if=none,id={id}{ro}", disk_path.display()),
        "-device".to_string(),
        format!("virtio-blk-pci,drive={id},disable-legacy=on"),
    ]
}

/// QEMU device arguments for a VirtIO disk on the **aarch64 `virt`** machine.
///
/// `virt` has no PCI-attached VirtIO by default: devices arrive on the **virtio-mmio**
/// bus, so the device model is `virtio-blk-device` rather than `virtio-blk-pci`. There is
/// no `disable-legacy` property on the mmio device either — legacy versus modern is a
/// property of the *bus*, set once for the machine by `virtio_mmio_modern_args`.
///
/// Note the slot mapping runs **backwards**: QEMU's `qbus_realize` prepends child buses,
/// so `-device` arguments in increasing command-line order land on *decreasing* mmio base
/// addresses. Callers must therefore not assume command-line order is discovery order —
/// which is why every test that cares identifies its disk by content rather than position.
fn virtio_disk_args_mmio(disk_path: &Path, id: &str, readonly: bool) -> Vec<String> {
    let ro = if readonly { ",readonly=on" } else { "" };
    vec![
        "-drive".to_string(),
        format!("file={},format=raw,if=none,id={id}{ro}", disk_path.display()),
        "-device".to_string(),
        format!("virtio-blk-device,drive={id}"),
    ]
}

/// QEMU arguments forcing the **modern** virtio-mmio interface machine-wide.
///
/// QEMU's `virtio-mmio` device defaults `force-legacy` to **true**, and `hw/arm/virt.c`
/// never overrides it — so a `virt` machine started without this presents every VirtIO
/// device as legacy (version 1), which this kernel does not speak. The kernel reports and
/// skips such slots by name rather than silently finding no devices, but the fix belongs
/// here: without it there is nothing for it to find.
fn virtio_mmio_modern_args() -> Vec<String> {
    vec![
        "-global".to_string(),
        "virtio-mmio.force-legacy=false".to_string(),
    ]
}

/// QEMU arguments for a VirtIO NIC on `virt`, with an optional host-forward rule.
fn virtio_net_args_mmio(id: &str, hostfwd: Option<&str>) -> Vec<String> {
    let mut netdev = format!("user,id={id}");
    if let Some(rule) = hostfwd {
        netdev.push(',');
        netdev.push_str(rule);
    }
    vec![
        "-netdev".to_string(),
        netdev,
        "-device".to_string(),
        format!("virtio-net-device,netdev={id}"),
    ]
}
/// Boot self-test failure signatures, scanned by **both** aarch64 QEMU paths.
///
/// Module-level rather than local to the smoke, because the two paths had drifted and it
/// mattered. `cmd_test_aarch64` used to check only the suite's own PASS/FAIL sentinel, so
/// a kernel whose *boot* self-tests failed still printed `[test] RESULT: ALL TESTS PASSED`
/// and exited 0 — which is exactly what happened when an accessor mutation broke the EL0
/// round trip during 8.4c: the suite reported success on a kernel that had already failed
/// two boot assertions. CI happened to catch it because the smoke job scans this list, but
/// `cargo xtask test --arch arm64` on its own did not, and that is the command a
/// contributor runs.
///
/// The boot self-tests and the test suite check different things and both are gates; one
/// list, two readers.
/// What the boot smokes type at the shell: one command, and a string that only its
/// *output* can contain.
///
/// `help` proves the whole receive path — PL011 RX interrupt, GIC SPI route, ring buffer,
/// wake, line editor, dispatcher — none of which booting alone touches.
const HELP_DRIVE: &[(&str, &str)] = &[("help", "show memory statistics")];

/// What `arm64-fs-smoke` types: the Phase 8.6 acceptance criterion, which is the storage
/// stack driven from the shell over the serial console with its output asserted.
///
/// The plan asks for exactly this rather than for `ls` and `cat` being reported to "work
/// interactively", because that phrasing is unfalsifiable and this project's own history
/// is the argument against accepting it — `LIMINE_BRANCH` read as a pin and was a comment,
/// `-M sbsa-ref` sat in CLAUDE.md for two phases wired to nothing, and the tick-bound rule
/// was stated in one file while two loops ignored it. A claim with no test behind it
/// decays into a false claim.
///
/// **Every marker here must be unique to the command's output, and the shell echoes what
/// is typed, so a marker that also occurs in the typed line would pass against the echo
/// alone** — proving the bytes arrived, not that anything ran. Two of these need care:
///
/// * The `ls` markers carry the two-space indent `cmd_ls` prints (`"  ovl.txt"`). The
///   bare name would also match the echo of the `write` line that created it
///   (`write /ovl.txt …`), so the indent is load-bearing, not decoration.
/// * The write is asserted through `ls`, not through `cat /ovl.txt`. Reading the content
///   back would match the echo of the `write` command that supplied it — the one check
///   here that cannot be written the obvious way. Listing it instead proves more anyway:
///   that the overlay merges its RAM upper layer into the root directory it serves from a
///   read-only SquashFS lower.
///
/// Together these cross the whole stack, each step naming a different part of it: readdir
/// and read through overlay → SquashFS → block server → virtio-mmio; nested path
/// resolution; `stat`'s size against a known file; the ext2 data volume on a second disk;
/// and a create+write landing in the overlay's upper layer.
const SHELL_DRIVE: &[(&str, &str)] = &[
    // readdir through the overlay onto the read-only SquashFS root.
    ("ls /", "  hello.txt"),
    // read: 15 bytes whose content is fixed by `build_rootfs_staging`.
    ("cat /version", "THEMELIOS_ROOT"),
    // the same, one directory down, so path resolution is not just the root inode.
    ("cat /docs/readme.txt", "nested file in /docs"),
    // stat, against a size the image generator fixes at 21 bytes ("Hello from SquashFS!\n").
    ("stat /hello.txt", "/hello.txt: 21 bytes, file"),
    // the *other* mount and the *other* filesystem: ext2 on a second virtio-mmio disk.
    // Deliberately a file whose content differs from the SquashFS `hello.txt` above, so a
    // mount mix-up cannot satisfy this.
    ("cat /data/hello.txt", "Hello from ext2!"),
    // create + write into the overlay's RAM upper layer over a read-only lower.
    ("write /ovl.txt OVERLAY_UPPER_OK", "wrote 16 bytes to /ovl.txt"),
    // and the upper layer shows up in the merged listing. See the note above on why this
    // is an `ls` and not a `cat`.
    ("ls /", "  ovl.txt"),

    // --- Networking (Phase 8.7) ---
    //
    // These come after the storage steps for a reason that is ordering, not taste:
    // `boot_userspace` brings storage up before networking, and the readiness sentinel
    // this smoke waits on is the *mount* line. So the net server may still be spawning
    // when the first command is typed, and the filesystem steps above are what give it
    // time. Each step then retries for 30 s on its own, which also covers DHCP.
    //
    // `ifconfig` asserting a **gateway** rather than merely the interface name is the
    // point: a gateway can only have come from a completed DHCP lease, so one marker
    // covers NIC discovery, the ring-3 net server, the DHCP client and the lease applied
    // to the interface. 10.0.2.2 is slirp's gateway.
    ("ifconfig", "  gw:   10.0.2.2"),
    // A real ICMP round trip through the ring-3 stack: two echo requests out, two replies
    // back. The plan's acceptance for 8.7 asks for a ping and a TCP round trip; this is
    // the ping half, in the direction slirp actually routes (see the note in
    // `cmd_arm64_shell_smoke` on why inbound ping is not available on either arch).
    ("ping 10.0.2.2 2", "2 transmitted, 2 received"),
    // The TCP half of the plan's acceptance: a full three-way handshake *and* a data
    // exchange, against a real listener on the host.
    //
    // **Not slirp's DNS at 10.0.2.3:53**, which is where the first draft pointed and where
    // `test_tcp_client` in the suite points. That server speaks UDP only, so the guest's
    // SYN earns a RST and `tcpconnect` correctly prints "connection refused" — measured,
    // twice. The suite's test tolerates that (it accepts established *or* refused), which
    // is defensible for a plumbing check but cannot demonstrate a round trip.
    //
    // So this talks to `spawn_shell_tcp_peer` on the host instead. QEMU's slirp maps the
    // host's loopback at the gateway address, so 10.0.2.2:SHELL_TCP_PORT reaches it with
    // no `hostfwd` rule — that direction is guest→host, which user-mode networking routes
    // by default. The marker is the **received** line rather than the connected one,
    // because bytes coming back prove the handshake completed and then carried data.
    ("tcpconnect 10.0.2.2 14999", "tcpconnect: received"),
    // --- The container commands, added in 8.10 ---
    //
    // **These exist because the suite structurally cannot cover them**, and this port has
    // been bitten by that twice. Test mode never calls `boot_userspace`, so nothing in the
    // suite touches the shell dispatcher; 8.6 un-gated six filesystem commands and left
    // them inert because the aarch64 boot path never called `fs::boot_storage()`, and 8.7
    // repeated it exactly with `net::boot_net()` — both times while the suite read green.
    // 8.10 un-gates four more commands *and* the api-server spawn inside that same
    // function, so it is the third sub-phase in a row where the only thing that can catch
    // an inert command is a smoke that types it.
    //
    // It is also the plan's own acceptance criterion for this sub-phase, in its words: "a
    // container runs on an ARM node". The suite proves the container runtime through
    // kernel-side calls (`test_container_run`); this proves the path a human would use.
    //
    // Markers avoid the echo trap the storage steps above document: the shell echoes what
    // is typed, so "ps" as a marker would pass against the echo alone. The empty-registry
    // line is printed only by `cmd_ps` reaching `container::registry`, which is the thing
    // worth proving here — `mod container` is live on the path a human uses, not merely
    // linked.
    //
    // **`run`, driven since Phase 9.3, and it used to halt the machine.** The demo image's
    // `/init` is `embedded::LINUX_SMOKE` (`container::demo_bundle`), a Phase 5.1 *test
    // payload* that reports its result by writing to a page the kernel maps at
    // `0x0600_0000`, using `0x0600_0800` as its TLS base. The suite's tests map a
    // `SharedRegion` there first; `run` does not, so `/init` faults on its first store.
    // 8.10 measured it: `FAR_EL1 = 0x0000_0000_0600_0800`, a translation fault from
    // `ELR_EL1 = 0x0021_01a4` inside the payload's `_start`. Before 9.2 that fault halted
    // the node on both architectures, so this smoke could not drive `run` at all.
    //
    // Since 9.2 the task is killed instead. Since 9.3 the kill is reported: the reaper
    // records exit status 139 through `process::record_exit`, and `run` now waits on the
    // registry row rather than the process slot the reaper removes. So the line asserted
    // here is the node surviving a fault raised interactively, on the path a person
    // uses. The demo image still needs a payload that is a program rather than a test
    // fixture; until it has one, 139 is the honest answer.
    //
    // The marker is not in the typed line, so the echo cannot satisfy it. `ps` comes
    // first so its "No containers." still holds, and `run` is last, so a regression that
    // halted the node would fail on this step rather than on a later one.
    ("ps", "No containers."),
    ("run", "exited with code 139"),
];

/// Serial-log signatures that fail a run **whatever else the log says** — step (1) of the
/// verdict chain (see [`check_suite_serial`]), checked before the results line and before
/// the exit code or PASS sentinel.
///
/// # One list, both architectures (Phase 9.1)
///
/// This was `FATAL_SIGNATURES` until 9.1, and the name described the problem: the
/// amd64 harness held none of the serial stream (`-serial stdio` with an inherited stdout),
/// so it could scan for nothing at all. A kernel that printed `FATAL — halting CPU` mid-run
/// and then exited 3 — or a boot self-test that printed `FAIL` and let boot carry on — was
/// green on amd64 by construction. Every entry below was added for aarch64; every one of
/// them is now checked on amd64 too, because a diagnostic added for one architecture that
/// is invisible on the other is the same hole as a diagnostic nobody scans for.
///
/// Entries that cannot occur on the architecture under test cost nothing — a substring
/// search that never matches. Entries that *should* occur in a healthy run must never go
/// here: the `=== CPU EXCEPTION ===` banner is printed by amd64's `#BP` path, which resumes
/// and is exercised deliberately, so it is the `FATAL` line after it that is the signature.
///
/// # Keeping it complete
///
/// Every entry from `[selftest] paging` down to `[el0-ipc]` was added *after* a review found
/// its self-test printing FAIL into a log no gate read (see the comments inline). So the
/// unit test `every_kernel_fail_line_is_a_fatal_signature` now scans `kernel/src` for
/// string literals shaped like a self-test verdict (`[tag] … FAIL`) and fails unless one of
/// these entries is a substring of each. The next self-test's FAIL line has to be listed
/// here before `cargo test -p xtask` goes green, rather than after a reviewer notices.
const FATAL_SIGNATURES: &[&str] = &[
    // Both architectures' panic handler (`kernel/src/main.rs`). On amd64 the handler then
    // halts, so without this scan a panic surfaced only as a 180 s timeout reading "may be
    // hung" — with the panic message sitting unread in a stream the harness never held.
    "KERNEL PANIC",
    // A workload in the benchmark kernel that did not do what it should (`kernel/src/bench.rs`).
    "[bench] FAILED",
    // amd64's unrecoverable-exception path (`arch/x86_64/idt.rs`): every vector but `#BP`.
    // The line the aarch64 list had no reason to carry and the one Phase 9 most needs seen:
    // until 9.2, a ring-3 fault on amd64 ends here.
    "FATAL — halting CPU",
    "Phase 7.1 MMU/paging FAILED self-test",
    "[selftest] paging: FAIL",
    "Phase 7.2 FAILED self-test",
    "[selftest] exceptions: FAIL",
    "[selftest] timer: FAIL",
    "Phase 7.3 scheduler FAILED self-test",
    "[selftest] sched: FAIL",
    "[selftest] percpu: FAIL",
    // Phase 8.4 (user address spaces on TTBR0) and 8.4b (the EL0 round trip). These
    // were missing until a review of 8.4b went looking: the list stopped at 7.3, so
    // both sub-phases' self-tests printed their verdict into a log nothing inspected,
    // and every assertion in them was decorative as far as CI was concerned. The
    // `[selftest] …: FAIL` prefixes catch a specific failed assertion; the `[boot] …`
    // lines catch the case where the self-test returns false by a path that did not
    // print one — belt and braces, because they fail for different reasons.
    "[selftest] user-as: FAIL",
    "[boot] Phase 8.4 user address space FAILED self-test",
    "[selftest] el0: FAIL",
    "[boot] Phase 8.4b EL0 round trip FAILED self-test",
    // Phase 8.4d, the EL0 preemption soak. Added at the same time as the soak itself,
    // because a mutation that corrupted every soak return produced `[soak] FAIL` twice
    // and *still* exited 0 — the identical hole the 8.4 entries above were added to close,
    // reopened by the next thing that printed its own verdict.
    "[soak] FAIL",
    "[boot] Phase 8.4d EL0 preemption soak FAILED",
    // Was "FP/SIMD does NOT trap at EL1" until 8.4e, when FP had to be enabled at EL1
    // for userspace's sake and that line stopped being a failure. The signature it is
    // replaced by covers the thing that still matters: kernel work disturbing a task's
    // vector state, which the save area exists to prevent.
    "[fp] selftest: FAIL",
    // Phase 8.5b, the native IPC ABI from EL0. Added with the self-test rather than after
    // it, which by now is the rule here and not a courtesy: every entry above this one was
    // added retroactively, after a review found the self-test it belongs to printing FAIL
    // into a log CI never read. Three separate mutations of the 8.5b dispatcher — a zeroed
    // reply token, two swapped return slots and a badge read from the wrong register — each
    // produce one of these two lines.
    "[el0-ipc] FAIL",
    "[boot] Phase 8.5b EL0 IPC round trip FAILED",
    "!!! aarch64 EXCEPTION !!!",
];

// ---------------------------------------------------------------------------------------
// The suite verdict chain (Phase 9.1)
// ---------------------------------------------------------------------------------------
//
// Both `cmd_test` paths decide a run in the same three steps, in this order:
//
//   1. **Fail on any [`FATAL_SIGNATURES`] entry** in the serial log, whatever follows it.
//   2. **Fail unless the `Results:` line parses and is internally consistent** — see
//      [`parse_results_line`] and [`check_suite_serial`].
//   3. **Only then** honour the architecture's own verdict: exit code 3 on amd64, the PASS
//      sentinel plus a PSCI exit on aarch64.
//
// Before 9.1 the amd64 harness had only step (3). It inherited QEMU's stdout, so it never
// held a byte of the serial stream, and its whole verdict was one trit: exit 3, exit 1, or
// timeout. "Died mid-suite" and "a test failed" were the same exit code, a panic was a
// timeout, and a boot self-test that printed FAIL was invisible. aarch64 had steps (1) and
// (3) but nothing read the results line on either architecture — `Results: N passed` was a
// number asserting a claim to no reader.
//
// # `RAN:` and `RECOVERED:` (9.1 → 9.2)
//
// The plan's step (2) parses `[test] RAN: <n> RECOVERED: <m>`. 9.1 had no kernel change, so
// it checked `RAN` against the `Results:` line (the same quantity) and **failed** any log
// carrying either line until the harness was taught to read it. 9.2 made the kernel print
// the line, that tripwire fired exactly as intended, and this is the check that replaced
// it: `RAN` must equal the tests that reported, and `RECOVERED` — the kernel's live
// fault-recovery counter — must equal `EXPECTED_FAULTS_RECOVERED`, read from the source.
// The number and its expectation come from different places, so neither can follow the
// other. Exactly, not at least: a task resumed into its faulting instruction re-faults
// forever, and every recovery is counted, so `>=` would pass a fault storm.

/// What `run_tests` reports on its `Results:` line.
///
/// Every field is cross-checked by [`check_suite_serial`] against the per-test lines; the
/// struct exists so the verdict can be printed as counts rather than as a bare "passed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SuiteResults {
    passed: usize,
    failed: usize,
    skipped: usize,
    arch_only: usize,
    total: usize,
}

impl SuiteResults {
    /// Number of tests that actually executed — the plan's `RAN`.
    fn ran(&self) -> usize {
        self.passed + self.failed
    }

    /// One-line human summary for the harness's verdict message.
    fn summary(&self) -> String {
        format!(
            "{} ran ({} passed, {} failed), {} skipped, {} arch-only, {} total",
            self.ran(),
            self.passed,
            self.failed,
            self.skipped,
            self.arch_only,
            self.total
        )
    }
}

/// Why a serial log failed steps (1) or (2) of the verdict chain.
#[derive(Debug, PartialEq, Eq)]
enum SuiteSerialError {
    /// Step (1): the log contains this [`FATAL_SIGNATURES`] entry.
    Fatal(&'static str),
    /// No `Results:` line at all: the suite never reached its end. Callers turn this into
    /// their own architecture's diagnosis (hang, died mid-suite, QEMU never started),
    /// because only they know whether and how QEMU exited.
    NoResults,
    /// A `Results:` line exists but does not add up, or disagrees with the per-test lines,
    /// the source's `SUITE_SIZE`, or the ratchet.
    Inconsistent(String),
    /// The suite ran to completion and reported this many failures.
    TestsFailed(usize),
}

impl std::fmt::Display for SuiteSerialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SuiteSerialError::Fatal(sig) => write!(
                f,
                "the kernel printed '{sig}' (see the serial log above). This fails the run \
                 whatever follows it: the test tables may all have passed, but a boot \
                 self-test, a panic or a fatal exception is a separate gate and this one is red."
            ),
            SuiteSerialError::NoResults => write!(
                f,
                "no `Results:` line in the serial log — the suite did not reach its end."
            ),
            SuiteSerialError::Inconsistent(why) => write!(f, "{why}"),
            SuiteSerialError::TestsFailed(n) => {
                write!(f, "{n} test(s) FAILED — see the [FAIL] lines above.")
            }
        }
    }
}

/// Smallest `SUITE_SIZE` the source may declare: the Phase 8 result (55), plus 9.2's
/// `test_userspace_fault_kills_task`, 9.3's two teardown tests, 9.4's
/// `test_last_thread_exit_is_recorded`, `test_start_keeps_an_early_exit`, the two hostile
/// memory-call tests, and 9.5's eleven.
///
/// The kernel's own `TESTS + SKIPPED + ARCH_ONLY == SUITE_SIZE` assertion **re-balances**:
/// lower `SUITE_SIZE` along with `TESTS` and it still holds. Raising this is how a phase
/// that adds tests locks them in; lowering it needs a reason in the commit that does it.
const RATCHET_MIN_SUITE_SIZE: usize = 73;

/// Most entries either `SKIPPED` list may hold. Zero since 8.10 reached parity.
///
/// Not in the plan's four-line ratchet, which bounded only `SUITE_SIZE` and `ARCH_ONLY` —
/// and so would not have caught one of the two re-balancing moves it was justified by:
/// gate a `TESTS` entry to x86_64 and list it in aarch64's `SKIPPED`, and `SUITE_SIZE` and
/// `ARCH_ONLY` are both untouched. This bound is what catches that.
const RATCHET_MAX_SKIPPED: usize = 0;

/// Most entries either `ARCH_ONLY` list may hold: `test_pci_scan` on aarch64, and nothing
/// else. A second entry is a test retired by recategorising it, which needs the same
/// argument 8.10 made for the first.
const RATCHET_MAX_ARCH_ONLY: usize = 1;

/// Parse `run_tests`' results line.
///
/// The kernel prints exactly
/// `  Results: {p} passed, {f} failed, {s} skipped, {a} arch-only, {t} total`.
/// Strict on purpose: the five fields must appear in that order with those words, or this
/// returns `None` and the caller reports drift — a parser that skipped what it did not
/// recognise would turn a renamed field into a silently unchecked one.
fn parse_results_line(line: &str) -> Option<SuiteResults> {
    let rest = line.trim().strip_prefix("Results: ")?;
    let mut fields = rest.split(", ");
    let mut next = |word: &str| -> Option<usize> {
        let (n, w) = fields.next()?.split_once(' ')?;
        if w != word {
            return None;
        }
        n.parse().ok()
    };
    let results = SuiteResults {
        passed: next("passed")?,
        failed: next("failed")?,
        skipped: next("skipped")?,
        arch_only: next("arch-only")?,
        total: next("total")?,
    };
    if fields.next().is_some() {
        return None;
    }
    Some(results)
}

/// Steps (1) and (2) of the verdict chain, shared by both harness paths.
///
/// Returns the parsed results only if **all** of these hold:
///
/// * no [`FATAL_SIGNATURES`] entry appears anywhere in the log;
/// * there is exactly one `Results:` line and it parses;
/// * `total` equals `SUITE_SIZE` as declared in `test_runner.rs`, so the run is of the
///   suite the source describes rather than of whatever the binary was built from;
/// * `passed + failed + skipped + arch_only == total` — i.e. `RAN == TESTS.len()`, which
///   is what makes a truncated suite fail even though it still exits 3;
/// * each count matches the number of `[PASS] test_`, `[FAIL] test_`, `[SKIP] test_` and
///   `[ARCH] test_` lines, so the summary cannot claim tests the log never shows;
/// * `skipped` and `arch_only` are within the ratchet — the execution-level twin of the
///   source-level unit test, since the source could be right and the build stale;
/// * `failed == 0`;
/// * exactly one `[test] RAN: <n> RECOVERED: <m>` line, with `n == passed + failed` and
///   `m == EXPECTED_FAULTS_RECOVERED` — M1(d), described above the [`SuiteResults`]
///   definition.
fn check_suite_serial(serial: &str, spec: &SuiteSpec) -> Result<SuiteResults, SuiteSerialError> {
    let suite_size = spec.suite_size;
    // Step (1).
    if let Some(sig) = FATAL_SIGNATURES.iter().find(|s| serial.contains(**s)) {
        return Err(SuiteSerialError::Fatal(sig));
    }

    // Step (2).
    let results_lines: Vec<&str> = serial
        .lines()
        .filter(|l| l.trim_start().starts_with("Results: "))
        .collect();
    let line = match results_lines.as_slice() {
        [] => return Err(SuiteSerialError::NoResults),
        [one] => *one,
        many => {
            return Err(SuiteSerialError::Inconsistent(format!(
                "{} `Results:` lines in one run — the suite ran more than once, or the \
                 format is ambiguous",
                many.len()
            )))
        }
    };
    let r = parse_results_line(line).ok_or_else(|| {
        SuiteSerialError::Inconsistent(format!(
            "could not parse the results line {:?} — `run_tests`' output format and \
             `parse_results_line` have drifted apart",
            line.trim()
        ))
    })?;

    let bad = |why: String| Err(SuiteSerialError::Inconsistent(why));

    if r.total != suite_size {
        return bad(format!(
            "the run reports {} total tests but `SUITE_SIZE` in test_runner.rs is {suite_size} \
             — the binary under test was not built from this source",
            r.total
        ));
    }
    if r.ran() + r.skipped + r.arch_only != r.total {
        return bad(format!(
            "only {} of {} tests ran ({} skipped, {} arch-only, so {} should have) — the \
             suite was truncated, even if the exit code says otherwise",
            r.ran(),
            r.total,
            r.skipped,
            r.arch_only,
            r.total.saturating_sub(r.skipped).saturating_sub(r.arch_only)
        ));
    }
    for (marker, claimed) in [
        ("[PASS] test_", r.passed),
        ("[FAIL] test_", r.failed),
        ("[SKIP] test_", r.skipped),
        ("[ARCH] test_", r.arch_only),
    ] {
        let seen = serial.matches(marker).count();
        if seen != claimed {
            return bad(format!(
                "the results line claims {claimed} for {marker:?} but the log shows {seen} \
                 such lines — the summary and the per-test report disagree"
            ));
        }
    }
    if r.skipped > RATCHET_MAX_SKIPPED {
        return bad(format!(
            "{} tests were skipped; the ratchet allows {RATCHET_MAX_SKIPPED} (parity was \
             reached in 8.10 — a new skip is a retired test)",
            r.skipped
        ));
    }
    if r.arch_only > RATCHET_MAX_ARCH_ONLY {
        return bad(format!(
            "{} tests are arch-only; the ratchet allows {RATCHET_MAX_ARCH_ONLY}",
            r.arch_only
        ));
    }
    if r.failed > 0 {
        return Err(SuiteSerialError::TestsFailed(r.failed));
    }

    // M1(d): the `RAN:` / `RECOVERED:` line, after the results line has cleared — a
    // failing test is reported as itself rather than as a recovery-count mismatch.
    let ran_lines: Vec<&str> = serial
        .lines()
        .filter(|l| l.trim_start().starts_with("[test] RAN: "))
        .collect();
    let (ran, recovered) = match ran_lines.as_slice() {
        [one] => parse_ran_line(one).ok_or_else(|| {
            SuiteSerialError::Inconsistent(format!(
                "could not parse {:?} — `run_tests`' RAN/RECOVERED line and \
                 `parse_ran_line` have drifted apart",
                one.trim()
            ))
        })?,
        [] => {
            return bad(String::from(
                "no `[test] RAN: <n> RECOVERED: <m>` line — the kernel stopped reporting \
                 how many tests ran and how many userspace faults it recovered from",
            ))
        }
        many => return bad(format!("{} `[test] RAN:` lines in one run", many.len())),
    };
    if ran != r.ran() {
        return bad(format!(
            "the kernel reports RAN: {ran} but the results line accounts for {} tests",
            r.ran()
        ));
    }
    if recovered != spec.expected_recovered {
        return bad(format!(
            "RECOVERED: {recovered}, but the suite provokes exactly {} userspace faults \
             (EXPECTED_FAULTS_RECOVERED in test_runner.rs). Fewer means a provocation \
             provoked nothing; more means a fault was recovered that no test asked for — \
             a re-faulting task, or a fault from code that should not fault.",
            spec.expected_recovered
        ));
    }
    Ok(r)
}

/// Parse `[test] RAN: <n> RECOVERED: <m>` into `(n, m)`. Strict, like
/// [`parse_results_line`].
fn parse_ran_line(line: &str) -> Option<(usize, usize)> {
    let rest = line.trim().strip_prefix("[test] RAN: ")?;
    let (ran, rest) = rest.split_once(' ')?;
    let recovered = rest.strip_prefix("RECOVERED: ")?;
    Some((ran.parse().ok()?, recovered.parse().ok()?))
}

/// What the source says a run must report — both read out of `test_runner.rs`, so the
/// harness's expectations change in the same commit as the tests they describe.
#[derive(Debug, Clone, Copy)]
struct SuiteSpec {
    /// `const SUITE_SIZE`: the `total` on the results line.
    suite_size: usize,
    /// `const EXPECTED_FAULTS_RECOVERED`: the `RECOVERED` the run must print (Phase 9.2).
    expected_recovered: usize,
}

/// Path of the kernel's test tables, relative to the workspace root.
const TEST_RUNNER_RS: &str = "kernel/src/test_runner.rs";

/// `src` with `//` comments removed, line by line.
///
/// Good enough for `test_runner.rs`, where no string literal in the parsed regions contains
/// `//`; the parsers below would rather miss prose than count a struct name mentioned in it.
fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The value of `const SUITE_SIZE: usize = N;` in `test_runner.rs`, or `None` if the
/// declaration is missing, duplicated or not a literal.
///
/// Duplicated is `None` rather than "the first": two declarations would mean per-arch
/// suite sizes, which is a design change this parser should be updated for, not guess at.
fn parse_suite_size(src: &str) -> Option<usize> {
    parse_usize_const(src, "SUITE_SIZE")
}

/// The value of `const <name>: usize = N;` in `src`, with [`parse_suite_size`]'s rules.
fn parse_usize_const(src: &str, name: &str) -> Option<usize> {
    let stripped = strip_line_comments(src);
    let decl = format!("const {name}: usize = ");
    let mut found = stripped
        .lines()
        .filter_map(|l| l.trim().strip_prefix(decl.as_str()))
        .map(|rest| rest.trim_end_matches(';').trim().parse::<usize>());
    let first = found.next()?.ok()?;
    if found.next().is_some() {
        return None;
    }
    Some(first)
}

/// Entry counts of every `static <name>: &[<ty>] = &[ … ];` in `src`, one per declaration
/// (there is one per `#[cfg]` arm), counting `<ty> {` constructors inside the brackets.
///
/// Returns an empty `Vec` if no such static exists, which the ratchet treats as a failure:
/// a table that is renamed or restructured must take this parser with it, not slip out
/// from under it.
#[cfg(test)]
fn count_static_entries(src: &str, name: &str, ty: &str) -> Vec<usize> {
    let stripped = strip_line_comments(src);
    let decl = format!("static {name}: &[{ty}] = &[");
    let ctor = format!("{ty} {{");
    let mut counts = Vec::new();
    let mut cursor = 0usize;
    while let Some(i) = stripped[cursor..].find(&decl) {
        let body_start = cursor + i + decl.len();
        // The array closes at the first `];` — entries are struct literals, which close
        // with `},` and never contain `];`.
        let body_end = match stripped[body_start..].find("];") {
            Some(j) => body_start + j,
            None => return Vec::new(),
        };
        counts.push(stripped[body_start..body_end].matches(&ctor).count());
        cursor = body_end;
    }
    counts
}

/// Read the [`SuiteSpec`] out of the source for [`check_suite_serial`], or stop the harness.
///
/// Failing here rather than skipping the check: a harness that could not determine what
/// the run must report and carried on would be exactly the unread-number problem 9.1
/// removed.
fn suite_spec_or_exit(root: &Path) -> SuiteSpec {
    let path = root.join(TEST_RUNNER_RS);
    let src = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let suite_size = match parse_suite_size(&src) {
        // The ratchet, applied where the run is judged as well as in `cargo test -p xtask`:
        // a contributor who runs only the suite should hear about a lowered suite too.
        Some(n) if n < RATCHET_MIN_SUITE_SIZE => {
            eprintln!(
                "test_runner.rs declares SUITE_SIZE = {n}, below the ratchet's \
                 {RATCHET_MIN_SUITE_SIZE}. Tests are not retired by shrinking the suite; \
                 see RATCHET_MIN_SUITE_SIZE in xtask."
            );
            process::exit(1);
        }
        Some(n) => n,
        None => {
            eprintln!(
                "could not find a single `const SUITE_SIZE: usize = N;` in {} — the \
                 harness cannot check the run's results line without it",
                path.display()
            );
            process::exit(1);
        }
    };
    let expected_recovered = match parse_usize_const(&src, "EXPECTED_FAULTS_RECOVERED") {
        Some(n) => n,
        None => {
            eprintln!(
                "could not find a single `const EXPECTED_FAULTS_RECOVERED: usize = N;` in {} \
                 — the harness cannot check the run's RECOVERED count without it",
                path.display()
            );
            process::exit(1);
        }
    };
    SuiteSpec { suite_size, expected_recovered }
}

/// `cargo xtask test --arch aarch64` — run the kernel suite on QEMU `virt`.
///
/// Mirrors [`cmd_test`], with one structural difference: how the verdict gets out.
///
/// x86_64 writes to QEMU's `isa-debug-exit` device and the result arrives as a process
/// exit code, which is unambiguous and needs no parsing. The `virt` machine has no such
/// device — aarch64 has no I/O ports for one to live behind — so the kernel prints a
/// sentinel line and then powers the machine off through PSCI.
///
/// That gives four outcomes rather than two, and the extra two are the useful ones:
///
/// | What happened                        | Verdict                             |
/// |--------------------------------------|-------------------------------------|
/// | PASS sentinel, QEMU exits            | pass                                |
/// | FAIL sentinel, QEMU exits            | fail — the `[FAIL]` lines say which |
/// | QEMU exits, no sentinel              | fail — the kernel died mid-suite    |
/// | no exit before the deadline          | fail — hang                         |
///
/// Without the PSCI shutdown the third and fourth rows collapse into one another, and
/// a kernel that panicked halfway through looks exactly like a kernel that hung.
fn cmd_test_aarch64(root: &Path, target: &str) {
    /// Printed by `test_runner` when every test that ran, passed. Must match
    /// `AARCH64_PASS_SENTINEL` in `kernel/src/test_runner.rs` exactly — both sides
    /// spell out the whole line rather than matching a prefix, so a drift is a hard
    /// failure here rather than a silently weaker check.
    const PASS: &str = "[test] RESULT: ALL TESTS PASSED";
    /// Printed when at least one test failed. Matches `AARCH64_FAIL_SENTINEL`.
    const FAIL: &str = "[test] RESULT: FAILURES PRESENT";

    println!("Building ThemeliOS kernel (test mode) for {target}...");

    // Clean cached artifacts so build.rs re-runs and the ULID is fresh, matching the
    // amd64 path.
    let _ = Command::new("cargo")
        .current_dir(root)
        .args(["clean", "--package", "themelios", "--target", target])
        .status();

    let status = Command::new("cargo")
        .current_dir(root)
        .args(kernel_remap_args(target))
        .args([
            "build",
            "--package", "themelios",
            "--target", target,
            "--features", "test",
            BUILD_STD,
            BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to execute cargo build");
    if !status.success() {
        eprintln!("aarch64 test build failed!");
        process::exit(1);
    }

    let kernel = root.join(format!("target/{target}/debug/themelios"));
    let limine_dir = ensure_limine(root);
    let (esp, code, vars) = prepare_aarch64_boot(root, &kernel, &limine_dir);

    let serial_log = root.join("target/aarch64-test-serial.log");
    let _ = fs::remove_file(&serial_log);

    // The suite drives real storage and a NIC, so the aarch64 VM needs devices. Until 8.3
    // it had none — only the firmware pflash pair and the boot ESP — which is why every
    // storage and network test was skipped there.
    //
    // The same three disks and one NIC as amd64, and **as of 8.6 the same images**.
    //
    // 8.3 attached two blank fillers here instead, on the reasoning that nothing on
    // aarch64 could read a SquashFS root or an ext2 volume yet — `mod fs` was x86-gated
    // and there was no ring 3 — so building them would have made `mksquashfs` and
    // `mkfs.ext2` prerequisites of the arm64 CI job to produce two disks no test opened.
    // It recorded that 8.6 would swap them "and declare the tools then, as part of the
    // change that actually needs them". This is that change: `mod fs` is un-gated, the
    // filesystem servers run at EL0, and the six storage tests open these two disks.
    //
    // The arm64 CI job's package list grows by `squashfs-tools e2fsprogs` to match, which
    // is the declaration 8.3 deferred. Without it the job fails in `ensure_images` on a
    // missing binary rather than in any test — noisy, but at the right moment and naming
    // the right thing.
    // Regenerate the ext2 data image fresh for every run, exactly as the amd64 test path
    // does and for the same reason: `test_ext2_write` mutates it and does not clean up
    // after itself. It creates `/wdir`, `/wbig` and `/wtest2`, unlinks only `/wtest`, and
    // its step 3 asserts `OP_MKDIR /wdir` *succeeds* — so against a disk a previous run
    // already wrote, it fails with `ext2 mkdir /wdir failed`.
    //
    // Measured, not anticipated: attaching the real images without this line passed on
    // the first arm64 run and failed on the second, from the same binary. `ensure_images`
    // reuses any image already on disk, which is right for the read-only SquashFS root
    // (left cached deliberately, it is expensive to build and nothing writes it) and
    // wrong for this one. The amd64 path has carried the same `remove_file` since Phase 3
    // with a comment saying why; the honest description of this bug is that I attached
    // the images and did not read the four lines above the attach site that already
    // solved this.
    let _ = fs::remove_file(data_image_path(root));

    let scratch = ensure_scratch_disk(root);
    let (squashfs, ext2) = ensure_images(root);

    println!("Running the suite on QEMU virt (headless)...");
    let mut cmd = qemu_aarch64_base(&esp, &code, &vars);

    // Three disks, scratch first, mirroring the amd64 command-line order. Note that on
    // `virt` this maps to *decreasing* mmio slot addresses, so the resulting discovery
    // order is the reverse of amd64's — deliberately not something any test depends on,
    // because each of the three is found by probing its content for a signature
    // (`hsqs`, 0xEF53, `THEMELIOS-SCRATCH-V1`) rather than by position.
    cmd.args(virtio_disk_args_mmio(&scratch, "blkscratch", false));
    cmd.args(virtio_disk_args_mmio(&squashfs, "blkroot", true));
    cmd.args(virtio_disk_args_mmio(&ext2, "blkdata", false));

    // A NIC on user-mode networking, with the same host-forward rule the amd64 path uses.
    let hostfwd = format!(
        "hostfwd=tcp:127.0.0.1:{}-:{TCP_TEST_GUEST_PORT}",
        tcp_test_host_port()
    );
    cmd.args(virtio_net_args_mmio("net0", Some(&hostfwd)));

    // **Host-side TCP peer, added in 8.10 — the `hostfwd` rule above is useless without
    // it.** The amd64 path has called this since Phase 6; this path set up the forward and
    // never spawned the peer, which was invisible while `test_api_server` was skipped here.
    //
    // `test_api_server`'s phase 3 is a live inbound smoke: the guest's api-server listens
    // and *the host* must connect. With no peer the guest waits forever, and that is
    // exactly how it failed — the suite reported no verdict for 1200 s with the last line
    // `Spawned task 45 ("api-server")`, after phases 1 and 2 (routing, auth, JSON) had
    // already passed on this architecture. A hang rather than a failure, because nothing
    // in the guest can tell "the host has not connected yet" from "the host never will".
    //
    // CLAUDE.md recorded this as moving with the test: 8.7's Deliver list asked for the
    // host-peer thread, and when `test_api_server` was reassigned from 8.7 to 8.10 the
    // thread was named as moving with it. It did.
    spawn_tcp_test_peer(ARM64_SUITE_BUDGET_SECS);
    cmd.args(["-display", "none"]);
    cmd.arg("-serial").arg(format!("file:{}", serial_log.display()));

    let mut child = cmd.spawn().expect("Failed to launch qemu-system-aarch64");

    // Poll for exit rather than blocking on it, so a hung kernel is bounded. The suite
    // itself takes a couple of seconds; the budget is generous because a CI runner
    // building nothing but still emulating every instruction is slow, and the cost of
    // being wrong here is a spurious red build.
    // **Raised twice, each time against a measurement rather than a guess.** 120 s was
    // under water once 8.6 attached real storage (the suite needed ~128 s and the harness
    // called the overrun a hang); 300 s went under water in the same way as soon as 8.7
    // un-gated the seven networking tests, which took it to **~340 s** on a 4-CPU
    // container.
    //
    // Why those seven are so expensive, since the number looks alarming next to amd64's
    // ~97 s for the whole 55: each one brings up a *fresh ring-3 net server* — an ELF with
    // smoltcp in it plus an 8 MiB heap — and mapping that costs a page at a time with TLB
    // maintenance on every one. Under TCG on aarch64 a single such spawn is silent for
    // around 20 s. amd64 does the same work in a fraction of the time because its TCG
    // path is much cheaper, so this is an emulation cost, not a kernel regression.
    //
    // **1200 s, and the third number here is the one measured on the slowest host rather
    // than on a dev box.** 120 s went under water at 8.6, 300 s at 8.7, and 600 s was
    // measured at 1.75x *this container's* ~340 s — then a CI runner ran the same suite in
    // **568 s**, leaving 5% headroom. That is a flake waiting for a slightly busier
    // runner.
    //
    // The useful correction is about which host to size against: CI is **slower** than
    // this container for this workload, not faster. An earlier note here assumed the
    // reverse, generalising from the 35-test suite before the networking tests existed —
    // and those tests are exactly the memory-bound emulation (mapping 8 MiB ring-3 servers
    // a page at a time with TLB maintenance) where runner-to-runner variance is widest.
    //
    // So this is ~2.1x the CI figure, matching the ratio amd64 has (180 s for an ~83 s
    // suite). Note the workflow's `timeout-minutes` must stay above it, or GitHub kills
    // the job before the harness can time out and dump the serial log — a worse diagnostic
    // than the harness's own. At this budget that means **30 minutes**, not 20.
    let deadline = Duration::from_secs(ARM64_SUITE_BUDGET_SECS);
    let start = Instant::now();
    let mut exited = false;
    // Progress tracking, so the verdict below can distinguish "stalled" from "still
    // working when the budget ran out". Those have different causes and different fixes,
    // and the old message ("the kernel hung") named only the first.
    let mut last_len = 0usize;
    let mut last_growth = Instant::now();
    while start.elapsed() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            exited = true;
            break;
        }
        // The serial log is the only progress signal available: QEMU writes it as the
        // suite runs, so a growing file means the guest is executing and emitting.
        if let Ok(meta) = fs::metadata(&serial_log) {
            let len = meta.len() as usize;
            if len > last_len {
                last_len = len;
                last_growth = Instant::now();
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    let quiet_for = last_growth.elapsed();
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();

    let serial = fs::read_to_string(&serial_log).unwrap_or_default();
    println!("--- aarch64 serial output ---\n{serial}\n-----------------------------");

    // The verdict chain (Phase 9.1), shared with the amd64 path — see
    // [`check_suite_serial`]. Steps (1) fatal signatures and (2) the results line are
    // decided there; only a log that clears both reaches step (3), the PASS sentinel and
    // the PSCI exit, below.
    //
    // Step (1) is what the old "boot self-test failures, checked before honouring the PASS
    // sentinel" block here did, and why it exists has not changed: the suite and the boot
    // self-tests are independent gates. `run_tests` reports only on its own tables, and a
    // boot self-test that fails merely prints and lets boot continue — so a kernel with a
    // broken EL0 round trip reached `[test] RESULT: ALL TESTS PASSED` and this function
    // exited 0, observed during 8.4c, where mutating a syscall-frame accessor produced two
    // `[selftest] el0: FAIL` lines and a passing suite.
    //
    // The FAIL sentinel used to be checked first, as "more specific than anything
    // inferred". It is subsumed: a run with failures has a results line with `failed > 0`,
    // which step (2) reports with the count, and a fatal signature is more specific still.
    let spec = suite_spec_or_exit(root);
    match check_suite_serial(&serial, &spec) {
        Ok(results) => {
            if !serial.contains(PASS) {
                eprintln!(
                    "aarch64 suite FAILED: the results line reports {} — but the PASS \
                     sentinel '{PASS}' is missing. The kernel's two reports of one verdict \
                     disagree, which is a bug in `run_tests` or in this parser.",
                    results.summary()
                );
                process::exit(1);
            }
            if !exited {
                // The suite passed but PSCI did not stop the machine. Worth saying out
                // loud: the tests are fine and the shutdown path is not.
                eprintln!(
                    "aarch64 suite passed, but QEMU did not exit within {}s — PSCI \
                     SYSTEM_OFF appears not to have taken effect.",
                    deadline.as_secs()
                );
                process::exit(1);
            }
            println!("aarch64 suite passed: {}.", results.summary());
            return;
        }
        Err(SuiteSerialError::NoResults) => {
            // No results line: the suite did not reach its end. Fall through to the
            // diagnostics below, which work out *why* from QEMU's state and the log's
            // growth. A sentinel without a results line cannot happen — `run_tests` prints
            // them in that order — so if one is present the reporting format has drifted
            // from the parser, and saying so beats a misleading "died mid-suite".
            if serial.contains(PASS) || serial.contains(FAIL) {
                eprintln!(
                    "aarch64 suite FAILED: a RESULT sentinel is present but no parseable \
                     `Results:` line precedes it. `run_tests`' output format and \
                     `parse_results_line` have drifted apart."
                );
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("aarch64 suite FAILED: {e}");
            process::exit(1);
        }
    }
    if exited && serial.trim().is_empty() {
        // **QEMU never ran the kernel at all** (8.10). Distinguished from the branch below
        // because the two have nothing in common: an empty serial log means QEMU exited
        // before the first `println!` in early boot, which it does when it cannot start —
        // a held image lock, missing firmware, a rejected device argument. Blaming the
        // kernel there sends the reader to disassemble a kernel that never executed.
        //
        // Measured: an 8.10 run hit exactly this when a stale QEMU still held the scratch
        // image's write lock, and the harness reported "the kernel died partway through
        // the suite". QEMU's own message — `Failed to get "write" lock` — was two lines
        // above, on stderr, saying precisely what was wrong. Third correction to this
        // verdict logic, after the hang-versus-slow split and the quiet threshold; the
        // pattern is that inferring a cause from one bit of information states it too
        // confidently.
        eprintln!(
            "aarch64 suite FAILED: QEMU exited without producing any serial output, so \
             the kernel never ran. This is a QEMU launch failure, not a kernel fault — \
             read QEMU's own stderr above (a held image lock from a previous run, missing \
             firmware, or a rejected -device argument)."
        );
    } else if exited {
        eprintln!(
            "aarch64 suite FAILED: QEMU exited without printing a verdict — the kernel \
             died partway through the suite (look for a panic or an exception above)."
        );
    // 60 s, and the threshold is calibrated rather than picked: a single net-server spawn
    // on aarch64 under TCG emits nothing for about 20 s, so a 10 s threshold — which is
    // what this shipped with — reports a perfectly healthy suite as a probable hang. It
    // did exactly that on the first 8.7 run, which then passed 42/42 given a larger
    // budget. Silence is a weak proxy for progress, so the threshold has to clear the
    // slowest *single operation* in the suite, not the average rate.
    } else if quiet_for < Duration::from_secs(60) {
        // Still emitting when the budget ran out. That is a suite too slow for its
        // deadline, not a wedged kernel, and the two want opposite responses: raise the
        // budget, or find out what got slower. Saying "hung" here sends the reader
        // looking for a deadlock that does not exist — which is exactly what the previous
        // version of this message did when 8.6's real storage pushed the suite past 120 s.
        eprintln!(
            "aarch64 suite FAILED: no verdict within {}s, but the guest was still \
             producing serial output {:.1}s ago — this is a suite that OUTRAN ITS BUDGET, \
             not a hang. Check the tail of the log above for how far it got, then either \
             raise `deadline` here or work out what became slower.",
            deadline.as_secs(),
            quiet_for.as_secs_f32()
        );
    } else {
        eprintln!(
            "aarch64 suite FAILED: no verdict and no exit within {}s, and the guest \
             emitted nothing for the last {:.0}s — longer than the slowest single \
             operation in the suite, so this one really does look like a hang. The last \
             line of the log above is where it stopped.",
            deadline.as_secs(),
            quiet_for.as_secs_f32()
        );
    }
    process::exit(1);
}

/// QEMU arguments attaching a VirtIO network device backed by user-mode (slirp)
/// networking (Phase 4).
///
/// - `-netdev user,id=<id>`: QEMU's built-in user-mode network — no host config,
///   provides a gateway (10.0.2.2), DHCP, and DNS (10.0.2.3). Enough to exercise
///   ARP, DHCP, and outbound UDP/TCP without touching the host network stack.
/// - `-device virtio-net-pci,netdev=<id>,disable-legacy=on`: create the modern
///   VirtIO-net PCI device the kernel driver binds to.
fn virtio_net_args(id: &str) -> Vec<String> {
    virtio_net_args_fwd(id, None)
}

/// Host TCP port forwarded to the guest's TCP listener (guest port 7) during
/// `cargo xtask test`, for the Phase 6.5 `test_api_server` HTTP round-trip.
///
/// Overridable via `THEMELIOS_TEST_PORT`, because the default is a *fixed* port and QEMU
/// refuses to start when it is already bound: `Could not set up host forwarding rule`.
/// Two suite runs on one host therefore collide, and so does a run started while a
/// previous QEMU is still shutting down — which reports as a test failure with no failing
/// test, several minutes into the run. Both a parallel CI job and a second developer
/// shell hit this.
fn tcp_test_host_port() -> u16 {
    match std::env::var("THEMELIOS_TEST_PORT") {
        Ok(v) => v.parse().unwrap_or_else(|_| {
            panic!("THEMELIOS_TEST_PORT is set to {v:?}, which is not a port number")
        }),
        Err(_) => 15007,
    }
}
/// How long the aarch64 suite may run before the harness calls it hung.
///
/// Named rather than written twice because two things need it: the harness's own deadline
/// and `spawn_tcp_test_peer`'s retry window, which has to outlast the whole suite because
/// the test it serves runs near the end of one. See that function's docs for what happened
/// when the two were separate numbers.
///
/// ~2.1x the measured CI figure, the same ratio amd64 has (180 s for an ~83 s suite). The
/// workflow's `timeout-minutes` must stay above it, or GitHub kills the job before the
/// harness can time out and dump the serial log — at this budget that means 30 minutes.
const ARM64_SUITE_BUDGET_SECS: u64 = 1200;

/// Guest TCP port the api-server test listens on (reuses the existing hostfwd).
const TCP_TEST_GUEST_PORT: u16 = 7;

/// The HTTP request(s) the host peer sends to the ring-3 `api-server`, each on its
/// own connection. This is the **live inbound smoke** (phase 3 of `test_api_server`):
/// a single authenticated `GET /containers/json` proving the real accept → HTTP-parse
/// → authenticate → route → reply path over TCP, including that the
/// `Authorization: Bearer` header round-trips intact. The token literal must match the
/// kernel's `API_TOKEN` const in `kernel/src/process/server.rs`. A single connection
/// is used deliberately — the immature net server can deliver stale RX data across
/// *sequential* connections on one listener (a pre-existing bug; see the plan's 6.5b
/// note), so multi-connection content assertions are flaky. The *content* of the
/// routing + auth + JSON-parsing logic is proven separately and deterministically by
/// the api-server's in-process self-test (phase 2), which needs no network, so this
/// wire smoke only has to prove an authenticated request round-trips.
const API_TEST_REQUESTS: &[&[u8]] = &[
    b"GET /containers/json HTTP/1.1\r\nHost: themelios\r\nAuthorization: Bearer themelios-dev-secret-token\r\n\r\n",
];

/// Spawn a detached host thread that drives the ring-3 `api-server` over the
/// `hostfwd` rule: it opens one connection per entry in [`API_TEST_REQUESTS`],
/// sending each request in order and reading the complete framed response (looping
/// until `Content-Length` is satisfied or the peer closes). It retries the first
/// connect until the guest is listening. Failures are silent — the guest asserts the
/// response statuses via the api-server's result page; this thread only drives the
/// connections in order.
///
/// # `wait_secs` is the caller's suite budget, not a constant (8.10)
///
/// This was a hard-coded 85 s, which is about half the amd64 suite's 180 s budget and
/// fine for the only caller it had. 8.10 gave it a second caller, and the arm64 suite's
/// budget is **1200 s** — it reaches `test_api_server` near the end of a ~600 s run, by
/// which time an 85 s peer has long exited. The guest then waits for a connection that
/// will never come, which is a hang rather than a failure: nothing in the guest can tell
/// "the host has not connected yet" from "the host never will".
///
/// That is the same mistake this port has made repeatedly — a duration sized against amd64
/// timing and then applied to an architecture an order of magnitude slower under TCG; 8.6
/// and 8.7 between them mis-sized six. So the deadline is now the caller's own suite
/// budget, passed in, and the two cannot drift apart.
fn spawn_tcp_test_peer(wait_secs: u64) {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    // Read a full HTTP/1.1 response: headers, then `Content-Length` body bytes.
    // Returns true if a complete response was read.
    fn read_response(stream: &mut TcpStream) -> bool {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            // Once headers are in, read exactly Content-Length more bytes.
            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_ascii_lowercase();
                let need = head
                    .split("\r\n")
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= hdr_end + 4 + need {
                    return true;
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) => return !buf.is_empty(), // peer closed
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => return false,
            }
        }
    }

    std::thread::spawn(move || {
        let sa: SocketAddr = match format!("127.0.0.1:{}", tcp_test_host_port()).parse() {
            Ok(a) => a,
            Err(_) => return,
        };
        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        // Send the requests in order, one connection each. The guest serves them in
        // accept order, so response i corresponds to request i.
        let mut next = 0usize;
        while next < API_TEST_REQUESTS.len() && Instant::now() < deadline {
            match TcpStream::connect_timeout(&sa, Duration::from_millis(500)) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                    if stream.write_all(API_TEST_REQUESTS[next]).is_ok() && read_response(&mut stream) {
                        next += 1;
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(150)),
            }
        }
    });
}

/// Like [`virtio_net_args`] but optionally adds a slirp `hostfwd` rule so the
/// host can reach a guest TCP listener (used by the server-socket test).
fn virtio_net_args_fwd(id: &str, hostfwd: Option<&str>) -> Vec<String> {
    let netdev = match hostfwd {
        Some(fw) => format!("user,id={id},{fw}"),
        None => format!("user,id={id}"),
    };
    vec![
        "-netdev".to_string(),
        netdev,
        "-device".to_string(),
        format!("virtio-net-pci,netdev={id},disable-legacy=on"),
    ]
}

/// Locate a host tool: try each candidate (a bare name resolved via `PATH`, or
/// an absolute path) and return the first that exists/resolves.
///
/// Used to find `mkfs.ext2`, which Homebrew installs *keg-only* on macOS (Apple
/// ships a conflicting version) and therefore does NOT symlink onto `PATH`. We
/// fall back to the known keg locations so the developer never has to edit
/// their `PATH`. See `docs/src/dev-setup.md` and the repo `Brewfile`.
fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    for cand in candidates {
        let path = Path::new(cand);
        if path.is_absolute() {
            if path.exists() {
                return Some(path.to_path_buf());
            }
        } else {
            // Bare name: resolve via `which`.
            if let Ok(out) = Command::new("which").arg(cand).output() {
                if out.status.success() {
                    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !resolved.is_empty() {
                        return Some(PathBuf::from(resolved));
                    }
                }
            }
        }
    }
    None
}

/// Locate `mksquashfs` (from the `squashfs`/`squashfs-tools` package).
fn find_mksquashfs() -> PathBuf {
    find_tool(&["mksquashfs", "/opt/homebrew/bin/mksquashfs", "/usr/local/bin/mksquashfs"])
        .unwrap_or_else(|| {
            eprintln!("Error: mksquashfs not found.");
            eprintln!("Install it:  macOS: brew install squashfs   Linux: apt install squashfs-tools");
            eprintln!("(or run `brew bundle` from the repo root on macOS)");
            process::exit(1);
        })
}

/// Locate `mkfs.ext2` (from `e2fsprogs`). Keg-only on macOS, so we check the
/// keg `sbin` directories in addition to `PATH`.
fn find_mkfs_ext2() -> PathBuf {
    find_tool(&[
        "mkfs.ext2",
        "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext2", // Homebrew on Apple Silicon
        "/usr/local/opt/e2fsprogs/sbin/mkfs.ext2",    // Homebrew on Intel macOS
        "/sbin/mkfs.ext2",
        "/usr/sbin/mkfs.ext2",
    ])
    .unwrap_or_else(|| {
        eprintln!("Error: mkfs.ext2 not found.");
        eprintln!("Install it:  macOS: brew install e2fsprogs   Linux: apt install e2fsprogs");
        eprintln!("(or run `brew bundle` from the repo root on macOS)");
        process::exit(1);
    })
}

/// Locate `debugfs` (from `e2fsprogs`), used to pre-populate the ext2 image
/// with test files so the ext2 server's read path can be validated.
fn find_debugfs() -> PathBuf {
    find_tool(&[
        "debugfs",
        "/opt/homebrew/opt/e2fsprogs/sbin/debugfs",
        "/usr/local/opt/e2fsprogs/sbin/debugfs",
        "/sbin/debugfs",
        "/usr/sbin/debugfs",
    ])
    .unwrap_or_else(|| {
        eprintln!("Error: debugfs not found (part of e2fsprogs).");
        eprintln!("Install it:  macOS: brew install e2fsprogs   Linux: apt install e2fsprogs");
        process::exit(1);
    })
}

// ============================================================================
// Filesystem image creation (cargo xtask image)
// ============================================================================

/// Path to the SquashFS root image.
fn root_image_path(root: &Path) -> PathBuf {
    root.join("target/themelios-root.squashfs")
}

/// Path to the ext2 data volume image.
fn data_image_path(root: &Path) -> PathBuf {
    root.join("target/themelios-data.ext2")
}

/// Build the staging directory tree that becomes the SquashFS root, returning
/// its path. Contents are deterministic so tests can assert exact bytes.
fn build_rootfs_staging(root: &Path) -> PathBuf {
    let staging = root.join("target/rootfs");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(staging.join("etc")).expect("create rootfs/etc");
    fs::create_dir_all(staging.join("docs")).expect("create rootfs/docs");
    fs::create_dir_all(staging.join("data")).expect("create rootfs/data");

    // Small files (these end up packed into a SquashFS fragment block).
    fs::write(staging.join("version"), b"THEMELIOS_ROOT\n").unwrap();
    fs::write(staging.join("etc/hostname"), b"themelios\n").unwrap();
    fs::write(staging.join("hello.txt"), b"Hello from SquashFS!\n").unwrap();
    fs::write(staging.join("docs/readme.txt"), b"nested file in /docs\n").unwrap();

    // A large file spanning multiple data blocks, with a deterministic pattern
    // the SquashFS server test reads back and verifies byte-for-byte.
    let big: Vec<u8> = (0..300 * 1024u32).map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xFF) as u8).collect();
    fs::write(staging.join("big.bin"), &big).unwrap();

    staging
}

/// Create the SquashFS root image (gzip-compressed) from the staging tree.
fn create_root_image(root: &Path) -> PathBuf {
    let staging = build_rootfs_staging(root);
    let out = root_image_path(root);
    let _ = fs::remove_file(&out);
    let mksquashfs = find_mksquashfs();

    println!("Creating SquashFS root image...");
    // -comp gzip: SquashFS default; matches the server's miniz_oxide inflate.
    // -noappend: overwrite rather than append. -all-root: deterministic uid/gid.
    // -no-xattrs: keep the on-disk format minimal for the server parser.
    let status = Command::new(&mksquashfs)
        .arg(&staging)
        .arg(&out)
        .args(["-comp", "gzip", "-noappend", "-all-root", "-no-xattrs"])
        .status()
        .expect("failed to run mksquashfs");
    if !status.success() {
        eprintln!("mksquashfs failed!");
        process::exit(1);
    }
    println!("  {}", out.display());
    out
}

/// Create the ext2 data volume image (16 MiB, 1 KiB blocks).
fn create_data_image(root: &Path) -> PathBuf {
    let out = data_image_path(root);
    let mkfs = find_mkfs_ext2();

    println!("Creating ext2 data image...");
    // Zero-fill 16 MiB, then format ext2 with 1 KiB blocks (simple, predictable
    // layout for the ext2 server). No journal (-O ^has_journal): ext2, not ext4.
    let zeros = vec![0u8; 16 * 1024 * 1024];
    fs::write(&out, &zeros).expect("failed to create ext2 backing file");
    // Feature notes: the ext2 server is a *linear* directory parser and reads a
    // classic on-disk layout. We disable features it does not implement so the
    // image is deterministic across e2fsprogs versions/hosts:
    //   ^has_journal   — ext2, not ext4 (no journal).
    //   ^resize_inode  — no reserved GDT blocks.
    //   ^dir_index     — no hashed (htree) directories; keep dirs linear. Some
    //                    e2fsprogs/debugfs versions lay out even small indexed
    //                    directories as htrees, which the linear parser misreads.
    //   ^metadata_csum,^64bit — no checksums / 64-bit fields the server ignores.
    let status = Command::new(&mkfs)
        .args([
            "-F", "-q", "-b", "1024", "-I", "256",
            "-O", "^has_journal,^resize_inode,^dir_index,^metadata_csum,^64bit",
        ])
        .arg(&out)
        .status()
        .expect("failed to run mkfs.ext2");
    if !status.success() {
        eprintln!("mkfs.ext2 failed!");
        process::exit(1);
    }

    // Pre-populate the (otherwise empty) image with deterministic test files so
    // the ext2 server's read path has real data to verify. The server's write
    // path (sub-phase 3.7 step 2) then creates files from inside the OS.
    populate_data_image(root, &out);

    println!("  {}", out.display());
    out
}

/// Write test files into an ext2 image using `debugfs`.
///
/// Creates `/hello.txt`, a `/sub/nested.txt`, and a 20 000-byte `/data.bin`
/// whose size forces use of single-indirect block pointers (>12 KiB with 1 KiB
/// blocks), all with deterministic contents the ext2 server test asserts on.
fn populate_data_image(root: &Path, image: &Path) {
    let src = root.join("target/ext2src");
    let _ = fs::remove_dir_all(&src);
    fs::create_dir_all(&src).expect("create ext2src");

    fs::write(src.join("hello.txt"), b"Hello from ext2!\n").unwrap();
    fs::write(src.join("nested.txt"), b"nested ext2 file\n").unwrap();
    // 20 000 bytes: 12 direct blocks (12 KiB) + the rest via single indirect.
    let data: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(37).wrapping_add(11) & 0xFF) as u8)
        .collect();
    fs::write(src.join("data.bin"), &data).unwrap();

    // A debugfs script: write files and make a subdirectory. Paths to host
    // source files are absolute; destinations are inside the image.
    let script = format!(
        "write {hello} hello.txt\nmkdir /sub\nwrite {nested} /sub/nested.txt\nwrite {data} data.bin\nquit\n",
        hello = src.join("hello.txt").display(),
        nested = src.join("nested.txt").display(),
        data = src.join("data.bin").display(),
    );
    let script_path = root.join("target/ext2-populate.debugfs");
    fs::write(&script_path, script).expect("write debugfs script");

    let debugfs = find_debugfs();
    let status = Command::new(&debugfs)
        .args(["-w", "-f"])
        .arg(&script_path)
        .arg(image)
        .status()
        .expect("failed to run debugfs");
    if !status.success() {
        eprintln!("debugfs population failed!");
        process::exit(1);
    }
}

/// Ensure both filesystem images exist, creating any that are missing.
///
/// Called from run/test so disks are present without rebuilding every time
/// (images are only created when absent). `cargo xtask image` forces a rebuild.
fn ensure_images(root: &Path) -> (PathBuf, PathBuf) {
    let squashfs = root_image_path(root);
    let ext2 = data_image_path(root);
    let squashfs = if squashfs.exists() { squashfs } else { create_root_image(root) };
    let ext2 = if ext2.exists() { ext2 } else { create_data_image(root) };
    (squashfs, ext2)
}

/// `cargo xtask image` — (re)create the SquashFS root and ext2 data images.
fn cmd_image(_args: &[String]) {
    let root = workspace_root();
    let squashfs = create_root_image(&root);
    let ext2 = create_data_image(&root);
    println!();
    println!("Images ready:");
    println!("  root (SquashFS): {}", squashfs.display());
    println!("  data (ext2):     {}", ext2.display());
}

// ============================================================================
// ISO image creation
// ============================================================================

/// Boot the aarch64 kernel on QEMU `virt` via Limine/UEFI (Phase 7).
///
/// `virt` has no BIOS, so this is UEFI-only: assemble an EFI System Partition (ESP)
/// tree containing Limine's `BOOTAA64.EFI`, the kernel, and `limine.conf`, hand it to
/// QEMU as a virtual-FAT disk, and boot it behind AAVMF/edk2 UEFI firmware. GICv2 is
/// pinned (`gic-version=2`) to match the Phase 7 bring-up.
fn run_aarch64(root: &Path, kernel: &Path, limine_dir: &Path, display: bool) {
    let (esp, code, vars) = prepare_aarch64_boot(root, kernel, limine_dir);

    let mode = if display { "with display" } else { "headless" };
    println!("Launching QEMU (aarch64 virt, {mode})...");
    println!("Press Ctrl+A, X to exit QEMU.\n");

    let mut cmd = qemu_aarch64_base(&esp, &code, &vars);

    // Attach the same devices the test path does. Without them an interactive arm64 boot
    // reports `0 device(s), 32 empty` and the shell has nothing to inspect — which made
    // 8.3's "VirtIO works on arm64" true only of `cargo xtask test`, a distinction the
    // docs did not draw. Cheap, and it means the shell and the suite see the same machine.
    // Real images as of 8.6, matching the test path — an interactive arm64 boot can now
    // `mount`, `ls` and `cat` the SquashFS root and the ext2 volume, which is the whole
    // point of the sub-phase and would be invisible if this path kept the blank fillers.
    let scratch = ensure_scratch_disk(root);
    let (squashfs, ext2) = ensure_images(root);
    cmd.args(virtio_disk_args_mmio(&scratch, "blkscratch", false));
    cmd.args(virtio_disk_args_mmio(&squashfs, "blkroot", true));
    cmd.args(virtio_disk_args_mmio(&ext2, "blkdata", false));
    cmd.args(virtio_net_args_mmio("net0", None));
    cmd.args(virtio_mmio_modern_args());

    cmd.args(["-serial", "stdio"]);
    if !display {
        cmd.args(["-display", "none"]);
    }

    match cmd.status() {
        Ok(s) if s.success() => println!("\nQEMU exited cleanly."),
        Ok(_) => println!("\nQEMU exited."),
        Err(e) => {
            eprintln!("Failed to launch qemu-system-aarch64: {e}");
            process::exit(1);
        }
    }
}

/// Assemble the aarch64 UEFI boot inputs shared by `run --arch aarch64` and the CI
/// boot smoke: an ESP tree (`BOOTAA64.EFI` + kernel + `limine.conf`), the read-only
/// firmware CODE flash, and a fresh writable copy of the VARS flash. Returns
/// `(esp_dir, code_fd, vars_fd)`.
fn prepare_aarch64_boot(root: &Path, kernel: &Path, limine_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let esp = root.join("target/aarch64-esp");
    let _ = fs::remove_dir_all(&esp);
    fs::create_dir_all(esp.join("EFI/BOOT")).expect("create ESP/EFI/BOOT");
    fs::create_dir_all(esp.join("boot/limine")).expect("create ESP/boot/limine");

    let bootaa64 = limine_dir.join("BOOTAA64.EFI");
    if !bootaa64.exists() {
        eprintln!(
            "Limine's BOOTAA64.EFI not found at {} — is the Limine binary branch complete?",
            bootaa64.display()
        );
        process::exit(1);
    }
    fs::copy(&bootaa64, esp.join("EFI/BOOT/BOOTAA64.EFI")).expect("copy BOOTAA64.EFI");
    fs::copy(kernel, esp.join("boot/themelios")).expect("copy kernel to ESP");
    fs::copy(root.join("limine.conf"), esp.join("boot/limine/limine.conf"))
        .expect("copy limine.conf to ESP");

    let (code, vars_src) = match find_aavmf() {
        Some(pair) => pair,
        None => {
            eprintln!(
                "aarch64 UEFI firmware (AAVMF/edk2) not found. Install it — e.g.\n  \
                 Debian/Ubuntu: apt-get install qemu-efi-aarch64\n  \
                 macOS (brew):  brew install qemu (bundles edk2 firmware)"
            );
            process::exit(1);
        }
    };
    let vars = root.join("target/aarch64-vars.fd");
    fs::copy(&vars_src, &vars).expect("copy AAVMF VARS flash");
    (esp, code, vars)
}

/// A `qemu-system-aarch64 -M virt` command with the firmware pflash pair and the ESP
/// virtual-FAT disk attached (no serial/display — the caller adds those).
fn qemu_aarch64_base(esp: &Path, code: &Path, vars: &Path) -> Command {
    let mut cmd = Command::new("qemu-system-aarch64");
    cmd.args(["-M", "virt,gic-version=2", "-cpu", "cortex-a72", "-m", "512M", "-no-reboot"]);
    // Without this every virtio-mmio device is presented as legacy (v1) — see
    // `virtio_mmio_modern_args`.
    cmd.args(virtio_mmio_modern_args());
    cmd.arg("-drive").arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()));
    cmd.arg("-drive").arg(format!("if=pflash,format=raw,file={}", vars.display()));
    cmd.arg("-drive").arg(format!("file=fat:rw:{},format=raw,if=virtio", esp.display()));
    cmd
}

/// `cargo xtask arm64-smoke` — build the aarch64 kernel, boot it headless on QEMU
/// `virt`, and assert it reaches the boot banner. This is the CI proof that the
/// Limine → EL1 → PL011 path works on aarch64, not just that the kernel compiles.
///
/// The 7.0b kernel idles after the banner (no self-shutdown until the timer/exit
/// mechanism lands), so we capture serial to a file, poll for the banner marker, then
/// terminate QEMU. Absence of the marker within the window is a failure.
fn cmd_arm64_smoke(_args: &[String]) {
    let root = workspace_root();

    // Stage the servers first, for the reason spelled out in `cmd_arm64_gate`: as of
    // 8.5d an aarch64 kernel `include_bytes!`s them, so a direct `cargo build` without
    // staging fails.
    //
    // This command happens to work in CI today without it, because `verify-servers
    // --arch arm64` runs earlier in the job and leaves the blobs behind. That is an
    // order-dependency on a *different step*, not a property of this one — it breaks the
    // moment the steps are reordered or this is run on its own, which is how anyone
    // debugging locally will run it. Each command stages what it needs.
    println!("Building the userspace servers for aarch64 (the kernel embeds them)...");
    build_servers(&root, "aarch64-unknown-none-softfloat");

    println!("Building the aarch64 kernel for the boot smoke...");
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(kernel_remap_args("aarch64-unknown-none-softfloat"))
        .args([
            "build", "--package", "themelios", "--target", "aarch64-unknown-none-softfloat",
            BUILD_STD, BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to build the aarch64 kernel");
    if !status.success() {
        eprintln!("arm64 boot smoke FAILED: kernel did not build for aarch64.");
        process::exit(1);
    }

    let kernel = root.join("target/aarch64-unknown-none-softfloat/debug/themelios");
    let limine_dir = ensure_limine(&root);
    let (esp, code, vars) = prepare_aarch64_boot(&root, &kernel, &limine_dir);

    let serial_log = root.join("target/aarch64-smoke-serial.log");
    let _ = fs::remove_file(&serial_log);

    println!("Booting aarch64 kernel on QEMU virt (headless)...");
    let sock = root.join("target/aarch64-smoke.sock");
    let mut cmd = qemu_aarch64_base(&esp, &code, &vars);
    cmd.args(["-display", "none", "-monitor", "none"]);
    cmd.arg("-chardev")
        .arg(format!("socket,id=s0,path={},server=on,wait=off", sock.display()));
    cmd.args(["-serial", "chardev:s0"]);

    await_aarch64_banner(cmd, &sock, &serial_log, "ESP", HELP_DRIVE, None);
}

/// Host TCP port `arm64-shell-smoke`'s `tcpconnect` step dials, via slirp's gateway.
const SHELL_TCP_PORT: u16 = 14999;

/// Spawn a detached host thread that accepts one TCP connection from the guest, reads
/// what it sends, and writes a line back.
///
/// The guest reaches this through QEMU slirp's gateway address (10.0.2.2), which proxies
/// guest→host connections to the host's loopback. No `hostfwd` rule is needed, because
/// that only matters for the host→guest direction.
///
/// It exists because the plan's 8.7 acceptance asks for a completed TCP round trip and
/// there is no peer inside slirp that provides one: its DNS server at 10.0.2.3 speaks UDP
/// only and answers a SYN with a RST. Writing bytes back is the part that matters —
/// `cmd_tcpconnect` sends "hello\r\n" and prints a `received` line only if something
/// comes back, so the assertion covers handshake *and* data, not just a connect.
///
/// Best-effort and deliberately quiet: the guest's own serial output is what the smoke
/// asserts on, so a failure here surfaces as the `tcpconnect` step not producing its
/// marker rather than as a host-side error. Binds before QEMU starts so the listener is
/// already there when the guest dials.
fn spawn_shell_tcp_peer() -> Option<std::net::TcpListener> {
    use std::net::TcpListener;
    let listener = TcpListener::bind(("127.0.0.1", SHELL_TCP_PORT)).ok()?;
    let accept_on = listener.try_clone().ok()?;
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        // One connection is all the smoke makes; loop anyway so a retry is served.
        for stream in accept_on.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"themelios-shell-peer\r\n");
            let _ = stream.flush();
        }
    });
    Some(listener)
}

/// `cargo xtask arm64-shell-smoke` — the **Phase 8.6 and 8.7 acceptance test**: boot
/// aarch64 with the real SquashFS root, ext2 data volume **and a NIC** attached, then
/// drive the filesystem and network shell commands over the serial console and assert
/// their output. See [`SHELL_DRIVE`].
///
/// Still accepted as `arm64-fs-smoke`, the name it had when 8.6 added it, so the existing
/// CI step keeps working without a workflow edit. The old name is now too narrow: 8.7
/// added the NIC and the `ifconfig`/`ping`/`tcpconnect` steps rather than spending a fifth
/// aarch64 QEMU boot on them, and one machine with disks *and* a NIC is also the
/// configuration `cargo xtask run` actually gives you.
///
/// ## On the plan's acceptance wording
///
/// 8.7's plan asks that "an aarch64 guest answers a host `ping` and completes a TCP round
/// trip". The TCP half is here. The ping half is done in the outbound direction, because
/// **slirp does not route inbound ICMP to the guest** — user-mode networking has no route
/// from the host to 10.0.2.15 — so "the host pings the guest" is not available on either
/// architecture, and the amd64 path does not do it either. Asserting two echo replies from
/// the gateway exercises the same stack: ICMP out through the ring-3 net server, a reply
/// matched and counted. Inbound ping needs a TAP device, which belongs with the hardware
/// phase rather than here.
///
/// ## Why this exists as well as the suite
///
/// `cargo xtask test --arch arm64` covers the storage stack thoroughly — six tests
/// through the VFS and the ring-3 servers — but every one of them calls the servers from
/// *kernel* code inside the test harness. None of them goes through `fs::boot_storage`,
/// the mount registry, `resolve_mount`, the shell dispatcher, or the console. That is the
/// path an operator actually uses, and on this architecture it had a genuine hole: the
/// aarch64 boot path did not call `fs::boot_storage()` at all, so the six commands this
/// sub-phase un-gated would have printed "no filesystem mounted" on a machine whose suite
/// passed 35/35. Attaching the images to the `run` path was necessary and not sufficient.
///
/// It is a separate command rather than an extension of `arm64-smoke` because that smoke
/// boots a diskless machine deliberately — proving the kernel comes up with no storage at
/// all — and giving it disks would retire that coverage to gain this.
fn cmd_arm64_shell_smoke(_args: &[String]) {
    let root = workspace_root();

    // Stage the servers before building the kernel: it `include_bytes!`s them, and this is
    // the mistake `arm64-gate` shipped in 8.5d — a direct `cargo build` of the aarch64
    // kernel with no prior staging fails, and every *other* command staged them as a side
    // effect, so the one command that did not was the one CI ran.
    //
    // It matters twice over here, because this command's whole point is the filesystem
    // servers: `squashfs-server`, `overlay-server` and `ext2-server` are the blobs
    // `fs::boot_storage` spawns.
    println!("Building the userspace servers for aarch64 (the kernel embeds them)...");
    build_servers(&root, "aarch64-unknown-none-softfloat");

    println!("Building the aarch64 kernel for the filesystem smoke...");
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(kernel_remap_args("aarch64-unknown-none-softfloat"))
        .args([
            "build", "--package", "themelios", "--target", "aarch64-unknown-none-softfloat",
            BUILD_STD, BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to build the aarch64 kernel");
    if !status.success() {
        eprintln!("arm64 fs smoke FAILED: kernel did not build for aarch64.");
        process::exit(1);
    }

    let kernel = root.join("target/aarch64-unknown-none-softfloat/debug/themelios");
    let limine_dir = ensure_limine(&root);
    let (esp, code, vars) = prepare_aarch64_boot(&root, &kernel, &limine_dir);

    // **Regenerate the ext2 image, as the test path does** (8.9).
    //
    // This block previously argued the opposite, and the argument was sound when written:
    // nothing in `SHELL_DRIVE` mutates the image — the one write goes to `/ovl.txt`, which
    // lands in the overlay's RAM upper layer and evaporates with the machine — so the smoke
    // is idempotent *against itself* and rebuilding 16 MiB each run bought nothing.
    //
    // What that reasoning missed is that idempotency is not a property of one command.
    // `ensure_images` reuses whatever is on disk, so this smoke inherits the writes of
    // whatever ran last, and 8.9 gave the suite a test that collides head-on:
    // `test_linux_fs` stages `/hello.txt` with `THEMELIOS_FS_OK\n` on the ext2 volume,
    // which is the very file the `cat /data/hello.txt` step asserts holds
    // `Hello from ext2!`. Suite-then-smoke fails; smoke-then-suite passes. CI happens to
    // use the passing order, which is the worst case — the breakage is real, latent, and
    // would surface on a warm runner whose cached `target/` carries an image from the
    // previous run, exactly the way `LIMINE_BRANCH` read as a pin while being a comment.
    //
    // So the smoke now starts from a pristine volume. A test that asserts on an image's
    // original contents has to own the image's state, not hope nothing else wrote it.
    let _ = fs::remove_file(data_image_path(&root));

    let scratch = ensure_scratch_disk(&root);
    let (squashfs, ext2) = ensure_images(&root);

    let serial_log = root.join("target/aarch64-fs-smoke-serial.log");
    let _ = fs::remove_file(&serial_log);

    // Bind the host TCP peer before QEMU starts, so the listener is already accepting
    // when the guest's `tcpconnect` step dials it. Kept alive for the whole run by
    // holding the listener; dropping it would close the socket.
    let _tcp_peer = spawn_shell_tcp_peer();
    if _tcp_peer.is_none() {
        eprintln!(
            "warning: could not bind 127.0.0.1:{SHELL_TCP_PORT} for the tcpconnect step \
             — the TCP round trip will not be covered by this run."
        );
    }

    println!("Booting aarch64 with the SquashFS root, ext2 data volume and a NIC...");
    let sock = root.join("target/aarch64-fs-smoke.sock");
    let mut cmd = qemu_aarch64_base(&esp, &code, &vars);
    cmd.args(["-display", "none", "-monitor", "none"]);
    // Same three disks and same order as the test path. Each is identified by probing its
    // content for a signature rather than by position, so the order fixes slot addresses
    // only.
    cmd.args(virtio_disk_args_mmio(&scratch, "blkscratch", false));
    cmd.args(virtio_disk_args_mmio(&squashfs, "blkroot", true));
    cmd.args(virtio_disk_args_mmio(&ext2, "blkdata", false));
    // A NIC on user-mode networking, added in 8.7 so the `ifconfig`/`ping`/`tcpconnect`
    // steps have something to run on. slirp answers DHCP, ARP and ICMP for the gateway
    // (10.0.2.2) and runs a DNS server at 10.0.2.3, which is every peer `SHELL_DRIVE`
    // needs — so no `hostfwd` rule and no host-side thread, unlike the suite's
    // api-server test.
    cmd.args(virtio_net_args_mmio("net0", None));
    cmd.arg("-chardev")
        .arg(format!("socket,id=s0,path={},server=on,wait=off", sock.display()));
    cmd.args(["-serial", "chardev:s0"]);

    // The readiness gate: `print_mount_status` emits this only after the overlay →
    // SquashFS → block chain answers a `stat /version`, so it proves the mounts are not
    // merely registered but serving. 15 bytes is fixed by `build_rootfs_staging`.
    //
    // Deliberately a *storage* sentinel even though this smoke now also drives the
    // network: `boot_userspace` brings storage up first, so gating on the net would make
    // the filesystem steps wait for DHCP they do not need. The network steps come last in
    // `SHELL_DRIVE` and carry their own 30 s per-step retry instead.
    await_aarch64_banner(
        cmd,
        &sock,
        &serial_log,
        "SHELL",
        SHELL_DRIVE,
        // **The last line `boot_userspace` prints**, not the mount line it used to be.
        //
        // 8.7 added the NIC, and `boot_net` then spawns an 8 MiB ring-3 net server *while
        // the shell is already live* — so the old gate let commands be typed into a
        // half-booted machine. That is not what this test is for (an operator gets a
        // booted one), and it was not merely untidy: filesystem commands issued in that
        // window came back **wrong, intermittently and silently** — `cat /version`
        // printing nothing at all on one run, `stat /hello.txt` reporting 0 bytes instead
        // of 21 on another, with no error from either.
        //
        // That is a real defect and it is NOT fixed by this line; see the note in
        // `cmd_arm64_shell_smoke` for what is known about it. Gating here changes what
        // this test covers (a booted machine) rather than hiding the bug, and the fact
        // that every step passes once boot is complete is itself the evidence that the
        // corruption is confined to that window.
        //
        // **8.10 changed this from `boot_net`'s "net server spawned (DHCP)" to a sentinel
        // `boot_userspace` prints when it returns.** Keying on the last *step* meant the
        // gate moved whenever a sub-phase appended one: 8.10 added the api-server spawn
        // after `boot_net`, and the gate quietly went back to firing mid-spawn. It was
        // caught because `cat /docs/readme.txt` failed in a run that had passed minutes
        // before — the documented corruption, reproduced by a one-line reordering of the
        // boot path rather than by any change to the filesystem.
        Some("Userspace bring-up complete."),
    );
}

/// `cargo xtask arm64-iso-smoke` — build the **arm64 ISO** and boot *it* on QEMU
/// `virt`, asserting the kernel reaches its banner.
///
/// `arm64-smoke` boots from a directory-backed UEFI ESP, which proves the kernel
/// works but says nothing about the released image. This boots the actual
/// `themelios-arm64.iso` artifact, so the UEFI-only ISO layout — EFI El Torito with
/// `BOOTAA64.EFI` and no BIOS scaffolding — is verified rather than assumed.
fn cmd_arm64_iso_smoke(args: &[String]) {
    let root = workspace_root();

    // Build the kernel and wrap it in the real arm64 ISO.
    let mut iso_args: Vec<String> = args.to_vec();
    iso_args.push("--arch".to_string());
    iso_args.push("aarch64".to_string());
    cmd_build(&iso_args);

    let kernel = root.join("target/aarch64-unknown-none-softfloat/debug/themelios");
    let limine_dir = ensure_limine(&root);
    let iso = create_iso(&root, &kernel, &limine_dir, "aarch64-unknown-none-softfloat");

    let (code, vars) = match find_aavmf() {
        Some(pair) => pair,
        None => {
            eprintln!(
                "aarch64 UEFI firmware (AAVMF/edk2) not found. Install it — e.g.\n  \
                 Debian/Ubuntu: apt-get install qemu-efi-aarch64"
            );
            process::exit(1);
        }
    };
    // The VARS flash must be writable, so work on a copy rather than the system one.
    let vars_copy = root.join("target/aarch64-iso-vars.fd");
    fs::copy(&vars, &vars_copy).expect("copy AAVMF VARS flash");

    let serial_log = root.join("target/aarch64-iso-smoke-serial.log");
    let _ = fs::remove_file(&serial_log);

    println!("Booting the aarch64 ISO on QEMU virt, with a framebuffer (headless)...");
    let mut cmd = Command::new("qemu-system-aarch64");
    cmd.args(["-M", "virt,gic-version=2", "-cpu", "cortex-a72", "-m", "512M", "-no-reboot"]);
    // **A framebuffer, even though the console is serial.** Every other aarch64 QEMU
    // invocation in this file boots with no display device at all, so until this line the
    // project had never once run the configuration an ordinary user gets — a desktop VM
    // (UTM, virt-manager, plain QEMU with a window) always has one.
    //
    // That is not a cosmetic difference; it changes the state the *bootloader* hands over.
    // Limine probes each framebuffer with `AT S1E1W`, reads its memory attribute out of
    // `PAR_EL1`, and installs it as **MAIR_EL1 index 1**. Headless, MAIR arrives as
    // `0x00000000000000ff` and the first Device-nGnRnE (`0x00`) byte is at index 1. With a
    // framebuffer it arrives as `0x000000000000ffff` and Device moves to **index 2**.
    //
    // `paging::device_attr_index` searches for the attribute rather than assuming an
    // index, so it is already correct either way — but nothing proved that, because the
    // only value CI had ever seen was the headless one. Had the index been hard-coded to 1
    // (which the comment there records as the tempting shortcut), every desktop user would
    // have had the PL011 mapped **Normal write-back** instead of Device: speculative reads
    // of UART registers and coalesced writes, with no fault and no message.
    //
    // `ramfb` rather than `virtio-gpu-pci`: measured, only `ramfb` actually reaches Limine
    // as a framebuffer under this firmware — `virtio-gpu-pci` leaves MAIR at the headless
    // value, so it would have added a device and tested nothing.
    cmd.args(["-device", "ramfb"]);
    // Without this every virtio-mmio device is presented as legacy (v1) — see
    // `virtio_mmio_modern_args`.
    cmd.args(virtio_mmio_modern_args());
    cmd.arg("-drive")
        .arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()));
    cmd.arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars_copy.display()));
    // Attach the ISO as a read-only VirtIO disk. `virt` has no IDE/ATAPI, so
    // `-cdrom` is not the right shape here; UEFI boots the EFI System Partition
    // that xorriso's `-efi-boot-part` embedded in the image.
    cmd.arg("-drive")
        .arg(format!("file={},format=raw,if=virtio,readonly=on", iso.display()));
    let sock = root.join("target/aarch64-iso-smoke.sock");
    cmd.args(["-display", "none", "-monitor", "none"]);
    cmd.arg("-chardev")
        .arg(format!("socket,id=s0,path={},server=on,wait=off", sock.display()));
    cmd.args(["-serial", "chardev:s0"]);

    await_aarch64_banner(cmd, &sock, &serial_log, "ISO", HELP_DRIVE, None);
}

/// `cargo xtask arm64-gicv3-smoke` — boot the aarch64 ISO on a **GICv3** machine.
///
/// # Why this exists
///
/// Every other aarch64 invocation in this file pins `-M virt,gic-version=2`. QEMU's `virt`
/// otherwise defaults to the newest GIC the host and CPU allow, which is normally **v3** —
/// so the configuration this project had never once tested was the configuration an
/// ordinary user gets by typing `qemu-system-aarch64 -M virt`, or by opening the shipped
/// ISO in UTM.
///
/// It went unnoticed until someone did exactly that. The kernel wrote `GICC_PMR` at a fixed
/// physical address that does not exist under GICv3 and took a synchronous external abort;
/// under some firmware the failure surfaced as EDK2's own `Synchronous Exception at …`,
/// with nothing identifying ThemeliOS at all. CI was green throughout, and correctly so:
/// **a suite cannot fail on a configuration it never starts.**
///
/// `CLAUDE.md` had even recorded `-M sbsa-ref` as "the cheap genericity test" and nothing
/// was ever wired to it. This job is the cheap genericity test, wired up.
///
/// # What it asserts, and how that changes
///
/// Today: that the kernel **detects GICv3 and says so**, rather than data-aborting. The
/// sentinel is the halt line from `gic::unsupported_controller`, and the job also fails if
/// any abort or panic marker appears — the point is a diagnosis, not merely a stop.
///
/// When GICv3 support lands, this flips to asserting a normal boot banner. That is a
/// deliberate two-stage design: the failure mode is pinned *now*, so the day support
/// arrives the assertion changes in one place and cannot be quietly forgotten.
fn cmd_arm64_gicv3_smoke(_args: &[String]) {
    let root = workspace_root();

    let mut iso_args = Vec::new();
    iso_args.push("--arch".to_string());
    iso_args.push("aarch64".to_string());
    cmd_build(&iso_args);

    let kernel = root.join("target/aarch64-unknown-none-softfloat/debug/themelios");
    let limine_dir = ensure_limine(&root);
    let iso = create_iso(&root, &kernel, &limine_dir, "aarch64-unknown-none-softfloat");

    let (code, vars) = match find_aavmf() {
        Some(pair) => pair,
        None => {
            eprintln!(
                "aarch64 UEFI firmware (AAVMF/edk2) not found. Install it — e.g.\n  \
                 Debian/Ubuntu: apt-get install qemu-efi-aarch64"
            );
            process::exit(1);
        }
    };
    let vars_copy = root.join("target/aarch64-gicv3-vars.fd");
    fs::copy(&vars, &vars_copy).expect("copy AAVMF VARS flash");

    let serial_log = root.join("target/aarch64-gicv3-smoke-serial.log");
    let _ = fs::remove_file(&serial_log);

    println!("Booting the aarch64 ISO on QEMU virt with GICv3 (headless)...");
    let mut cmd = Command::new("qemu-system-aarch64");
    // **`gic-version=3`, spelled out.** Not simply omitting the option: the default is
    // "newest available", which is a moving target across QEMU versions and hosts. Naming
    // v3 is what makes a failure here mean "GICv3 broke" rather than "the default moved".
    cmd.args(["-M", "virt,gic-version=3", "-cpu", "cortex-a72", "-m", "512M", "-no-reboot"]);
    cmd.args(virtio_mmio_modern_args());
    cmd.arg("-drive")
        .arg(format!("if=pflash,format=raw,readonly=on,file={}", code.display()));
    cmd.arg("-drive")
        .arg(format!("if=pflash,format=raw,file={}", vars_copy.display()));
    cmd.arg("-drive")
        .arg(format!("file={},format=raw,if=virtio,readonly=on", iso.display()));
    cmd.args(["-display", "none", "-monitor", "none"]);
    cmd.arg("-serial")
        .arg(format!("file:{}", serial_log.display()));

    let mut child = cmd.spawn().expect("Failed to launch qemu-system-aarch64");

    // The kernel halts rather than exiting, so poll the serial capture for the verdict and
    // kill QEMU once it appears. 90s is generous: the detection happens in `gic::init`,
    // well inside the first second of kernel time, and the rest is firmware.
    const SENTINEL: &str = "[gic] halted: GICv3 unsupported";
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut seen = false;
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(&serial_log) {
            if s.contains(SENTINEL) {
                seen = true;
                break;
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();

    let serial = fs::read_to_string(&serial_log).unwrap_or_default();

    // A clean stop is only half of it. The whole reason this exists is that the machine
    // used to *abort*; if it still aborts, detecting is not what happened.
    if let Some(bad) = FATAL_SIGNATURES
        .iter()
        .find(|f| serial.contains(**f))
    {
        eprintln!("arm64 GICv3 smoke FAILED: kernel reported {bad:?} (see serial above).");
        eprintln!("{serial}");
        process::exit(1);
    }

    if !seen {
        eprintln!("arm64 GICv3 smoke FAILED: no GICv3 detection within 90s.");
        eprintln!(
            "Expected the kernel to recognise the GICv3 system-register interface and halt \n\
             with {SENTINEL:?}. Serial follows."
        );
        eprintln!("{serial}");
        process::exit(1);
    }

    println!(
        "arm64 GICv3 smoke passed: the kernel detected the GICv3 system-register interface \n\
         and halted with a diagnosis instead of taking a data abort on the absent GICC."
    );
}

/// Run `cmd` (a configured headless `qemu-system-aarch64`) and wait for the kernel's
/// boot banner to appear in `serial_log`, then terminate QEMU.
///
/// The 7.0b kernel idles after the banner (there is no self-shutdown until the
/// timer/exit mechanism lands), so we cannot wait for the process to exit: we poll
/// the captured serial for the marker and kill QEMU once we see it. Absence of the
/// marker within the window is a failure. `what` names the boot medium in the
/// pass/fail message so the two smokes are distinguishable in CI logs.
fn await_aarch64_banner(
    mut cmd: Command,
    sock: &Path,
    serial_log: &Path,
    what: &str,
    drive: &[(&str, &str)],
    ready: Option<&str>,
) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    let _ = fs::remove_file(sock);
    let mut child = cmd.spawn().expect("Failed to launch qemu-system-aarch64");

    // The success sentinel, which advances with each sub-phase to the *last* thing the
    // boot path proves — currently the shell's own banner, printed by the shell task
    // rather than by `shell::init`, so reaching it proves the task was actually
    // scheduled and not merely spawned.
    //
    // It is deliberately never left pointing at an earlier milestone. Every marker so
    // far (the 7.0b banner, the 7.1 paging sentinel, the 7.2 timer sentinel, the 7.3
    // scheduler sentinel) prints before the work the next sub-phase adds, so leaving it
    // behind would let that work break while the smoke saw its marker and stopped
    // looking. 7.4 nearly shipped having broken exactly that rule.
    const MARKER: &str = "ThemeliOS debug shell";

    // Failure signatures, checked before the marker on every poll. Shared with
    // `cmd_test_aarch64` — see `FATAL_SIGNATURES`.
    const FAILURES: &[&str] = FATAL_SIGNATURES;

    // Connect to QEMU's serial socket. It is created with `server=on,wait=off`, so the
    // listener may not exist for a moment after spawn.
    let mut stream = None;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(100));
        if let Ok(s) = UnixStream::connect(sock) {
            stream = Some(s);
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
    }
    let Some(stream) = stream else {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("arm64 {what} smoke FAILED: QEMU never opened its serial socket.");
        process::exit(1);
    };

    // Drain the socket on a background thread. A reader thread rather than polling a
    // file because the socket is bidirectional — being able to type back is the point.
    // Accumulate *bytes*, decode once at the end. Decoding each 4 KiB read separately
    // destroys any multi-byte sequence that straddles a read boundary — the kernel's
    // help text is full of em-dashes, and an earlier version of this turned them into
    // replacement characters in the log it printed.
    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let captured = Arc::clone(&captured);
        let mut rx = stream.try_clone().expect("clone serial socket");
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = rx.read(&mut buf) {
                if n == 0 {
                    break;
                }
                captured.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        })
    };

    // Matching is done on a lossy view; every marker and failure signature is ASCII, so
    // this cannot change a verdict, and it keeps the byte log faithful for humans.
    let seen = |needle: &str| {
        String::from_utf8_lossy(&captured.lock().unwrap()).contains(needle)
    };
    let hit_failure = || {
        let bytes = captured.lock().unwrap();
        let s = String::from_utf8_lossy(&bytes);
        FAILURES.iter().find(|f| s.contains(**f)).map(|f| (*f).to_string())
    };

    // Kept so the write half can be dropped before draining the reader.
    let stream_tx = stream.try_clone().expect("clone serial socket");

    let mut found = false;
    let mut failure: Option<String> = None;
    let mut qemu_exited = false;
    // ~40 s budget. CI runners are slower than a dev box, and the boot runs four
    // self-tests before the shell starts.
    for _ in 0..80 {
        thread::sleep(Duration::from_millis(500));
        if let Some(f) = hit_failure() {
            failure = Some(f);
            break;
        }
        if seen(MARKER) {
            found = true;
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            // QEMU exited on its own — the kernel should be idling at a shell prompt,
            // so this is a death, not a completion. Recorded so the message below can
            // say which, the way `cmd_test_aarch64` already does.
            qemu_exited = true;
            break;
        }
    }

    // If the shell came up, type at it. This is what exercises the receive path — the
    // PL011 RX interrupt, the GIC SPI route, the ring buffer, the wake, and the line
    // editor — none of which booting alone touches.
    //
    // It is here because that gap let two real defects ship: a handler that buffered
    // bytes without ever waking the shell, and an acknowledge ordering that could wedge
    // the console permanently. Both were found by hand; neither survives this.
    // Each step is typed only once its predecessor's expected output has appeared, so a
    // later command cannot be credited with an earlier one's output and the sequence
    // cannot race ahead of a shell that is still working. `unanswered` records the first
    // step that never produced its marker.
    //
    // Before typing, wait for anything the commands depend on that boots *after* the
    // banner. On aarch64 `fs::boot_storage` runs after `shell::init` — the shell task has
    // to exist for the console to be live while it blocks on IPC with the servers it
    // spawns — so the prompt appears before the mounts do. Without this gate the first
    // `ls /` would be typed into a shell with no root mount, print "no filesystem
    // mounted", and then the step would wait out its full budget for output that had
    // already been missed: a timeout reported against `ls` for a race in the harness.
    let mut not_ready = false;
    let mut ready_quiet_for = Duration::from_secs(0);
    let mut ready_waited = Duration::from_secs(0);
    if found && failure.is_none() {
        if let Some(sentinel) = ready {
            // **Progress-bounded, not a fixed deadline, and the history is the argument.**
            //
            // This gate waits for the whole userspace bring-up, whose cost is dominated by
            // mapping an 8 MiB ring-3 net server a page at a time with TLB maintenance.
            // That is memory-bound emulation, so it varies far more between hosts than the
            // rest of the suite does: 40 s was too short, then 90 s passed locally and
            // still expired on a CI runner. Guessing a third number would be the same
            // mistake again — and a gate that is merely *too short* fails a healthy build,
            // which is the expensive direction.
            //
            // So: keep waiting as long as the guest is still emitting, and give up only
            // once it has gone quiet without the sentinel. A booting kernel prints
            // steadily, so silence is the signal that it has stopped making progress
            // rather than that it is slow. The absolute cap exists purely so a wedged
            // guest cannot hold the job open forever.
            // 120 s of silence, which is generous on purpose and needs to be. The
            // expensive step here — mapping the net server — emits **nothing while it
            // runs**: locally there is a ~20 s gap between `Created process PID(5)` and
            // the task actually spawning. So "still emitting" is not available as a
            // progress signal *inside* that operation, and the threshold has to clear the
            // whole of it on the slowest host rather than on this one. A CI runner took
            // over 90 s where this container took ~20 s, which is the measurement that
            // sets the margin.
            //
            // Erring long is the cheap direction: a threshold that is too short fails a
            // healthy build, while one that is too long only wastes time on a build that
            // is already broken.
            const QUIET_GIVE_UP: Duration = Duration::from_secs(120);
            const ABSOLUTE_CAP: Duration = Duration::from_secs(300);

            let mut got = false;
            let gate_start = Instant::now();
            let mut last_len = 0usize;
            let mut last_growth = Instant::now();
            while gate_start.elapsed() < ABSOLUTE_CAP {
                thread::sleep(Duration::from_millis(500));
                if seen(sentinel) {
                    got = true;
                    break;
                }
                if let Some(f) = hit_failure() {
                    failure = Some(f);
                    break;
                }
                let len = captured.lock().unwrap().len();
                if len > last_len {
                    last_len = len;
                    last_growth = Instant::now();
                }
                if last_growth.elapsed() >= QUIET_GIVE_UP {
                    break;
                }
            }
            if !got {
                not_ready = true;
                ready_quiet_for = last_growth.elapsed();
                ready_waited = gate_start.elapsed();
            }
        }
    }

    let mut unanswered: Option<(&str, &str)> = None;
    if found && failure.is_none() && !not_ready {
        let mut tx = stream;
        for &(line, want) in drive {
            let _ = tx.write_all(line.as_bytes());
            let _ = tx.write_all(b"\r");
            let _ = tx.flush();
            let mut ok = false;
            // 30 s per step (120 x 250 ms), raised from 10 s when the network steps
            // arrived in 8.7: a DHCP lease has to be obtained through a ring-3 stack that
            // is itself still starting, and under TCG on aarch64 that does not fit in ten
            // seconds. The budget only costs time when a step is actually failing.
            for _ in 0..120 {
                thread::sleep(Duration::from_millis(250));
                // Match a string unique to the command's *output*, never one that also
                // occurs in the echoed input — the shell echoes what is typed, so a
                // marker that appears in both would pass against an echo alone and prove
                // only that the line arrived, not that it was dispatched.
                if seen(want) {
                    ok = true;
                    break;
                }
                if let Some(f) = hit_failure() {
                    failure = Some(f);
                    break;
                }
            }
            if !ok {
                unanswered = Some((line, want));
                break;
            }
        }
    }

    // Close the write half, then let the reader drain what QEMU already sent before
    // killing it. Snapshotting straight after `kill()` loses whatever was still sitting
    // in the socket buffer — worst precisely when it matters, since a panic emitted
    // just before the deadline is the tail of the log.
    drop(stream_tx);
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();

    let serial = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
    // Keep writing the log file: CI and humans both go looking for it.
    let _ = fs::write(serial_log, &serial);
    println!("--- aarch64 serial output ({what}) ---\n{serial}\n-----------------------------");

    // Re-check the failure signatures against the *complete* log. The polling above
    // only sampled every 500 ms and stopped at the deadline, so a panic landing in the
    // final interval — or in the bytes drained after the kill — would otherwise be
    // reported as "sentinel not seen", while the panic sits in the log just printed.
    let failure = failure.or_else(|| {
        FAILURES.iter().find(|f| serial.contains(**f)).map(|f| (*f).to_string())
    });

    if let Some(f) = failure {
        eprintln!("arm64 {what} smoke FAILED: kernel reported '{f}' (see serial above).");
        process::exit(1);
    }
    // The platform description is what every driver now takes its device bases and
    // interrupt numbers from, so a wrong provider is a wrong machine. `platform.rs` calls
    // this "the line that makes a wrong provider obvious" — which is only true if
    // something looks at it.
    const PLATFORM_LINE: &str = "[platform] QEMU virt (aarch64, GICv2)";
    if !serial.contains(PLATFORM_LINE) {
        eprintln!(
            "arm64 {what} smoke FAILED: expected '{PLATFORM_LINE}' in the boot log — the \
             platform provider is wrong or missing."
        );
        process::exit(1);
    }

    if !found {
        if qemu_exited {
            eprintln!(
                "arm64 {what} smoke FAILED: QEMU exited before the shell came up, with \
                 no failure signature in the log — the kernel died early."
            );
        } else {
            eprintln!(
                "arm64 {what} smoke FAILED: sentinel '{MARKER}' not seen within the \
                 window, and QEMU was still running — the kernel hung."
            );
        }
        process::exit(1);
    }
    if not_ready {
        let sentinel = ready.unwrap_or("");
        eprintln!(
            "arm64 {what} smoke FAILED: the shell came up but the readiness sentinel \
             {sentinel:?} never appeared. Waited {:.0}s, and the guest last emitted \
             anything {:.0}s ago — so it had stopped making progress, not merely been \
             slow. Userspace bring-up did not finish: check `boot_userspace` and the \
             ring-3 servers it spawns (storage, then the net server). The last line of \
             the log above is where it stopped.",
            ready_waited.as_secs_f32(),
            ready_quiet_for.as_secs_f32()
        );
        process::exit(1);
    }
    if let Some((line, want)) = unanswered {
        // Which step failed changes the diagnosis entirely, so name it. A failure on the
        // *first* step means serial input is not reaching the shell at all; a failure on
        // a later one means input works and that particular command did not produce its
        // output, which is a kernel bug in the subsystem behind it rather than a console
        // problem.
        let first = drive.first().map(|(l, _)| *l == line).unwrap_or(false);
        if first {
            eprintln!(
                "arm64 {what} smoke FAILED: the shell started but did not answer the \
                 first typed command ('{line}', expecting {want:?}) — serial input is not \
                 reaching it (check the PL011 receive interrupt, the GIC SPI route, and \
                 that the handler wakes the shell task)."
            );
        } else {
            eprintln!(
                "arm64 {what} smoke FAILED: the shell answered earlier commands but \
                 '{line}' never produced {want:?} — serial input works, so this is the \
                 subsystem behind that command, not the console."
            );
        }
        process::exit(1);
    }
    println!(
        "arm64 {what} smoke passed: booted, switched to kernel page tables, passed the \
         paging, exception, timer and scheduler self-tests, started the shell, and \
         answered {} typed command(s) on QEMU virt ({}).",
        drive.len(),
        drive.iter().map(|(l, _)| *l).collect::<Vec<_>>().join("; "),
    );
}

/// Locate the aarch64 UEFI firmware pair (CODE, VARS) across common distro/macOS
/// paths. Returns `None` if not found (resolved at runtime like the `mkfs.ext2`
/// lookup, rather than hardcoded).
fn find_aavmf() -> Option<(PathBuf, PathBuf)> {
    let pairs = [
        ("/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"),
        ("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "/usr/share/qemu-efi-aarch64/QEMU_VARS.fd"),
        ("/usr/share/edk2/aarch64/QEMU_EFI.fd", "/usr/share/edk2/aarch64/QEMU_VARS.fd"),
        ("/opt/homebrew/share/qemu/edk2-aarch64-code.fd", "/opt/homebrew/share/qemu/edk2-arm-vars.fd"),
        ("/usr/local/share/qemu/edk2-aarch64-code.fd", "/usr/local/share/qemu/edk2-arm-vars.fd"),
    ];
    for (code, vars) in pairs {
        if Path::new(code).exists() && Path::new(vars).exists() {
            return Some((PathBuf::from(code), PathBuf::from(vars)));
        }
    }
    None
}

/// Create a bootable ISO image containing the kernel and Limine bootloader.
///
/// The layout differs by architecture, because the firmware does:
///
/// - **amd64** — a hybrid BIOS + UEFI image. A BIOS El Torito boot sector
///   (`limine-bios-cd.bin`) plus `limine-bios.sys` and a `limine bios-install` pass, *and*
///   a UEFI El Torito image (`limine-uefi-cd.bin`) carrying `BOOTX64.EFI`. The same ISO
///   boots on legacy BIOS and on UEFI.
/// - **arm64** — UEFI only, carrying `BOOTAA64.EFI`. QEMU `virt` and arm64 platforms
///   generally have no BIOS, so there is no BIOS scaffolding to add.
///
/// Directory structure inside the ISO (amd64; arm64 omits the three BIOS entries and
/// swaps `BOOTX64.EFI` for `BOOTAA64.EFI`):
/// ```text
/// /boot/limine/limine-bios.sys    — Limine BIOS second-stage loader
/// /boot/limine/limine-bios-cd.bin — BIOS El Torito boot image
/// /boot/limine/limine-uefi-cd.bin — UEFI El Torito boot image
/// /boot/limine/limine.conf        — Bootloader configuration
/// /boot/themelios                 — The kernel ELF binary
/// /EFI/BOOT/BOOTX64.EFI           — UEFI fallback bootloader
/// ```
fn create_iso(root: &Path, kernel_path: &Path, limine_dir: &Path, target: &str) -> PathBuf {
    // aarch64 `virt` (and arm64 platforms generally) are UEFI-only: there is no BIOS,
    // so no BIOS El Torito image, no `limine-bios.sys`, and no `bios-install` pass.
    // The arm64 ISO is therefore a pure EFI El Torito image carrying BOOTAA64.EFI.
    let arm64 = target == "aarch64-unknown-none-softfloat";
    let arch_tag = if arm64 { "arm64" } else { "amd64" };

    // Separate staging dirs and outputs so building one arch never clobbers the
    // other — the release job builds both from the same checkout.
    let iso_root = root.join(format!("target/iso_root_{arch_tag}"));
    let iso_path = root.join(format!("target/themelios-{arch_tag}.iso"));

    println!("Creating bootable {arch_tag} ISO...");

    // Clean and create the ISO directory structure
    let _ = fs::remove_dir_all(&iso_root);
    fs::create_dir_all(iso_root.join("boot/limine"))
        .expect("Failed to create ISO directory structure");
    fs::create_dir_all(iso_root.join("EFI/BOOT"))
        .expect("Failed to create EFI directory");

    // Copy the kernel binary
    fs::copy(kernel_path, iso_root.join("boot/themelios"))
        .expect("Failed to copy kernel to ISO root");

    // Copy Limine bootloader files
    let limine_files: &[(&str, &str)] = if arm64 {
        &[
            ("limine-uefi-cd.bin", "boot/limine/limine-uefi-cd.bin"),
            ("BOOTAA64.EFI", "EFI/BOOT/BOOTAA64.EFI"),
        ]
    } else {
        &[
            ("limine-bios.sys", "boot/limine/limine-bios.sys"),
            ("limine-bios-cd.bin", "boot/limine/limine-bios-cd.bin"),
            ("limine-uefi-cd.bin", "boot/limine/limine-uefi-cd.bin"),
            ("BOOTX64.EFI", "EFI/BOOT/BOOTX64.EFI"),
        ]
    };

    for (src_name, dst_path) in limine_files {
        let src = limine_dir.join(src_name);
        if !src.exists() {
            eprintln!("Missing Limine file: {}", src.display());
            eprintln!("Try deleting target/limine/ and running again.");
            process::exit(1);
        }
        fs::copy(&src, iso_root.join(dst_path))
            .unwrap_or_else(|e| panic!("Failed to copy {src_name}: {e}"));
    }

    // Copy the Limine boot configuration
    let limine_conf = root.join("limine.conf");
    if !limine_conf.exists() {
        eprintln!("Missing limine.conf in project root!");
        process::exit(1);
    }
    fs::copy(&limine_conf, iso_root.join("boot/limine/limine.conf"))
        .expect("Failed to copy limine.conf");

    // Create the ISO image using xorriso.
    //
    // xorriso -as mkisofs: run xorriso in mkisofs compatibility mode
    // -b: BIOS El Torito boot image (relative to ISO root)
    // -no-emul-boot: boot image is not a floppy emulation
    // -boot-load-size 4: load 4 sectors of the boot image
    // -boot-info-table: patch the boot image with ISO info
    // --efi-boot: UEFI El Torito boot image
    // -efi-boot-part: create an EFI partition in the ISO
    // --efi-boot-image: the EFI boot image is also accessible as a file
    // --protective-msdos-label: add a protective MBR for hybrid boot
    let mut cmd = Command::new("xorriso");
    cmd.args(["-as", "mkisofs"]);
    if !arm64 {
        // BIOS El Torito image — x86 only.
        cmd.args([
            "-b", "boot/limine/limine-bios-cd.bin",
            "-no-emul-boot",
            "-boot-load-size", "4",
            "-boot-info-table",
        ]);
    }
    cmd.args([
        "--efi-boot", "boot/limine/limine-uefi-cd.bin",
        "-efi-boot-part",
        "--efi-boot-image",
        "--protective-msdos-label",
    ]);
    let status = cmd
        .arg(iso_root.to_str().unwrap())
        .arg("-o")
        .arg(iso_path.to_str().unwrap())
        .status()
        .expect("Failed to run xorriso. Install with: brew install xorriso");

    if !status.success() {
        eprintln!("ISO creation failed!");
        process::exit(1);
    }

    if !arm64 {
        // Install Limine's BIOS boot sectors onto the ISO.
        // This patches the ISO's MBR so that BIOS firmware can boot from it
        // without relying on El Torito (which some BIOSes don't support for
        // hard drive-style boot). Meaningless on arm64, which has no BIOS.
        let limine_cli = limine_dir.join("limine");
        let status = Command::new(limine_cli.to_str().unwrap())
            .args(["bios-install"])
            .arg(iso_path.to_str().unwrap())
            .status()
            .expect("Failed to run limine bios-install");

        if !status.success() {
            eprintln!("Warning: BIOS boot sector installation failed.");
            eprintln!("UEFI boot will still work.");
        }
    }

    println!("ISO created: {}", iso_path.display());
    iso_path
}

// ============================================================================
// Commands
// ============================================================================

/// Build the kernel for the specified target architecture.
fn cmd_build(args: &[String]) {
    let opts = parse_options(args);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();

    println!("Building ThemeliOS kernel for {target}...");

    // Build the userspace servers first — the kernel embeds their flat binaries
    // via include_bytes!, so they must exist before the kernel compiles.
    //
    // Both architectures now. `cmd_build` called this unconditionally before 8.5a, which
    // was wrong for a different reason than it looks: the pre-8.5a `build_servers`
    // hard-coded the x86 target, so `--arch arm64` built *x86* servers and left them in a
    // staging directory the arm64 kernel would then have embedded. 8.5a partitioned the
    // directory and gated the call; 8.5c made the gate true for aarch64 as well.
    //
    // There is deliberately no `else` branch. `resolve_target` yields exactly two targets
    // and both build servers, so any "skipping servers" message would be unreachable text —
    // and an unreachable branch explaining a deferral that has already happened is the
    // inert-mechanism pattern pointed backwards. A third architecture will announce itself
    // through `server_target`'s panic, which names the unknown target.
    build_servers(&root, target);

    // Clean the kernel crate's cached artifacts before building. This forces
    // a full recompile every time, which ensures build.rs re-runs and generates
    // a fresh ULID. Without this, cargo's caching would skip recompilation
    // (and ULID regeneration) when no source files have changed.
    let _ = Command::new("cargo")
        .current_dir(&root)
        .args(["clean", "--package", "themelios", "--target", target])
        .status();

    // Build the kernel crate with the bare-metal target.
    // -Zbuild-std=core: build the core library from source for our target,
    //   since bare-metal targets don't have a pre-built standard library.
    // -Zbuild-std-features=compiler-builtins-mem: include memory intrinsics
    //   (memcpy, memset, etc.) that the compiler may generate calls to.
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(kernel_remap_args(target))
        .args([
            "build",
            "--package", "themelios",
            "--target", target,
            BUILD_STD,
            BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to execute cargo build");

    if !status.success() {
        eprintln!("Build failed!");
        process::exit(1);
    }

    println!("Build complete: target/{target}/debug/themelios");
}

/// Build the kernel and create a bootable ISO (without launching QEMU).
///
/// This is useful when you want to run QEMU manually, e.g. with a display
/// window:
///
/// ```sh
/// cargo xtask iso                  # target/themelios-amd64.iso
/// cargo xtask iso --arch aarch64   # target/themelios-arm64.iso
/// qemu-system-x86_64 -M q35 -cdrom target/themelios-amd64.iso -serial stdio -no-reboot
/// ```
///
/// The two images differ in more than the kernel inside them: amd64 is a hybrid
/// BIOS+UEFI ISO, arm64 is UEFI-only (see [`create_iso`]).
fn cmd_iso(args: &[String]) {
    let opts = parse_options(args);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();

    cmd_build(args);

    let kernel_binary = root.join(format!("target/{target}/debug/themelios"));
    let limine_dir = ensure_limine(&root);
    let iso_path = create_iso(&root, &kernel_binary, &limine_dir, target);

    println!();
    if target == "aarch64-unknown-none-softfloat" {
        println!("To boot headless:  cargo xtask run --arch aarch64");
        println!("To smoke the ISO:  cargo xtask arm64-iso-smoke");
    } else {
        println!("To boot headless:  cargo xtask run");
        println!(
            "To boot with GUI:  qemu-system-x86_64 -M q35 -cdrom {} -serial stdio -no-reboot",
            iso_path.display()
        );
    }
}

/// Build the kernel, create a bootable ISO, and launch it in QEMU.
fn cmd_run(args: &[String]) {
    let opts = parse_options(args);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();

    // Step 1: Build the kernel
    cmd_build(args);

    let kernel_binary = root.join(format!("target/{target}/debug/themelios"));

    // Step 2: Download Limine if needed. Both architectures boot via Limine; aarch64
    // is UEFI-only (no BIOS), so it takes a separate ESP path.
    let limine_dir = ensure_limine(&root);

    if matches!(opts.arch.as_str(), "aarch64" | "arm64") {
        run_aarch64(&root, &kernel_binary, &limine_dir, opts.display);
        return;
    }

    let iso_path = create_iso(&root, &kernel_binary, &limine_dir, target);

    // Step 3: Launch QEMU
    let qemu = qemu_binary(&opts.arch);
    let mode = if opts.display { "with display" } else { "headless" };
    println!("Launching QEMU ({}, {mode})...", opts.arch);
    println!("Press Ctrl+A, X to exit QEMU.\n");

    let status = match opts.arch.as_str() {
        "x86_64" | "amd64" | "x86-64" => {
            // Boot the ISO in QEMU with BIOS firmware (the default).
            // -M q35: use the Q35 chipset (more modern than the default i440fx)
            // -cdrom: attach the ISO as a CD-ROM drive
            // -serial stdio: route the virtual COM1 port to our terminal
            // -no-reboot: turn a guest reset request into a shutdown rather than a
            //   restart, so a triple-faulting kernel stops once instead of looping.
            //
            // -no-shutdown is deliberately NOT passed. It used to be, to "keep QEMU alive
            //   after guest shutdown" -- which made sense when a guest halt only ever
            //   meant a crash worth inspecting. Now that the shell has a `shutdown`
            //   command it means the opposite: QEMU pauses instead of exiting, the
            //   terminal never comes back, and the command someone typed in order to
            //   leave appears to do nothing. Dropping it also makes amd64 behave like
            //   aarch64, which never passed it.
            let mut cmd = Command::new(qemu);
            cmd.current_dir(&root)
                .args([
                    "-M", "q35",
                    "-m", "256M",
                    "-cdrom", iso_path.to_str().unwrap(),
                    "-serial", "stdio",
                    "-no-reboot",
                ]);

            // Attach VirtIO block disks. Order fixes PCI slot assignment:
            // scratch first (writable, lowest slot — used by block R/W tests),
            // then the read-only SquashFS root, then the ext2 data volume.
            let scratch = ensure_scratch_disk(&root);
            cmd.args(virtio_disk_args(&scratch, "blkscratch", false));
            let (squashfs, ext2) = ensure_images(&root);
            cmd.args(virtio_disk_args(&squashfs, "blkroot", true));
            cmd.args(virtio_disk_args(&ext2, "blkdata", false));

            // Attach a VirtIO NIC on user-mode networking (Phase 4).
            cmd.args(virtio_net_args("net0"));

            // In headless mode, suppress the QEMU graphical window.
            // With --display, let QEMU use its default backend (Cocoa/GTK/SDL).
            if !opts.display {
                cmd.args(["-display", "none"]);
            }

            cmd.status()
        }
        // aarch64 is handled earlier (UEFI path) and returns before this match.
        "aarch64" | "arm64" => unreachable!("aarch64 handled by run_aarch64"),
        _ => unreachable!(),
    };

    match status {
        Ok(s) if s.success() => println!("\nQEMU exited cleanly."),
        Ok(s) => {
            eprintln!("\nQEMU exited with status: {s}");
            process::exit(1);
        }
        Err(e) => {
            eprintln!("Failed to launch {qemu}: {e}");
            eprintln!("Is QEMU installed? See docs/src/dev-setup.md for instructions.");
            process::exit(1);
        }
    }
}

/// Build the kernel with test feature, boot in QEMU, and decide the run.
///
/// Builds the kernel with `--features test`, which makes `kmain` run the
/// test harness instead of the interactive shell. QEMU is launched with
/// the `isa-debug-exit` device so the kernel can signal pass/fail:
///
/// - QEMU exit code `3` (kernel wrote `0x01`) → all tests passed
/// - QEMU exit code `1` (kernel wrote `0x00`) → some test failed
/// - Timeout (see `timeout_secs` below) → kernel hung or panicked
///
/// **That exit code is step (3) of the verdict, not the whole of it (Phase 9.1).** The
/// serial log is captured to `target/amd64-test-serial.log` and printed, and a run passes
/// only if it also clears steps (1) and (2) in [`check_suite_serial`]: no fatal signature,
/// and a results line that adds up. The doc line this replaces said "serial output is
/// captured and printed on failure or timeout"; it was not — it went to the terminal and
/// the harness never read it.
fn cmd_test(args: &[String]) {
    let opts = parse_options(args);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();

    // Build the userspace servers first (the kernel embeds their binaries).
    //
    // **This must stay above the aarch64 dispatch below.**
    //
    // Before 8.5a the `build_servers` call sat *after* it, so `cmd_test --arch aarch64`
    // returned first and staged nothing. That was harmless only while `embedded.rs` was
    // x86-gated. It stops being harmless in 8.5d, when an aarch64 test kernel will
    // `include_bytes!` whatever `target/servers/arm64/` happens to hold — the exact
    // stale-blob failure 8.5a exists to prevent, on the one command CI runs. Hoisting it
    // made the gate live on both paths; 8.5c made it build on both.
    build_servers(&root, target);

    // aarch64 runs the same suite but cannot report its verdict the same way: the
    // `virt` machine has no `isa-debug-exit`, so the result comes off the serial
    // console. Different enough in its mechanics to warrant its own function.
    if target == "aarch64-unknown-none-softfloat" {
        cmd_test_aarch64(&root, target);
        return;
    }

    println!("Building ThemeliOS kernel (test mode) for {target}...");

    // Clean cached artifacts to ensure build.rs re-runs (fresh ULID).
    let _ = Command::new("cargo")
        .current_dir(&root)
        .args(["clean", "--package", "themelios", "--target", target])
        .status();

    // Build the kernel with the test feature enabled.
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(kernel_remap_args(target))
        .args([
            "build",
            "--package", "themelios",
            "--target", target,
            "--features", "test",
            BUILD_STD,
            BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to execute cargo build");

    if !status.success() {
        eprintln!("Test build failed!");
        process::exit(1);
    }

    let kernel_binary = root.join(format!("target/{target}/debug/themelios"));

    // Create bootable ISO
    let limine_dir = ensure_limine(&root);
    let iso_path = create_iso(&root, &kernel_binary, &limine_dir, target);

    // Launch QEMU with isa-debug-exit device and a timeout.
    let qemu = qemu_binary(&opts.arch);
    println!("Running tests in QEMU...\n");

    // The suite boots several userspace filesystem and network servers, each doing
    // IPC + block I/O, and a healthy run is now tens of seconds — not the "~few
    // seconds" this budget was originally sized against. At 90s a slow or loaded CI
    // runner could exhaust the budget mid-suite and report a *timeout* for what was
    // only slowness, which is indistinguishable from a real kernel hang (this
    // happened on the Phase 7.0b PR). 180s keeps a genuine hang bounded while leaving
    // headroom as the suite grows. Note the workflow's `timeout-minutes` must stay
    // comfortably above this plus a full from-scratch build, or GitHub kills the job
    // first — which is a worse diagnostic than the harness's own timeout.
    let timeout_secs = 180;

    let mut cmd = Command::new(qemu);
    cmd.current_dir(&root)
        .args([
            "-M", "q35",
            "-m", "256M",
            "-cdrom", iso_path.to_str().unwrap(),
            "-display", "none",
            "-no-reboot",
            // isa-debug-exit: writing to port 0xf4 causes QEMU to exit
            // with code (value << 1) | 1
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]);

    // Regenerate the ext2 data image fresh for every test run: the ext2 write
    // tests mutate it, so a stale image from a previous run would make them
    // non-deterministic. (The SquashFS root is read-only and is left cached.)
    let _ = fs::remove_file(data_image_path(&root));

    // Attach VirtIO block disks (same order as `run`): scratch (writable),
    // SquashFS root (read-only), ext2 data volume. The kernel identifies each
    // by probing its on-disk magic, so order only fixes slot assignment.
    let scratch = ensure_scratch_disk(&root);
    cmd.args(virtio_disk_args(&scratch, "blkscratch", false));
    let (squashfs, ext2) = ensure_images(&root);
    cmd.args(virtio_disk_args(&squashfs, "blkroot", true));
    cmd.args(virtio_disk_args(&ext2, "blkdata", false));

    // Attach a VirtIO NIC on user-mode networking (Phase 4) so net tests have a
    // device to bind. slirp answers ARP for the gateway (10.0.2.2). A `hostfwd`
    // rule maps host 127.0.0.1:TCP_TEST_HOST_PORT → guest :TCP_TEST_GUEST_PORT so
    // the host-side peer below can reach `test_tcp_server`'s listener.
    let hostfwd = format!(
        "hostfwd=tcp:127.0.0.1:{}-:{TCP_TEST_GUEST_PORT}", tcp_test_host_port()
    );
    cmd.args(virtio_net_args_fwd("net0", Some(&hostfwd)));

    // Host-side TCP peer for `test_tcp_server`: repeatedly connect to the guest's
    // listener (via the hostfwd above), send a known payload, and read the echo.
    // The guest asserts it received the payload; this thread just drives the
    // connection. It retries until the guest is listening, then stops.
    spawn_tcp_test_peer(timeout_secs);

    // **Serial goes to a file the harness reads, not to the terminal (Phase 9.1).**
    //
    // This was `-serial stdio` with QEMU's stdout inherited, so the serial stream went
    // straight to the terminal and the harness never held a byte of it. Its whole verdict
    // was QEMU's exit code — 3, 1, or a timeout — which cannot tell "a test failed" from
    // "the kernel died mid-suite" (both 1), reports a panic as "may be hung" after 180 s,
    // and cannot see a boot self-test's FAIL line at all. The aarch64 path has captured
    // to a file since 7.4 for the same reason; this is that, so both paths can share one
    // verdict chain (`check_suite_serial`).
    let serial_log = root.join("target/amd64-test-serial.log");
    let _ = fs::remove_file(&serial_log);
    cmd.arg("-serial").arg(format!("file:{}", serial_log.display()));
    println!("Serial output: {} (tail -f it to follow the run)\n", serial_log.display());

    let child = cmd
        .stdout(process::Stdio::inherit())
        .stderr(process::Stdio::inherit())
        .spawn();

    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to launch {qemu}: {e}");
            eprintln!("Is QEMU installed? See docs/src/dev-setup.md for instructions.");
            process::exit(1);
        }
    };

    // Wait for QEMU with a timeout.
    //
    // Also stop early on a fatal signature. amd64's fatal paths (`FATAL — halting CPU`,
    // the panic handler) halt the CPU with interrupts masked rather than exiting QEMU, so
    // without this a panic costs the full 180 s budget before the harness says anything.
    // The verdict does not depend on stopping early — the same signature fails the run in
    // step (1) either way — only the wait does. A short grace period lets the rest of the
    // diagnostic (the panic message, `CR2`, the PF flags) reach the file first.
    let start = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);
    let mut fatal_seen_at: Option<Instant> = None;
    let exit_code: Option<i32> = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status.code().unwrap_or(-1)),
            Ok(None) => {
                if fatal_seen_at.is_none() {
                    let so_far = fs::read_to_string(&serial_log).unwrap_or_default();
                    if FATAL_SIGNATURES.iter().any(|sig| so_far.contains(sig)) {
                        fatal_seen_at = Some(Instant::now());
                    }
                }
                let grace_over = fatal_seen_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(2));
                if grace_over || start.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("Error waiting for QEMU: {e}");
                process::exit(1);
            }
        }
    };

    let serial = fs::read_to_string(&serial_log).unwrap_or_default();
    println!("--- amd64 serial output ---\n{serial}\n---------------------------");

    // Steps (1) and (2) of the verdict chain, shared with aarch64.
    let spec = suite_spec_or_exit(&root);
    let results = match check_suite_serial(&serial, &spec) {
        Ok(r) => r,
        Err(SuiteSerialError::NoResults) => {
            // The suite did not reach its end. Say what QEMU did, which is the one thing
            // only this path knows.
            match exit_code {
                None => eprintln!(
                    "amd64 suite FAILED: no results line and no exit within {timeout_secs}s \
                     — the kernel hung. The last line of the log above is where it stopped."
                ),
                Some(code) if serial.trim().is_empty() => eprintln!(
                    "amd64 suite FAILED: QEMU exited with code {code} without producing any \
                     serial output, so the kernel never ran. Read QEMU's own stderr above."
                ),
                Some(code) => eprintln!(
                    "amd64 suite FAILED: QEMU exited with code {code} before the results line \
                     — the kernel died partway through the suite (triple fault or reset; \
                     look at the end of the log above)."
                ),
            }
            process::exit(1);
        }
        Err(e) => {
            eprintln!("amd64 suite FAILED: {e}");
            process::exit(1);
        }
    };

    // Step (3): only a log that cleared both of the above gets its exit code honoured.
    // isa-debug-exit: the kernel writes 0x01 → QEMU exits (0x01 << 1) | 1 = 3.
    match exit_code {
        Some(3) => println!("amd64 suite passed: {}.", results.summary()),
        Some(code) => {
            eprintln!(
                "amd64 suite FAILED: the results line reports {} — but QEMU exited with \
                 code {code}, not 3. The kernel's two reports of one verdict disagree.",
                results.summary()
            );
            process::exit(1);
        }
        None => {
            eprintln!(
                "amd64 suite FAILED: the results line reports {} — but QEMU did not exit \
                 within {timeout_secs}s, so the isa-debug-exit write did not take effect.",
                results.summary()
            );
            process::exit(1);
        }
    }
}

/// Build mdbook documentation and rustdoc.
fn cmd_docs(_args: &[String]) {
    let root = workspace_root();

    // Build mdbook (architecture and usage docs)
    println!("Building mdbook documentation...");
    let mdbook_status = Command::new("mdbook")
        .current_dir(root.join("docs"))
        .arg("build")
        .status();

    match mdbook_status {
        Ok(s) if s.success() => println!("mdbook built to docs/book/"),
        Ok(_) => eprintln!("mdbook build failed!"),
        Err(e) => eprintln!("Failed to run mdbook: {e}\nInstall with: cargo install mdbook"),
    }

    // Build rustdoc (API docs for the kernel crate).
    //
    // This documents the amd64 kernel, which `include_bytes!`s the staged server blobs —
    // so it carries the same build dependency as `cmd_build` and `cmd_test`, and was the
    // one command that did not honour it. On a fresh clone `cargo doc` failed with
    // "couldn't read .../target/servers/amd64/echo-server.bin". No CI job runs `xtask
    // docs`, which is why it stayed broken quietly.
    build_servers(&root, "x86_64-unknown-none");

    println!("Building rustdoc...");
    let doc_status = Command::new("cargo")
        .current_dir(&root)
        .args([
            "doc",
            "--package", "themelios",
            "--target", "x86_64-unknown-none",
            BUILD_STD,
            BUILD_STD_FEATURES,
            "--no-deps",
        ])
        .status();

    match doc_status {
        Ok(s) if s.success() => {
            println!("rustdoc built to target/x86_64-unknown-none/doc/");
        }
        Ok(_) => eprintln!("rustdoc build failed!"),
        Err(e) => eprintln!("Failed to run cargo doc: {e}"),
    }
}

/// `cargo xtask arm64-gate` — compile smoltcp alone for `aarch64-unknown-none-softfloat`.
///
/// Phase 4 runs and tests only on amd64, but the TCP/IP stack (smoltcp) is meant
/// to be architecture-independent so the Phase 7 arm64 port inherits it unchanged.
/// This builds the `servers/smoltcp-gate` crate — a minimal `no_std` lib pinned to
/// the net server's exact smoltcp feature set — for aarch64. A failure here means
/// the stack has taken an amd64-only (or `std`) dependency. Compile-only; no QEMU.
fn cmd_arm64_gate(_args: &[String]) {
    let root = workspace_root();
    let gate_dir = root.join("servers/smoltcp-gate");

    println!("Compiling smoltcp for aarch64-unknown-none-softfloat (arm64 dependency gate)...");
    let status = Command::new("cargo")
        .current_dir(&gate_dir)
        .args([
            "build",
            "--target", "aarch64-unknown-none-softfloat",
            BUILD_STD,
        ])
        .status()
        .expect("Failed to execute cargo build for the arm64 gate");

    if !status.success() {
        eprintln!("arm64 gate FAILED: smoltcp did not build for aarch64-unknown-none-softfloat.");
        process::exit(1);
    }
    println!("  smoltcp: OK");

    // Phase 7: also build the kernel itself for aarch64. From 7.0b the kernel boots on
    // aarch64 (QEMU virt), so this gate must catch any change that breaks the aarch64
    // build — "amd64 stays green" alone is insufficient once the arch seam is shared.
    //
    // **The servers must be staged first, as of 8.5d.** Until then this comment read "the
    // kernel embeds no userspace servers on aarch64 (they are cfg-gated out), so a direct
    // `cargo build` needs no prior server staging" — true while `mod process` was
    // x86-gated, and false the moment 8.5d un-gated it. `embedded.rs` now does fourteen
    // `include_bytes!` against `target/servers/arm64/`, so an unstaged tree fails the
    // build with eight "couldn't read" errors that name the blobs rather than the cause.
    //
    // Worth being precise about why the rest of the suite did not catch it: `build`,
    // `test`, `iso` and the smokes all call `build_servers` themselves, so every command
    // used during development staged the blobs as a side effect. This gate is the only
    // one that invoked `cargo build` on the kernel directly — which is exactly what makes
    // it a *gate*, and exactly what made it the one place the new dependency showed up.
    println!("Building the userspace servers for aarch64 (the kernel embeds them)...");
    build_servers(&root, "aarch64-unknown-none-softfloat");

    println!("Compiling the kernel for aarch64-unknown-none-softfloat (arm64 kernel gate)...");
    let kstatus = Command::new("cargo")
        .current_dir(&root)
        .args(kernel_remap_args("aarch64-unknown-none-softfloat"))
        .args([
            "build",
            "--package", "themelios",
            "--target", "aarch64-unknown-none-softfloat",
            BUILD_STD,
            BUILD_STD_FEATURES,
        ])
        .status()
        .expect("Failed to execute cargo build for the aarch64 kernel");
    if !kstatus.success() {
        eprintln!("arm64 gate FAILED: the kernel did not build for aarch64-unknown-none-softfloat.");
        process::exit(1);
    }
    println!("  kernel: OK");
    println!("arm64 gate passed: smoltcp + kernel build for aarch64-unknown-none-softfloat.");
}

// ---------------------------------------------------------------------------
// Server blob hash manifest
// ---------------------------------------------------------------------------
//
// Phase 8 ports userspace to aarch64. The single most valuable invariant across that work
// is that **the amd64 blobs do not change** — every `#[cfg]` added to `libthemelios` and
// to the six `_start` routines is supposed to be inert on x86, and if one is not, the
// symptom is a behavioural change in ring 3 that no test necessarily names.
//
// The plan's acceptance line for 8.5 is explicit that these hashes are "committed and
// checked in CI, **not diffed once by hand**", having watched exactly that happen once
// before. So: a manifest in the tree, and a command CI runs. A hand comparison proves the
// blobs were identical on one machine on one afternoon; this proves it on every push.
//
// The manifest legitimately changes whenever a server's code changes. `--update`
// regenerates it, and the resulting diff is the point: it forces the change to be looked
// at and committed deliberately rather than absorbed silently.

/// Path of the committed hash manifest for a staging arch.
fn manifest_path(root: &Path, stage: &str) -> PathBuf {
    root.join("xtask").join(format!("servers-{stage}.sha256"))
}

/// Render the manifest for the currently staged artifacts.
///
/// Format is one `<hex>  <name>` line per artifact, sorted by name — the same shape
/// `sha256sum` emits, so it can be eyeballed and regenerated by hand if this code is ever
/// in doubt.
fn render_manifest(out_dir: &Path, kernel_target: &str) -> String {
    let mut names: Vec<String> = staged_artifacts(kernel_target)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    names.sort();
    let mut s = String::new();
    for name in names {
        let path = out_dir.join(&name);
        let bytes = fs::read(&path)
            .unwrap_or_else(|e| panic!("failed to read staged {}: {e}", path.display()));
        s.push_str(&format!("{}  {}\n", hex(&sha256(&bytes)), name));
    }
    s
}

/// `cargo xtask verify-servers [--arch amd64] [--update]`
///
/// Builds the servers and compares the staged blobs against the committed manifest.
///
/// Deliberately builds rather than checking whatever is lying in `target/`: a manifest
/// check that passes because nothing was rebuilt is worth nothing. This is the check that
/// covers the eight flat `.bin` servers, which have no ELF header for `elf_machine` to
/// read — the per-arch directory keeps the architectures apart structurally, and this
/// keeps their *contents* honest.
///
/// On an architecture whose servers are not ported yet it succeeds without doing anything,
/// so the CI step can be wired into both jobs now and starts checking on its own when the
/// port lands. See the contradiction guards in the body for what keeps that from being a
/// permanently silent pass.
fn cmd_verify_servers(args: &[String]) {
    // `parse_options` rejects anything it does not know, so `--update` is stripped before
    // it rather than added to the shared option set — it is meaningful for this command
    // only, and `cargo xtask build --update` should stay an error.
    let update = args.iter().any(|a| a == "--update");
    let rest: Vec<String> = args.iter().filter(|a| *a != "--update").cloned().collect();
    let opts = parse_options(&rest);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();

    let stage = stage_arch(target);
    let manifest = manifest_path(&root, stage);

    // The "nothing to verify" branch that stood here until 8.5c is gone, and its going is
    // the point rather than a cleanup.
    //
    // It was added in 8.5b so the CI step could be wired into *both* jobs immediately: the
    // aarch64 job ran this same command, passed by doing nothing, and was to become
    // load-bearing on its own the moment aarch64 gained servers — with no workflow edit and
    // nothing for anyone to remember. That is exactly what happened in 8.5c, one sub-phase
    // later. The branch has now served its whole purpose and can no longer execute, since
    // both targets `resolve_target` yields build servers.
    //
    // Keeping it would leave text that can never print, explaining a deferral that has
    // already been made. The self-activating design is worth recording; the dead code is
    // not.

    build_servers(&root, target);

    let out_dir = root.join("target/servers").join(stage);
    let actual = render_manifest(&out_dir, target);

    if update {
        fs::write(&manifest, &actual)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", manifest.display()));
        println!(
            "Wrote {} ({} artifacts).",
            manifest.display(),
            staged_artifacts(target).len()
        );
        return;
    }

    let expected = match fs::read_to_string(&manifest) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("verify-servers: cannot read {}: {e}", manifest.display());
            eprintln!("Generate it with: cargo xtask verify-servers --arch {} --update", opts.arch);
            process::exit(1);
        }
    };

    if expected == actual {
        println!(
            "verify-servers: {} staged {stage} blobs match {}.",
            staged_artifacts(target).len(),
            manifest.display()
        );
        return;
    }

    eprintln!("verify-servers: staged {stage} blobs do NOT match {}.", manifest.display());
    eprintln!();
    let exp: Vec<&str> = expected.lines().collect();
    let act: Vec<&str> = actual.lines().collect();
    for line in &act {
        if !exp.contains(line) {
            let name = line.split_whitespace().nth(1).unwrap_or("?");
            let was = exp
                .iter()
                .find(|l| l.split_whitespace().nth(1) == Some(name))
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("(absent from manifest)");
            eprintln!("  {name}\n    manifest: {was}\n    built:    {}", line.split_whitespace().next().unwrap_or("?"));
        }
    }
    for line in &exp {
        let name = line.split_whitespace().nth(1).unwrap_or("?");
        if !act.iter().any(|l| l.split_whitespace().nth(1) == Some(name)) {
            eprintln!("  {name}\n    manifest: {}\n    built:    (not staged)", line.split_whitespace().next().unwrap_or("?"));
        }
    }
    eprintln!();
    eprintln!("If this change is intended, regenerate and commit the manifest:");
    eprintln!("    cargo xtask verify-servers --arch {} --update", opts.arch);
    process::exit(1);
}

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// SHA-256 (FIPS 180-4).
///
/// Hand-rolled because `xtask` has no dependencies and gaining one for this would be a
/// poor trade. Correctness is not asserted, it is tested — see the `sha256_vectors` test
/// below, which checks the two standard vectors plus the multi-block case that catches the
/// padding bugs a single-block implementation gets away with.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Pad: 0x80, zeros to 56 mod 64, then the message length in *bits*, big-endian.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(v);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{hex, sha256};

    /// FIPS 180-4 vectors, plus a 1000-byte input.
    ///
    /// The long case is the one that matters: a 1000-byte message spans sixteen blocks and
    /// its length does not fit in one byte, so an implementation that mishandles padding or
    /// writes the bit length in the wrong endianness passes the first two and fails this.
    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 1000])),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    /// The manifest and the staging loop must walk the same set.
    #[test]
    fn staged_set_is_complete() {
        for (target, elfs) in [
            ("x86_64-unknown-none", 8),
            // Eight on both since 9.6 added `load-smoke`, and seven since 9.4 added
            // `fault-smoke`. Six on both as of 8.9, which wrote
            // the five Linux-personality crates' aarch64 `_start` routines; it was 1 from 8.5c
            // to 8.8.
            ("aarch64-unknown-none-softfloat", 8),
        ] {
            let staged = super::staged_artifacts(target);
            assert_eq!(
                staged.len(),
                super::SERVER_BINARIES.len() + super::server_elfs(target).len(),
                "{target}"
            );
            assert_eq!(
                staged.iter().filter(|(_, is_elf)| *is_elf).count(),
                elfs,
                "{target}"
            );
            // The eight flat servers are the same on both: they are `libthemelios`
            // consumers and nothing about them is architecture-specific.
            assert_eq!(staged.iter().filter(|(_, is_elf)| !*is_elf).count(), 8, "{target}");
        }
    }

    /// No test retired during Phase 8 may have been retired by *weakening* it.
    ///
    /// # The loophole this closes, and why the rule is narrower than the plan's
    ///
    /// The phase measured its own progress by `test_runner`'s `SKIPPED` list reaching
    /// empty on aarch64. Any such measure can be gamed, and the plan said how: "a skip can
    /// be retired by *weakening* the test — an early `return Ok(())` or a `#[cfg]` branch
    /// inside the body", with a lint over `test_runner.rs` as the mechanical guard.
    ///
    /// **Implemented narrower than written, because the literal rule misfires.** Banning
    /// `#[cfg]` outright in a ported test's body flags five tests, and four of them are
    /// honest: `test_interrupts`, `test_page_tables`, `test_shared_memory` and (as of 8.10)
    /// `test_syscall` each assert a property both architectures have through mechanisms
    /// that genuinely differ — the per-arch arms *are* the work. The fifth, `test_audit`,
    /// matches only inside a comment. A lint that flags correct code is a lint somebody
    /// eventually deletes, or worse, one that pressures the next author to weaken a test to
    /// keep it quiet.
    ///
    /// So this looks for the specific shape of the cheat rather than for `#[cfg]`: an
    /// aarch64-gated arm whose body is `Ok(())`, `return Ok(())` or `{}` — a branch that
    /// *skips* the work instead of doing it differently. Comments are stripped first, so a
    /// `#[cfg]` discussed in prose cannot trip it.
    ///
    /// Zero hits across all 55 test bodies when 8.10 wrote it, which is the point: it is
    /// committed while the suite is clean, so the first thing it ever reports is a
    /// regression rather than a backlog.
    #[test]
    fn no_phase8_test_was_retired_by_weakening_it() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("kernel/src/test_runner.rs"),
        )
        .expect("read kernel/src/test_runner.rs");

        // Strip line comments so prose about `#[cfg]` is not mistaken for one.
        let stripped: String = src
            .lines()
            .map(|l| match l.find("//") {
                Some(i) => &l[..i],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Every `fn test_*() -> Result<(), &'static str>` body, delimited by the next
        // closing brace at column 0 — the file's own formatting makes that unambiguous.
        let mut offenders: Vec<String> = Vec::new();
        let mut cursor = 0usize;
        while let Some(rel) = stripped[cursor..].find("\nfn test_") {
            let start = cursor + rel + 1;
            let name_end = stripped[start..]
                .find('(')
                .map(|i| start + i)
                .unwrap_or(stripped.len());
            let name = stripped[start + 3..name_end].to_string();
            let end = match stripped[start..].find("\n}\n") {
                Some(i) => start + i,
                None => stripped.len(),
            };
            let body = &stripped[start..end];
            cursor = end;

            for gate in ["#[cfg(target_arch = \"aarch64\")]", "#[cfg(not(target_arch = \"x86_64\"))]"] {
                let mut from = 0usize;
                while let Some(i) = body[from..].find(gate) {
                    let after = body[from + i + gate.len()..].trim_start();
                    let skips = after.starts_with("Ok(())")
                        || after.starts_with("return Ok(())")
                        || after.starts_with("{}")
                        || after.trim_start_matches('{').trim_start().starts_with("Ok(())");
                    if skips {
                        offenders.push(name.clone());
                    }
                    from = from + i + gate.len();
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "these tests have an aarch64-gated branch that skips the test's work rather \
             than doing it differently, which retires a skip without earning it: {:?}",
            offenders
        );
    }

    /// Both architectures stage the same smoke ELFs: six as of Phase 8.9, and
    /// `fault-smoke` since 9.4.
    ///
    /// This test is the inverse of the one it replaces. Until 8.9 it asserted that the five
    /// Linux-personality crates stayed *off* the aarch64 list, because adding one before
    /// the aarch64 Linux table existed would build a binary whose syscalls the kernel
    /// cannot service — surfacing as an unhandled exception from EL0 rather than as
    /// anything naming the cause. 8.9 built that table and their `_start` routines, so the
    /// property worth holding now is that the two lists do not diverge again. These crates
    /// back six tests counted in the aarch64 ratchet — four retired in 8.9, two waiting on
    /// 8.10 — and a crate quietly dropped from one list would not fail to build: the kernel
    /// would embed a blob for the other architecture, or a test would pass by never running
    /// its payload. Asserting list *equality* rather than membership is the point.
    #[test]
    fn both_arches_stage_the_same_smoke_elfs() {
        let x86 = super::server_elfs("x86_64-unknown-none");
        let arm = super::server_elfs("aarch64-unknown-none-softfloat");
        for name in [
            "elf-smoke",
            "linux-smoke",
            "fs-smoke",
            "threads-smoke",
            "isolation-smoke",
            "confine-smoke",
            "fault-smoke",
        ] {
            assert!(x86.contains(&name), "{name} missing from SERVER_ELFS_X86");
            assert!(arm.contains(&name), "{name} missing from SERVER_ELFS_ARM64");
        }
        assert_eq!(x86.len(), arm.len(), "the two smoke-ELF lists have diverged");
    }

    // -----------------------------------------------------------------------------------
    // Phase 9.1 — the suite ratchet, the workflow-command check, and the verdict chain
    // -----------------------------------------------------------------------------------

    fn repo_file(rel: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(rel);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    /// Every provocation runs on both architectures and looks at the recovery counter
    /// (Phase 9.5).
    ///
    /// Two ways a `test_fault_*` could stop meaning anything without failing. It could
    /// provoke on one architecture alone, behind a `#[cfg]`. Or it could stop checking that
    /// a fault was recovered, in which case a payload that provokes nothing would pass.
    #[test]
    fn fault_tests_run_everywhere_and_read_the_counter() {
        let src = repo_file(super::TEST_RUNNER_RS);
        let code: Vec<&str> =
            src.lines().map(|l| l.split("//").next().unwrap().trim_end()).collect();

        let mut names = Vec::new();
        for (i, line) in code.iter().enumerate() {
            let Some(rest) = line.strip_prefix("fn test_fault_") else { continue };
            let name = format!("test_fault_{}", rest.split('(').next().unwrap());
            let len = code[i..].iter().position(|l| *l == "}").expect("unterminated test");
            let body = code[i..i + len].join("\n");
            assert!(
                !body.contains("cfg"),
                "{name} differs by architecture: keep that to `RawCause`, so that the \
                 provocation cannot be compiled out"
            );
            assert!(
                body.contains("faults_recovered()"),
                "{name} never reads faults_recovered(), so it cannot tell whether its \
                 provocation provoked anything"
            );
            let before = code[..i].iter().rev().find(|l| !l.is_empty()).unwrap();
            assert!(!before.starts_with("#[cfg"), "{name} is compiled on one architecture only");
            names.push(name);
        }
        assert!(names.len() >= 6, "found only {names:?}; has the naming changed?");

        for name in &names {
            let at = code
                .iter()
                .position(|l| l.contains("TestCase {") && l.contains(&format!("\"{name}\"")))
                .unwrap_or_else(|| panic!("{name} is not in the TESTS table"));
            let before = code[..at].iter().rev().find(|l| !l.is_empty()).unwrap();
            assert!(!before.contains("#[cfg"), "{name}'s TESTS entry is gated by {before}");
        }
    }

    /// **The ratchet that defends Phase 8's result** — 55 tests, 0 skipped, at most one
    /// arch-only — read out of `test_runner.rs` itself.
    ///
    /// The kernel already asserts `TESTS + SKIPPED + ARCH_ONLY == SUITE_SIZE` before any
    /// test runs, and that assertion **re-balances**: lower `SUITE_SIZE` along with a
    /// deleted `TESTS` entry, or gate an entry to x86_64 and list it in aarch64's `SKIPPED`,
    /// and it still holds. It is a statement about the source file's arithmetic, not about
    /// what executes. So nothing defended "0 skipped, 1 arch-only" except that number
    /// appearing in a CI log no gate parsed.
    ///
    /// The plan specified `SUITE_SIZE >= 55` and `ARCH_ONLY.len() <= 1`. The skip bound is
    /// added because those two alone miss the second re-balancing move above: moving a test
    /// to `SKIPPED` changes neither. (`check_suite_serial` applies the same three bounds to
    /// the run's own results line, since source and binary can disagree.)
    ///
    /// Every `#[cfg]` arm is counted separately — each table is declared once per
    /// architecture — and an empty result is a failure, so renaming a table cannot make
    /// this vacuous.
    #[test]
    fn suite_ratchet_holds() {
        let src = repo_file(super::TEST_RUNNER_RS);

        let size = super::parse_suite_size(&src)
            .expect("one `const SUITE_SIZE: usize = N;` in test_runner.rs");
        // The harness also needs this one to judge `RECOVERED`; a run would stop on its
        // absence, and this says so before anyone boots QEMU.
        super::parse_usize_const(&src, "EXPECTED_FAULTS_RECOVERED")
            .expect("one `const EXPECTED_FAULTS_RECOVERED: usize = N;` in test_runner.rs");
        assert!(
            size >= super::RATCHET_MIN_SUITE_SIZE,
            "SUITE_SIZE is {size}, below the ratchet's {}. The kernel's own size assertion \
             re-balances when SUITE_SIZE is lowered with TESTS, so this is the only thing \
             that notices a test being retired this way. If a test genuinely has to go, \
             lower RATCHET_MIN_SUITE_SIZE in the same commit and say why.",
            super::RATCHET_MIN_SUITE_SIZE
        );

        let skipped = super::count_static_entries(&src, "SKIPPED", "SkippedTest");
        assert!(!skipped.is_empty(), "no `static SKIPPED: &[SkippedTest]` found to check");
        // Bound through a local rather than the const: with the const at 0, clippy rejects
        // `<=` as an always-false comparison, and `== 0` would stop reading as a bound the
        // day the constant is raised.
        let max_skipped = super::RATCHET_MAX_SKIPPED;
        for n in &skipped {
            assert!(
                *n <= max_skipped,
                "a SKIPPED table has {n} entries; the ratchet allows {} (counts per cfg arm: \
                 {skipped:?}). Parity was reached in 8.10 — a new skip is a retired test.",
                super::RATCHET_MAX_SKIPPED
            );
        }

        let arch_only = super::count_static_entries(&src, "ARCH_ONLY", "ArchOnlyTest");
        assert!(!arch_only.is_empty(), "no `static ARCH_ONLY: &[ArchOnlyTest]` found to check");
        for n in &arch_only {
            assert!(
                *n <= super::RATCHET_MAX_ARCH_ONLY,
                "an ARCH_ONLY table has {n} entries; the ratchet allows {} (counts per cfg \
                 arm: {arch_only:?})",
                super::RATCHET_MAX_ARCH_ONLY
            );
        }
        // Pin what the parser actually saw today, so a parser that silently stops finding
        // entries is caught too: two declarations of each, one arm per architecture, and
        // aarch64's single `test_pci_scan`.
        assert_eq!(skipped, vec![0, 0], "SKIPPED per cfg arm");
        assert_eq!(arch_only, vec![1, 0], "ARCH_ONLY per cfg arm");
    }

    /// The source parsers count what they claim to, on inputs small enough to read.
    ///
    /// `suite_ratchet_holds` pins today's counts, which proves the parsers agree with the
    /// real file once. This proves they *move*: an added entry is counted, a commented-out
    /// one is not, and a duplicated `SUITE_SIZE` is rejected rather than first-one-wins.
    #[test]
    fn ratchet_parsers_count_what_they_claim() {
        let src = "\
            static SKIPPED: &[SkippedTest] = &[\n\
                // SkippedTest { name: \"in_a_comment\", why: \"\" },\n\
                SkippedTest { name: \"a\", why: \"x\" },\n\
                SkippedTest {\n name: \"b\",\n why: \"y\",\n },\n\
            ];\n\
            static SKIPPED: &[SkippedTest] = &[];\n\
            const SUITE_SIZE: usize = 54;\n";
        assert_eq!(super::count_static_entries(src, "SKIPPED", "SkippedTest"), vec![2, 0]);
        assert_eq!(super::count_static_entries(src, "ARCH_ONLY", "ArchOnlyTest"), Vec::<usize>::new());
        assert_eq!(super::parse_suite_size(src), Some(54));
        assert_eq!(
            super::parse_suite_size("const SUITE_SIZE: usize = 55;\nconst SUITE_SIZE: usize = 56;\n"),
            None
        );
        assert_eq!(super::parse_suite_size("// const SUITE_SIZE: usize = 55;\n"), None);
    }

    /// Every `cargo xtask <cmd>` in `.github/workflows/*.yml` is a command `COMMANDS`
    /// dispatches — invariant 7 of the Phase 9 plan in mechanical form.
    ///
    /// 8.6 landed a workflow step invoking `arm64-fs-smoke` on `main` ahead of the code that
    /// defined it, and `main` was red for two runs: `xtask` exits 1 on an unknown command and
    /// CI reports only that the step failed. And the workflow and the plan have already
    /// disagreed about what CI runs — `build.yml` invokes `arm64-fs-smoke`, plan v1's CI
    /// table said `arm64-shell-smoke`, and it works only because of the alias in
    /// `COMMANDS`. This test makes that alias load-bearing in a way a reader can see:
    /// delete it and this fails naming the workflow line.
    ///
    /// Comments in the workflows are checked too. A commented `cargo xtask` line is an
    /// instruction to a human (e.g. how to regenerate a manifest), and a stale one is wrong
    /// in the same way.
    #[test]
    fn every_workflow_xtask_command_is_dispatched() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(".github/workflows");
        let mut checked = 0usize;
        let mut unknown: Vec<String> = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .map(|e| e.unwrap().path())
            .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
            .collect();
        entries.sort();
        assert!(!entries.is_empty(), "no workflow files under {}", dir.display());

        for path in entries {
            let text = std::fs::read_to_string(&path).unwrap();
            for (lineno, line) in text.lines().enumerate() {
                let mut rest = line;
                while let Some(i) = rest.find("cargo xtask ") {
                    let after = &rest[i + "cargo xtask ".len()..];
                    let cmd: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .collect();
                    if !super::COMMANDS.iter().any(|(name, _)| *name == cmd) {
                        unknown.push(format!(
                            "{}:{}: `cargo xtask {cmd}`",
                            path.file_name().unwrap().to_string_lossy(),
                            lineno + 1
                        ));
                    }
                    checked += 1;
                    rest = after;
                }
            }
        }
        // Not vacuous: build.yml alone invokes eleven of them as of 9.1.
        assert!(checked >= 10, "found only {checked} `cargo xtask` invocations — parser broken?");
        assert!(
            unknown.is_empty(),
            "workflow invokes commands xtask does not dispatch (it would exit 1 and turn CI \
             red with nothing naming the cause): {unknown:#?}"
        );
    }

    /// A healthy amd64 tail, shaped exactly like `run_tests` prints it.
    fn healthy_log(passed: usize, skipped: usize, arch_only: usize) -> String {
        let mut log = String::from("[boot] stuff\n=== CPU EXCEPTION ===\n  (Breakpoint — resuming execution)\n");
        for i in 0..passed {
            log.push_str(&format!("[PASS] test_{i}\n"));
        }
        for i in 0..skipped {
            log.push_str(&format!("[SKIP] test_s{i}: reason\n"));
        }
        for i in 0..arch_only {
            log.push_str(&format!("[ARCH] test_a{i}: reason\n"));
        }
        log.push_str(&format!(
            "\n----------------------------------------\n  Results: {passed} passed, 0 failed, \
             {skipped} skipped, {arch_only} arch-only, {} total\n[test] RAN: {passed} RECOVERED: 2\n",
            passed + skipped + arch_only
        ));
        log
    }

    /// The spec a log is checked against: `size` tests, and the two userspace faults 9.2's
    /// test provokes.
    fn spec(size: usize) -> super::SuiteSpec {
        super::SuiteSpec { suite_size: size, expected_recovered: 2 }
    }

    /// The verdict chain's steps (1) and (2), against every way a log can lie.
    ///
    /// These are the in-process halves of 9.1's acceptance mutations; the end-to-end halves
    /// (a real QEMU run) are recorded in the PR. Each case states the failure it must
    /// produce, not merely that it fails, so a check that starts failing for the wrong
    /// reason is caught too.
    #[test]
    fn verdict_chain_rejects_what_it_should() {
        use super::{check_suite_serial as check, SuiteSerialError as E};

        // Healthy, on both shapes of suite.
        let amd64 = check(&healthy_log(55, 0, 0), &spec(55)).expect("healthy amd64 log");
        assert_eq!((amd64.ran(), amd64.total), (55, 55));
        let arm64 = check(&healthy_log(54, 0, 1), &spec(55)).expect("healthy aarch64 log");
        assert_eq!((arm64.ran(), arm64.arch_only), (54, 1));

        // Step (1) wins even when everything after it looks perfect — the "prints FATAL
        // and exits 3" mutation.
        let fatal = healthy_log(55, 0, 0).replace("[PASS] test_7\n", "[PASS] test_7\n  FATAL — halting CPU\n");
        assert_eq!(check(&fatal, &spec(55)), Err(E::Fatal("FATAL — halting CPU")));
        let selftest = format!("[selftest] user-as: FAIL — no frame\n{}", healthy_log(55, 0, 0));
        assert_eq!(check(&selftest, &spec(55)), Err(E::Fatal("[selftest] user-as: FAIL")));

        // Truncated: ten tests ran, the summary still says 55 total. Exit code would be 3.
        let truncated = "[PASS] test_0\n".repeat(10)
            + "  Results: 10 passed, 0 failed, 0 skipped, 0 arch-only, 55 total\n";
        assert!(matches!(check(&truncated, &spec(55)), Err(E::Inconsistent(m)) if m.contains("truncated")));

        // The summary claims more passes than the log shows.
        let liar = healthy_log(55, 0, 0).replacen("[PASS] test_3\n", "", 1);
        assert!(matches!(check(&liar, &spec(55)), Err(E::Inconsistent(m)) if m.contains("disagree")));

        // Built from a different source than the one on disk.
        assert!(matches!(check(&healthy_log(55, 0, 0), &spec(56)), Err(E::Inconsistent(m)) if m.contains("SUITE_SIZE")));

        // The two re-balancing moves, seen at execution: a new skip, a second arch-only.
        assert!(matches!(check(&healthy_log(54, 1, 0), &spec(55)), Err(E::Inconsistent(m)) if m.contains("skipped")));
        assert!(matches!(check(&healthy_log(53, 0, 2), &spec(55)), Err(E::Inconsistent(m)) if m.contains("arch-only")));

        // A real failure is reported as one, with its count.
        let failed = healthy_log(54, 0, 0).replace("54 passed, 0 failed", "54 passed, 1 failed")
            .replace("54 total", "55 total")
            + "[FAIL] test_x: broke\n";
        assert_eq!(check(&failed, &spec(55)), Err(E::TestsFailed(1)));

        // No results line at all: the suite never finished.
        assert_eq!(check("[PASS] test_0\n[PASS] test_1\n", &spec(55)), Err(E::NoResults));

        // Format drift is drift, not a pass and not "no results".
        let drift = healthy_log(55, 0, 0).replace("arch-only", "archonly");
        assert!(matches!(check(&drift, &spec(55)), Err(E::Inconsistent(m)) if m.contains("parse")));

        // Two runs in one log.
        let twice = healthy_log(55, 0, 0) + &healthy_log(55, 0, 0);
        assert!(matches!(check(&twice, &spec(55)), Err(E::Inconsistent(_))));

        // M1(d): the RAN/RECOVERED line. Missing, disagreeing with the results line, or
        // reporting any recovery count but the expected one — fewer (a provocation that
        // provoked nothing) or more (a storm, or an unexpected fault) — all fail.
        let no_ran = healthy_log(55, 0, 0).replace("[test] RAN: 55 RECOVERED: 2\n", "");
        assert!(matches!(check(&no_ran, &spec(55)), Err(E::Inconsistent(m)) if m.contains("no `[test] RAN")));
        let ran_off = healthy_log(55, 0, 0).replace("RAN: 55", "RAN: 54");
        assert!(matches!(check(&ran_off, &spec(55)), Err(E::Inconsistent(m)) if m.contains("RAN: 54")));
        for wrong in ["RECOVERED: 1", "RECOVERED: 3"] {
            let log = healthy_log(55, 0, 0).replace("RECOVERED: 2", wrong);
            assert!(
                matches!(check(&log, &spec(55)), Err(E::Inconsistent(m)) if m.contains(wrong)),
                "{wrong} must fail"
            );
        }
        let garbled = healthy_log(55, 0, 0).replace("RECOVERED: 2", "RECOVERED:2");
        assert!(matches!(check(&garbled, &spec(55)), Err(E::Inconsistent(m)) if m.contains("parse")));
    }

    /// Every self-test verdict line the kernel can print is a [`super::FATAL_SIGNATURES`]
    /// entry — so the *next* self-test is covered on arrival, not after a review.
    ///
    /// The list's own comments record the pattern this closes: the 8.4 entries were added
    /// "until a review of 8.4b went looking", 8.4d's after "a mutation … *still* exited 0",
    /// 8.5b's with the note that "every entry above this one was added retroactively".
    ///
    /// Scans every string literal in `kernel/src` (outside `test_runner.rs`, whose failures
    /// are reported as `[FAIL] test_` lines and counted by the results check) for the shape
    /// of a self-test verdict: a `[tag]` prefix followed by `FAIL`. Each one must contain
    /// some signature. The tokenizer is deliberately simple; if it ever misreads a file,
    /// the failure names the literal it produced.
    #[test]
    fn every_kernel_fail_line_is_a_fatal_signature() {
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    rs_files(&p, out);
                } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                    out.push(p);
                }
            }
        }
        /// String literals in `src`, ignoring `//` comments and the `'"'` char literal.
        fn literals(src: &str) -> Vec<String> {
            let b = src.as_bytes();
            let (mut i, mut out) = (0usize, Vec::new());
            while i < b.len() {
                match b[i] {
                    b'/' if b.get(i + 1) == Some(&b'/') => {
                        while i < b.len() && b[i] != b'\n' {
                            i += 1;
                        }
                    }
                    b'\'' if b.get(i + 1) == Some(&b'"') && b.get(i + 2) == Some(&b'\'') => i += 3,
                    b'"' => {
                        let start = i + 1;
                        i += 1;
                        while i < b.len() && b[i] != b'"' {
                            i += if b[i] == b'\\' { 2 } else { 1 };
                        }
                        out.push(String::from_utf8_lossy(&b[start..i.min(b.len())]).into_owned());
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            out
        }

        let kernel = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("kernel/src");
        let mut files = Vec::new();
        rs_files(&kernel, &mut files);
        files.sort();

        let (mut verdicts, mut uncovered) = (0usize, Vec::new());
        for f in files {
            if f.ends_with("test_runner.rs") {
                continue;
            }
            for lit in literals(&std::fs::read_to_string(&f).unwrap()) {
                // FAIL must come before the first ` — `, which is where every verdict line
                // starts its detail. That excludes prose such as aarch64 boot's
                // `[boot] NOTE: no timer IRQs — the … self-tests below … will FAIL`, the one
                // false positive the first version of this test produced.
                let head = lit.split(" — ").next().unwrap_or("");
                let looks_like_verdict = lit.trim_start().starts_with('[')
                    && head.contains(']')
                    && head.contains("FAIL");
                if !looks_like_verdict {
                    continue;
                }
                verdicts += 1;
                if !super::FATAL_SIGNATURES.iter().any(|s| lit.contains(s)) {
                    uncovered.push(format!(
                        "{}: {lit:?}",
                        f.strip_prefix(&kernel).unwrap().display()
                    ));
                }
            }
        }
        // Not vacuous: 8.10's tree has ~30 such lines across boot, percpu, page_table,
        // el0_ipc, el0_soak, fpsimd and exceptions.
        assert!(verdicts >= 20, "found only {verdicts} self-test verdict literals — tokenizer broken?");
        assert!(
            uncovered.is_empty(),
            "the kernel can print these self-test failures, but no FATAL_SIGNATURES entry \
             matches them, so both harnesses would let a run that prints them pass. Add a \
             signature (the stable prefix up to FAIL) to FATAL_SIGNATURES: {uncovered:#?}"
        );
    }
}

/// Print usage information.
fn print_usage() {
    eprintln!(
        "ThemeliOS development toolkit

Usage: cargo xtask <COMMAND> [OPTIONS]

Commands:
    build    Build the kernel
    iso      Build the kernel and create a bootable ISO
    run      Build, create ISO, and launch in QEMU (headless)
    test     Build and run tests in QEMU
    image    Create the SquashFS root and ext2 data disk images
    docs     Build mdbook and rustdoc
    bench    Count IPC messages, system calls, frames and context switches for a fixed set
             of workloads, measure the kernel's size, and write target/bench-<arch>.json
    verify-servers   Build the userspace servers and check the staged blobs against the
                     committed hash manifest (xtask/servers-<arch>.sha256).
                     Pass --update to regenerate the manifest after an intended change.
                     Succeeds without doing anything on an architecture whose servers
                     are not ported yet, so it can be wired into CI for both.
    arm64-gate       Compile smoltcp + kernel for aarch64-unknown-none-softfloat (dependency gate)
    arm64-smoke      Boot the aarch64 kernel on QEMU virt from a UEFI ESP (banner smoke)
    arm64-iso-smoke  Boot the aarch64 ISO on QEMU virt (banner smoke)
    arm64-gicv3-smoke  Boot the aarch64 ISO on QEMU virt with GICv3 — asserts the kernel
                     detects it and says so rather than taking a data abort
    arm64-shell-smoke  Boot aarch64 with the SquashFS root, ext2 data volume and a NIC
                     attached, then drive ls/cat/stat/write and ifconfig/ping/tcpconnect
                     at the shell over serial and assert the output (the Phase 8.6 and
                     8.7 acceptance test). Also accepted as `arm64-fs-smoke`.

Options:
    --arch <ARCH>  Target architecture: amd64 (default) or arm64.
                   Accepts amd64 | x86_64 | x86-64, and arm64 | aarch64.
                   Prefer naming it explicitly on both sides:
                       cargo xtask test --arch amd64
                       cargo xtask test --arch arm64
    --display      Open QEMU with a graphical window (for run command)

Prerequisites:
    QEMU:     brew install qemu
    xorriso:  brew install xorriso"
    );
}

/// The signature every `cmd_*` entry point shares: the arguments after the command name.
type CommandFn = fn(&[String]);

/// Every `cargo xtask <command>` this binary dispatches, and the function it runs.
///
/// A table rather than a `match` since Phase 9.1, so that something other than `main` can
/// ask what is dispatched: the unit test `every_workflow_xtask_command_is_dispatched` reads
/// `.github/workflows/*.yml` and fails on any `cargo xtask <cmd>` this table lacks. That is
/// the mechanical form of the rule 8.6 learned by breaking `main` for two runs — a CI step
/// that invokes a command must land with or after the code — because an unknown command
/// makes `xtask` exit 1, which CI reports as a red build with nothing pointing at the cause.
///
/// `help` / `--help` / `-h` are handled before this lookup and are deliberately absent: no
/// workflow should invoke them, and listing them would let one pass this check.
const COMMANDS: &[(&str, CommandFn)] = &[
    ("build", cmd_build),
    ("iso", cmd_iso),
    ("run", cmd_run),
    ("test", cmd_test),
    ("image", cmd_image),
    ("docs", cmd_docs),
    ("bench", bench::cmd_bench),
    ("verify-servers", cmd_verify_servers),
    ("arm64-gate", cmd_arm64_gate),
    ("arm64-smoke", cmd_arm64_smoke),
    ("arm64-iso-smoke", cmd_arm64_iso_smoke),
    ("arm64-gicv3-smoke", cmd_arm64_gicv3_smoke),
    ("arm64-shell-smoke", cmd_arm64_shell_smoke),
    // `arm64-fs-smoke` is the name 8.6 gave it, kept as an alias because `build.yml` still
    // invokes it by that name; 8.7 broadened what it drives and renamed it. The workflow
    // test below is what keeps this alias honest: delete it while the workflow still uses
    // it and `cargo test -p xtask` fails, rather than CI.
    ("arm64-fs-smoke", cmd_arm64_shell_smoke),
];

fn main() {
    let args: Vec<String> = env::args().collect();
    let subcommand_args = if args.len() > 1 { &args[1..] } else { &[] as &[String] };

    if subcommand_args.is_empty() {
        print_usage();
        process::exit(1);
    }

    let command = &subcommand_args[0];
    let rest = &subcommand_args[1..];

    if matches!(command.as_str(), "help" | "--help" | "-h") {
        print_usage();
        return;
    }
    match COMMANDS.iter().find(|(name, _)| *name == command.as_str()) {
        Some((_, run)) => run(rest),
        None => {
            eprintln!("Unknown command: {command}\n");
            print_usage();
            process::exit(1);
        }
    }
}
