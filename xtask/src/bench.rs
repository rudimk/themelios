//! `cargo xtask bench`: count what fixed workloads cost, and measure the kernel's size.
//!
//! The kernel side, and why it counts things rather than timing them, is in
//! `kernel/src/bench.rs`. This side builds the kernels, boots the benchmark one twice, and
//! turns what it prints into `target/bench-<arch>.json`.
//!
//! # Two boots
//!
//! The first uses QEMU's ordinary clock and supplies the counts that do not depend on when the
//! timer interrupts. The second uses `-icount`, where the guest's clock is derived from the
//! number of instructions executed, and supplies the context switches and the scheduler's
//! fairness. It is stopped after the short workloads.
//!
//! # A metric that varies says so
//!
//! Every metric is sampled several times and carries its median and quartiles, never a single
//! value. If any two samples differ, its `status` is `unusable`. That is in the data and not in
//! a note beside it, so whatever reads the file later cannot miss it.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::*;

/// Printed by the kernel after the workloads that the `-icount` boot is for.
const SHORT_DONE: &str = "[bench] short workloads done";
/// Printed by the kernel after everything.
const ALL_DONE: &str = "[bench] all workloads done";
/// How long one boot may take. A healthy one takes well under a minute on amd64 and about two
/// on arm64.
const BOOT_BUDGET: Duration = Duration::from_secs(600);

/// `-icount` settings: each instruction advances the guest's clock by 2 ns, and an idle guest
/// skips to its next timer instead of waiting for it.
const ICOUNT: &str = "shift=1,sleep=off";

/// What to report from the ordinary boot, as `(workload, field)`.
const COUNTS: &[(&str, &str)] = &[
    ("scheduler", "frames"),
    ("ipc", "ipc"),
    ("ipc", "frames"),
    ("server_start", "ipc"),
    ("server_start", "syscalls"),
    ("server_start", "frames"),
    ("container_start", "ipc"),
    ("container_start", "syscalls"),
    ("container_start", "yields"),
    ("container_start", "frames"),
    ("container_start", "heap_bytes"),
    ("container_memory", "ipc"),
    ("container_memory", "syscalls"),
    ("container_memory", "frames"),
    ("container_memory", "heap_bytes"),
    ("container_files", "ipc"),
    ("container_files", "syscalls"),
    ("container_files", "frames"),
    ("container_files", "heap_bytes"),
    ("containers_together", "ipc"),
    ("containers_together", "syscalls"),
    ("containers_together", "frames"),
    ("containers_together", "heap_bytes"),
    ("all_containers", "peak_bytes"),
];

/// What to report from the `-icount` boot.
const SWITCHES: &[(&str, &str)] = &[
    ("scheduler", "switches"),
    ("ipc", "switches"),
    ("fairness", "min_ticks"),
    ("fairness", "max_ticks"),
];

/// Samples of each `workload.field`, in the order the kernel printed them.
type Samples = BTreeMap<String, Vec<u64>>;

/// Why a metric may not be compared with an earlier run.
const VARIES: &str = "samples differ";
/// As [`VARIES`], for a context switch count that includes the timer's.
const INTERRUPTED: &str = "the timer interrupted the workload";

/// One metric, summarised.
#[derive(Debug, PartialEq)]
struct Metric {
    name: String,
    median: u64,
    p25: u64,
    p75: u64,
    n: usize,
    /// `None` if the metric is usable.
    unusable: Option<&'static str>,
}

impl Metric {
    /// Summarise `samples`. Refuses fewer than two, because one sample cannot show whether the
    /// number repeats.
    fn new(name: &str, samples: &[u64]) -> Result<Self, String> {
        if samples.len() < 2 {
            return Err(format!("{name}: {} sample(s), and at least two are needed", samples.len()));
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        // Nearest rank, so that each of the three is a value that was really measured.
        let at = |percent: usize| sorted[(sorted.len() * percent).div_ceil(100) - 1];
        let varies = sorted.first() != sorted.last();
        Ok(Self {
            name: name.to_string(),
            median: at(50),
            p25: at(25),
            p75: at(75),
            n: sorted.len(),
            unusable: varies.then_some(VARIES),
        })
    }

    /// This metric as a line of JSON. No name or reason needs escaping.
    fn json(&self) -> String {
        let status = match self.unusable {
            None => "\"status\": \"usable\"".to_string(),
            Some(why) => format!("\"status\": \"unusable\", \"reason\": \"{why}\""),
        };
        format!(
            "    \"{}\": {{ \"median\": {}, \"p25\": {}, \"p75\": {}, \"n\": {}, {status} }}",
            self.name, self.median, self.p25, self.p75, self.n
        )
    }
}

/// Collect the samples from the kernel's `[bench] <workload> round=<n> <field>=<value> ...`
/// lines.
fn parse_samples(serial: &str) -> Result<Samples, String> {
    let mut samples = Samples::new();
    for line in serial.lines() {
        let Some(rest) = line.trim().strip_prefix("[bench] ") else { continue };
        let Some((workload, fields)) = rest.split_once(" round=") else { continue };
        for field in fields.split(' ').skip(1) {
            let (key, value) = field.split_once('=').ok_or(format!("cannot read {line:?}"))?;
            let value = value.parse().map_err(|_| format!("cannot read {line:?}"))?;
            samples.entry(format!("{workload}.{key}")).or_default().push(value);
        }
    }
    Ok(samples)
}

/// Pick `wanted` out of `samples`. One that is missing is an error, not a shorter report.
fn metrics(samples: &Samples, wanted: &[(&str, &str)]) -> Result<Vec<Metric>, String> {
    wanted
        .iter()
        .map(|(workload, field)| {
            let name = format!("{workload}.{field}");
            let mut metric = Metric::new(&name, samples.get(&name).map_or(&[][..], |s| s))?;
            // Where a timer interrupt lands depends on how many instructions ran before it, so
            // any change to the kernel can move it. Such a count can be the same in every round
            // here and still change for no reason that matters.
            let timer = samples.get(&format!("{workload}.timer_switches"));
            if *field == "switches" && timer.is_none_or(|t| t.iter().any(|n| *n != 0)) {
                metric.unusable = Some(INTERRUPTED);
            }
            Ok(metric)
        })
        .collect()
}

/// The sizes of `.text`, `.rodata` and `.bss` in a 64-bit little-endian ELF.
fn section_sizes(elf: &[u8]) -> Option<[(&'static str, u64); 3]> {
    let int = |at: usize, len: usize| -> Option<u64> {
        let mut bytes = [0u8; 8];
        bytes[..len].copy_from_slice(elf.get(at..at.checked_add(len)?)?);
        Some(u64::from_le_bytes(bytes))
    };
    if elf.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    // From the ELF header: where the section headers are, their size and number, and which one
    // is the table of names.
    let (table, size, count, names) = (int(0x28, 8)?, int(0x3A, 2)?, int(0x3C, 2)?, int(0x3E, 2)?);
    let header = |i: u64| (table + i * size) as usize;
    let names_at = int(header(names) + 0x18, 8)?;
    let mut sizes = [(".text", 0), (".rodata", 0), (".bss", 0)];
    for (wanted, found) in &mut sizes {
        let i = (0..count).find(|i| {
            let name = int(header(*i), 4).and_then(|at| elf.get((names_at + at) as usize..));
            name.is_some_and(|n| n.starts_with(wanted.as_bytes()) && n.get(wanted.len()) == Some(&0))
        })?;
        *found = int(header(i) + 0x20, 8)?;
    }
    Some(sizes)
}

/// Build a kernel from scratch, with `features` if any, and return its path.
fn build_kernel(root: &Path, target: &str, features: Option<&str>) -> PathBuf {
    // As the other commands do, so that `build.rs` runs again.
    let _ = Command::new("cargo")
        .current_dir(root)
        .args(["clean", "--package", "themelios", "--target", target])
        .stderr(Stdio::null())
        .status();
    let status = Command::new("cargo")
        .current_dir(root)
        .args(kernel_remap_args(target))
        .args(["build", "--quiet", "--package", "themelios", "--target", target])
        .args(features.map(|f| ["--features", f]).iter().flatten())
        .args([BUILD_STD, BUILD_STD_FEATURES])
        // The kernel's warnings are the same ones `cargo xtask build` shows.
        .env("CARGO_TERM_QUIET", "true")
        .status()
        .expect("Failed to execute cargo build");
    if !status.success() {
        fail("the kernel did not build");
    }
    root.join(format!("target/{target}/debug/themelios"))
}

/// Report an error and exit.
fn fail(why: &str) -> ! {
    eprintln!("bench FAILED: {why}");
    process::exit(1);
}

/// Boot the benchmark kernel, wait for `last_line`, and return what it printed.
fn boot(root: &Path, target: &str, kernel: &Path, icount: bool, last_line: &str) -> String {
    let arm64 = target.starts_with("aarch64");
    let limine_dir = ensure_limine(root);
    // Fresh for each boot, because the workloads write to it.
    let _ = fs::remove_file(data_image_path(root));
    let disk = create_data_image(root);
    // There is no network card, so unlike the test suite this needs no host port.
    let mut cmd = if arm64 {
        let (esp, code, vars) = prepare_aarch64_boot(root, kernel, &limine_dir);
        let mut cmd = qemu_aarch64_base(&esp, &code, &vars);
        cmd.args(virtio_disk_args_mmio(&disk, "blkdata", false));
        cmd
    } else {
        let iso = create_iso(root, kernel, &limine_dir, target);
        let mut cmd = Command::new("qemu-system-x86_64");
        cmd.args(["-M", "q35", "-m", "256M", "-no-reboot", "-cdrom"]).arg(iso);
        cmd.args(virtio_disk_args(&disk, "blkdata", false));
        cmd
    };
    cmd.args(["-accel", "tcg", "-display", "none"]);
    if icount {
        cmd.args(["-icount", ICOUNT]);
    }
    let log = root.join(format!(
        "target/bench-{}{}.log",
        stage_arch(target),
        if icount { "-icount" } else { "" }
    ));
    let _ = fs::remove_file(&log);
    cmd.arg("-serial").arg(format!("file:{}", log.display()));

    println!("Running the workloads{}...", if icount { " again, with -icount" } else { "" });
    let mut child = cmd.spawn().unwrap_or_else(|e| fail(&format!("could not start QEMU: {e}")));
    let start = Instant::now();
    let (serial, outcome) = loop {
        let exited = matches!(child.try_wait(), Ok(Some(_)));
        let serial = String::from_utf8_lossy(&fs::read(&log).unwrap_or_default()).into_owned();
        // A fatal signature first: a boot self-test can fail and the workloads still run.
        if let Some(sig) = FATAL_SIGNATURES.iter().find(|s| serial.contains(**s)) {
            // Long enough for the rest of the message to arrive.
            thread::sleep(Duration::from_secs(1));
            break (serial, Err(format!("the kernel printed {sig:?}")));
        }
        if serial.contains(last_line) {
            break (serial, Ok(()));
        }
        if exited {
            break (serial, Err("QEMU exited before the workloads finished".to_string()));
        }
        if start.elapsed() > BOOT_BUDGET {
            break (serial, Err(format!("no result after {} s", BOOT_BUDGET.as_secs())));
        }
        thread::sleep(Duration::from_millis(100));
    };
    let _ = child.kill();
    let _ = child.wait();
    if let Err(why) = outcome {
        fail(&format!("{why}. The whole log is in {}", log.display()));
    }
    serial
}

/// The first line a command prints, or `unknown`.
fn first_line(root: &Path, command: &str, args: &[&str]) -> String {
    Command::new(command)
        .current_dir(root)
        .args(args)
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
        .replace(['"', '\\'], "")
}

/// `cargo xtask bench --arch <arch>`.
pub fn cmd_bench(args: &[String]) {
    let opts = parse_options(args);
    let target = resolve_target(&opts.arch);
    let root = workspace_root();
    build_servers(&root, target);

    // Measured on the kernel that ships, not the one with the counters in it. Built twice from
    // scratch, which is what makes this two samples: a build that did not repeat would show.
    println!("Building the kernel twice to measure its size...");
    let mut sizes = Samples::new();
    for _ in 0..2 {
        let kernel = build_kernel(&root, target, None);
        let elf = fs::read(&kernel).unwrap_or_else(|e| fail(&format!("cannot read the kernel: {e}")));
        let sections = section_sizes(&elf)
            .unwrap_or_else(|| fail("the kernel ELF lacks .text, .rodata or .bss"));
        for (section, size) in sections {
            sizes.entry(format!("kernel{section}")).or_default().push(size);
        }
    }
    println!("Building the benchmark kernel...");
    let kernel = build_kernel(&root, target, Some("bench"));
    let ordinary = boot(&root, target, &kernel, false, ALL_DONE);
    let icount = boot(&root, target, &kernel, true, SHORT_DONE);

    let report = || -> Result<Vec<Metric>, String> {
        let mut all = metrics(&sizes, &[("kernel", "text"), ("kernel", "rodata"), ("kernel", "bss")])?;
        all.extend(metrics(&parse_samples(&ordinary)?, COUNTS)?);
        all.extend(metrics(&parse_samples(&icount)?, SWITCHES)?);
        Ok(all)
    };
    let metrics = report().unwrap_or_else(|why| fail(&why));

    let qemu = first_line(&root, qemu_binary(&opts.arch), &["--version"]);
    let commit = first_line(&root, "git", &["rev-parse", "HEAD"]);
    let lines: Vec<String> = metrics.iter().map(Metric::json).collect();
    let json = format!(
        "{{\n  \"arch\": \"{}\",\n  \"commit\": \"{commit}\",\n  \"qemu\": \"{qemu}\",\n  \
         \"accelerator\": \"tcg\",\n  \"icount\": \"{ICOUNT}\",\n  \"metrics\": {{\n{}\n  }}\n}}\n",
        stage_arch(target),
        lines.join(",\n")
    );
    let out = root.join(format!("target/bench-{}.json", stage_arch(target)));
    fs::write(&out, &json).unwrap_or_else(|e| fail(&format!("cannot write the results: {e}")));
    let usable = metrics.iter().filter(|m| m.unusable.is_none()).count();
    println!("{json}\n{usable} of {} metrics are usable. Written to {}", metrics.len(), out.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_metric_needs_two_samples() {
        assert!(Metric::new("m", &[]).is_err());
        assert!(Metric::new("m", &[7]).is_err());
        assert!(Metric::new("m", &[7, 7]).is_ok());
    }

    #[test]
    fn a_metric_that_varies_is_unusable() {
        let steady = Metric::new("m", &[7, 7, 7, 7, 7]).unwrap();
        assert_eq!((steady.p25, steady.median, steady.p75, steady.n), (7, 7, 7, 5));
        assert!(steady.json().contains("\"status\": \"usable\""));

        // One odd sample in five leaves the median and both quartiles alone.
        let varies = Metric::new("m", &[7, 7, 9, 7, 7]).unwrap();
        assert_eq!((varies.p25, varies.median, varies.p75), (7, 7, 7));
        assert!(varies.json().contains("\"status\": \"unusable\", \"reason\": \"samples differ\""));

        let spread = Metric::new("m", &[5, 1, 4, 2, 3]).unwrap();
        assert_eq!((spread.p25, spread.median, spread.p75), (2, 3, 4));
    }

    #[test]
    fn samples_come_from_the_kernels_lines() {
        let log = "boot\n[bench] ipc round=1 ipc=100 switches=101 timer_switches=0\n\
                   [bench] short workloads done\n[bench] ipc round=2 ipc=100 switches=102 timer_switches=0\n";
        let samples = parse_samples(log).unwrap();
        assert_eq!(samples["ipc.ipc"], [100, 100]);
        assert_eq!(samples["ipc.switches"], [101, 102]);
        assert!(parse_samples("[bench] ipc round=1 ipc=lots").is_err());
        assert!(metrics(&samples, &[("ipc", "ipc")]).unwrap()[0].unusable.is_none());
        assert!(metrics(&samples, &[("ipc", "frames")]).is_err(), "a missing metric was dropped");
    }

    #[test]
    fn a_switch_count_with_timer_switches_in_it_is_unusable() {
        let parse = |timer: u32| {
            let line = format!("[bench] s round=1 switches=5 timer_switches={timer}\n");
            metrics(&parse_samples(&(line.clone() + &line)).unwrap(), &[("s", "switches")]).unwrap()
        };
        assert_eq!(parse(0)[0].unusable, None);
        assert_eq!(parse(1)[0].unusable, Some(INTERRUPTED));
    }

    #[test]
    fn section_sizes_are_read_from_the_headers() {
        // An ELF header, five section headers and the table of names.
        let names = b"\0.text\0.text.boot\0.rodata\0.bss\0";
        let mut elf = vec![0u8; 0x40 + 5 * 0x40];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[0x28] = 0x40;
        elf[0x3A] = 0x40;
        elf[0x3C] = 5;
        elf[0x3E] = 4;
        // `.text.boot` comes before `.text`, so matching only the start of a name would fail.
        for (i, (name, size)) in [(7u8, 1u8), (1, 2), (18, 3), (26, 4)].into_iter().enumerate() {
            elf[0x40 + i * 0x40] = name;
            elf[0x40 + i * 0x40 + 0x20] = size;
        }
        let names_at = elf.len() as u16;
        elf[0x40 + 4 * 0x40 + 0x18..][..2].copy_from_slice(&names_at.to_le_bytes());
        elf.extend_from_slice(names);
        assert_eq!(section_sizes(&elf), Some([(".text", 2), (".rodata", 3), (".bss", 4)]));
        assert_eq!(section_sizes(&elf[..100]), None);
    }
}
