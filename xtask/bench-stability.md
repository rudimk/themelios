# Bench Stability

This document records how much each metric from `cargo xtask bench` moves between runs when nothing about the kernel has changed. A metric can only be used to catch a regression if it holds still by itself, so this is what tells us which ones we can rely on.

## How it was measured

We ran the entire command ten times on each architecture, from the same commit, on a 4-core cloud container with QEMU 8.2.2. The ten amd64 runs were done one after another. The arm64 ones are slower, so they were done as two sets of five in identical copies of the tree, at the same time. Other builds and test suites were running on the same machine for most of this, which is closer to what a CI runner looks like than an idle machine would be.

Each run takes five samples of every metric(two for the kernel's size, one per build) and reports the median. The columns below compare those ten medians: "IQR" is the gap between the upper and lower quartile, "range" is the gap between the highest and lowest, and both are a percentage of the median. "Usable" is the number of runs in which all of the samples agreed. A metric is marked as `unusable` in the output of any run where they didn't.

## Results

| Metric | amd64 median | amd64 IQR | amd64 range | amd64 usable | arm64 median | arm64 IQR | arm64 range | arm64 usable |
|---|---|---|---|---|---|---|---|---|
| `kernel.text` | 910,035 | 0% | 0% | 10 of 10 | 816,340 | 0% | 0% | 10 of 10 |
| `kernel.rodata` | 356,648 | 0% | 0% | 10 of 10 | 355,280 | 0% | 0% | 10 of 10 |
| `kernel.bss` | 26,376 | 0% | 0% | 10 of 10 | 25,600 | 0% | 0% | 10 of 10 |
| `scheduler.frames` | 25 | 0% | 0% | 10 of 10 | 25 | 0% | 0% | 10 of 10 |
| `ipc.ipc` | 100 | 0% | 0% | 10 of 10 | 100 | 0% | 0% | 10 of 10 |
| `ipc.frames` | 5 | 0% | 0% | 10 of 10 | 5 | 0% | 0% | 10 of 10 |
| `server_start.ipc` | 2 | 0% | 0% | 10 of 10 | 2 | 0% | 0% | 10 of 10 |
| `server_start.syscalls` | 3 | 0% | 0% | 10 of 10 | 3 | 0% | 0% | 10 of 10 |
| `server_start.frames` | 113 | 0% | 0% | 10 of 10 | 113 | 0% | 0% | 10 of 10 |
| `container_start.ipc` | 348 | 0% | 0% | 10 of 10 | 348 | 0% | 0% | 10 of 10 |
| `container_start.syscalls` | 191 | 0% | 0% | 10 of 10 | 191 | 0% | 0% | 10 of 10 |
| `container_start.yields` | 0 | 0% | 0% | 10 of 10 | 0 | 0% | 0% | 10 of 10 |
| `container_start.frames` | 46 | 0% | 0% | 10 of 10 | 46 | 0% | 0% | 10 of 10 |
| `container_start.heap_bytes` | 184 | 0% | 0% | 0 of 10 | 184 | 0% | 0% | 0 of 10 |
| `container_memory.ipc` | 352 | 0% | 0% | 10 of 10 | 352 | 0% | 0% | 10 of 10 |
| `container_memory.syscalls` | 197 | 0% | 0% | 10 of 10 | 197 | 0% | 0% | 10 of 10 |
| `container_memory.frames` | 564 | 0% | 0% | 10 of 10 | 564 | 0% | 0% | 10 of 10 |
| `container_memory.heap_bytes` | 184 | 0% | 0% | 6 of 10 | 184 | 0% | 0% | 6 of 10 |
| `container_files.ipc` | 1,282 | 0% | 0% | 10 of 10 | 1,282 | 0% | 0% | 10 of 10 |
| `container_files.syscalls` | 729 | 0% | 0% | 10 of 10 | 729 | 0% | 0% | 10 of 10 |
| `container_files.frames` | 48 | 0% | 0% | 10 of 10 | 48 | 0% | 0% | 10 of 10 |
| `container_files.heap_bytes` | 344 | 0% | 0% | 0 of 10 | 344 | 0% | 0% | 0 of 10 |
| `containers_together.ipc` | 1,056 | 0% | 0% | 10 of 10 | 1,056 | 0% | 0% | 10 of 10 |
| `containers_together.syscalls` | 585 | 0% | 0% | 10 of 10 | 585 | 0% | 0% | 10 of 10 |
| `containers_together.frames` | 198 | 0% | 0% | 10 of 10 | 198 | 0% | 0% | 10 of 10 |
| `containers_together.heap_bytes` | 456 | 0% | 0% | 7 of 10 | 456 | 0% | 0% | 5 of 10 |
| `all_containers.peak_bytes` | 2,310,144 | 0% | 0% | 10 of 10 | 2,310,144 | 0% | 0% | 10 of 10 |
| `scheduler.switches` | 66 | 0% | 0% | 10 of 10 | 66 | 0% | 0% | 10 of 10 |
| `ipc.switches` | 100 | 0% | 0% | 10 of 10 | 100 | 0% | 0% | 10 of 10 |
| `fairness.min_ticks` | 10 | 0% | 0% | 10 of 10 | 11 | 0% | 0% | 10 of 10 |
| `fairness.max_ticks` | 10 | 0% | 0% | 10 of 10 | 13 | 0% | 0% | 10 of 10 |

27 of the 31 metrics were identical in all ten runs on both architectures, and every sample within those runs agreed as well.

The other four are the kernel heap ones. Their medians never moved, but the samples behind them did: most agree to within a few bytes, and then one round in five comes out higher, by over 8 KB in the case of `container_start.heap_bytes`. We haven't traced what causes it. Two of them happened to agree in some of the runs, which doesn't make them reliable, so none of the four should be used to catch a regression for now.

⚠️ The two `fairness` metrics held still here, but they're counted in timer ticks. A change to the kernel that has nothing to do with the scheduler could still move them by a tick, so they need some room when they're compared.
