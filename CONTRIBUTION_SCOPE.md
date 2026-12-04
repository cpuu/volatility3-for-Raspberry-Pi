# Contribution scope

This document identifies, by file and baseline commit, which parts of this repository are the maintainer's original contributions and which are inherited from others. It accompanies the maintainer's Volatility Foundation Individual Contributor License Agreement (ICLA) for the 2026 Volatility Plugin Contest submission. Narrative credits are in [CONTRIBUTIONS.md](CONTRIBUTIONS.md).

The ICLA covers **only the original contributions listed in section 2**. Inherited portions in section 1 keep their existing copyright notices and licenses and are not claimed as the maintainer's work.

## Baselines

| Baseline | Commit | Use |
| --- | --- | --- |
| Volatility 3 upstream (`develop`) | [`46d73b64`](https://github.com/volatilityfoundation/volatility3/commit/46d73b64286e6e828903647cc3d284e80724421a) | Integration basis, checked 2026-11-25 |
| PR #1088, Abyss-W4tcher | [`5ee05ce7`](https://github.com/Abyss-W4tcher/volatility3/commit/5ee05ce7b440c0d6a0d45f7f9a343b702c7b38e4) | Original AArch64 implementation |
| PR #2101, ricardojrdez | [PR #2101](https://github.com/volatilityfoundation/volatility3/pull/2101) | Kmsg newest-record fix and tests, incorporated 2026-11-16 |

This repository's own git history was squashed on import, so the boundaries below were derived by diffing the working tree against these baselines (see [Reproducing this scope](#reproducing-this-scope)).

## 1. Inherited portions (not claimed)

### 1.1 Volatility 3 framework

Every file not listed in section 2 is unchanged Volatility 3 code at `46d73b64`, © Volatility Foundation, Volatility Software License 1.0. For files listed in section 2.2, only the diff against `46d73b64` is claimed; the remaining content is inherited.

Upstream files carried over verbatim or relocated:

| Path | Origin |
| --- | --- |
| `README.upstream.md` | Verbatim copy of upstream `README.md` at `46d73b64` |
| `test/unit/windows/test_pdbscan_kernel_offset.py` | Upstream `test/test_pdbscan_kernel_offset.py`, relocated unchanged |
| `test/unit/framework/test_cli.py` | Upstream `test/test_cli.py`, relocated; only the diff is claimed |
| `test/unit/linux/test_linux_socket_addresses.py` | Upstream `test/test_linux_socket_addresses.py`, relocated; only the diff is claimed |
| `test/unit/windows/test_scheduled_tasks.py` | Upstream `test/plugins/windows/test_scheduled_tasks.py`, relocated; only the diff is claimed |

### 1.2 PR #1088: AArch64 support, Abyss-W4tcher

**Submitted on behalf of a third-party: Abyss-W4tcher** (volatility3 PR #1088, commit `5ee05ce7`, Volatility Software License 1.0).

| Path | Inherited content | Claimed |
| --- | --- | --- |
| `volatility3/framework/layers/arm.py` | The file as of `5ee05ce7` (AArch64 translation layer) | Only the diff against `5ee05ce7` |
| `volatility3/framework/automagic/linux.py` | The PR's stacker redesign as of `5ee05ce7` (`LinuxStacker`, Intel/AArch64 sub-stackers) | Only the diff against `5ee05ce7` beyond the PR's changes |

### 1.3 PR #2101: Kmsg newest-record fix, ricardojrdez

**Submitted on behalf of a third-party: ricardojrdez** (volatility3 PR #2101, Volatility Software License 1.0). The maintainer had independently patched the same issue and reported test results on the PR; the version in this repository is the PR author's.

| Path | Inherited content |
| --- | --- |
| `volatility3/framework/plugins/linux/kmsg.py` | The `Kmsg_5_10_to_.run()` descriptor loop bounded by `desc_count`, its `for`/`else` debug message, and the `Kmsg` version bump to `2.0.1`. Marked in the source. |
| `test/unit/linux/test_linux_kmsg.py` | The whole module (five tests), adopted unchanged from the PR's `test/test_linux_kmsg.py` and relocated. Marked in the source. |

The only maintainer change in `kmsg.py` is the `AArch64` entry in the plugin's architecture requirement.

### 1.4 Generated symbol files

`symbols/linux/*.json.xz` are Volatility ISFs **generated** with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) from distributor debug kernels (Ubuntu, Fedora) and from custom DWARF builds of Raspberry Pi OS and Kali kernels. Their content derives from those kernels' debug information and is provided for reproducibility, not claimed as authored work.

### 1.5 External tools

[AVML](https://github.com/microsoft/avml) and [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) are used for acquisition and symbol generation. They are not included in this repository.

## 2. Original contributions

**Donated under VFI Individual Contributor Licensing Agreement.** The following are the original work of Jaeyou Park (cpuu).

### 2.1 New files

| Area | Paths |
| --- | --- |
| Raspberry Pi plugins | `volatility3/plugins/linux/rpi/` (all files, including `_legacy/` and `_output.py`) |
| Raspberry Pi evidence readers | `volatility3/framework/symbols/linux/raspberrypi/` (all files) |
| Constants and symbols | `volatility3/framework/constants/linux/raspberrypi.py`, `volatility3/framework/symbols/generic/fdt.json` |
| Development tools | `development/rpi_gpio_compare.py`, `development/rpi_gpio_sim.py`, `development/rpi_gpio_synthetic.py` |
| Tests | `test/unit/` (all files) **except** those listed in sections 1.1 and 1.3 |
| CI | `.github/workflows/raspberry-pi.yml` |
| Documentation | `CONTRIBUTIONS.md`, `CONTRIBUTION_SCOPE.md`, `DUMP_SAMPLES.md`, `RPI_PLUGINS.md`, `TESTING.md`, `doc/rpi-output-v1.md` |

### 2.2 Modifications to upstream files

Only the diff against `46d73b64` is claimed for each file below.

| Area | Paths |
| --- | --- |
| Shared core and symbols | `volatility3/framework/layers/avml.py`, `volatility3/framework/objects/__init__.py`, `volatility3/framework/symbols/__init__.py`, `volatility3/framework/symbols/linux/__init__.py`, `volatility3/framework/symbols/linux/extensions/__init__.py`, `volatility3/framework/symbols/linux/extensions/network.py`, `volatility3/framework/symbols/linux/kallsyms.py`, `volatility3/framework/symbols/linux/utilities/modules.py` |
| Linux plugins | `bash.py`, `boottime.py`, `capabilities.py`, `ebpf.py`, `elfs.py`, `envars.py`, `graphics/fbdev.py`, `iomem.py`, `ip.py`, `kallsyms.py`, `kmsg.py` (architecture entry only; see 1.3), `kthreads.py`, `library_list.py`, `lsmod.py`, `lsof.py`, `malware/check_afinfo.py`, `malware/check_creds.py`, `malware/check_modules.py`, `malware/check_syscall.py`, `malware/hidden_modules.py`, `malware/keyboard_notifiers.py`, `malware/malfind.py`, `malware/modxview.py`, `malware/netfilter.py`, `malware/process_spoofing.py`, `malware/tty_check.py`, `module_extract.py`, `mountinfo.py`, `pagecache.py`, `pidhashtable.py`, `proc.py`, `psaux.py`, `pscallstack.py`, `pslist.py`, `psscan.py`, `pstree.py`, `ptrace.py`, `sockscan.py`, `sockstat.py`, `tracing/ftrace.py`, `tracing/perf_events.py`, `tracing/tracepoints.py`, `vmaregexscan.py`, `vmayarascan.py` (all under `volatility3/framework/plugins/linux/`) |
| Version and API notes | `volatility3/framework/constants/_version.py`, `API_CHANGES.md` |
| Tests and CI | `test/README.md`, `test/conftest.py`, `.github/workflows/stale.yml`, `.github/workflows/test.yaml` |
| Documentation | `README.md` |

`bash.py` includes the 2026-12-04 change that skips a task with unreadable memory instead of aborting the plugin, covered by `test/unit/linux/test_linux_bash_resilience.py`.

### 2.3 Modifications to PR #1088 files

For `volatility3/framework/layers/arm.py` and `volatility3/framework/automagic/linux.py`, only the diff against `5ee05ce7` is claimed: integration with the current Volatility 3 codebase, address-range handling and related fixes.

## Reproducing this scope

```sh
git fetch https://github.com/volatilityfoundation/volatility3.git 46d73b64286e6e828903647cc3d284e80724421a
git diff --name-status 46d73b64286e6e828903647cc3d284e80724421a -- . ':!uv.lock'

git fetch https://github.com/Abyss-W4tcher/volatility3.git 5ee05ce7b440c0d6a0d45f7f9a343b702c7b38e4
git diff 5ee05ce7b440c0d6a0d45f7f9a343b702c7b38e4 -- volatility3/framework/layers/arm.py volatility3/framework/automagic/linux.py
```

`uv.lock` is a generated dependency lock file and is not claimed.
