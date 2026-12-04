# Contributions

This fork is maintained by [Jaeyou Park (cpuu)](https://github.com/cpuu). It builds on Volatility 3 and Abyss-W4tcher's experimental AArch64 support. The contribution is the integration, analysis fixes, Raspberry Pi artifacts and validation described below.

Setup and examples remain in [README](README.md); test conditions and known limitations remain in [TESTING](TESTING.md).

## AI assistance and review scope

AI coding tools assisted development, test authoring, documentation and review of this project. AI-generated changes require the same source review and evidence as other contributions; passing synthetic tests alone does not establish forensic correctness. The evidence matrix in [TESTING](TESTING.md#evidence-matrix) distinguishes physical capture references, synthetic checks and saved-output regression comparisons. This disclosure does not claim that every line has received independent human review.

This repository is an integrated contest submission, not a single upstream pull request. The inherited framework, original AArch64 implementation and adopted Kmsg fix are credited below; they are not claimed as newly authored work. [Upstream readiness](#upstream-readiness) records the remaining differences from the proposed contributor guidelines.

## Inherited foundations

- [Volatility 3](https://github.com/volatilityfoundation/volatility3): framework, existing Linux plugins, object and symbol APIs. The integration basis is upstream commit [`46d73b64`](https://github.com/volatilityfoundation/volatility3/commit/46d73b64286e6e828903647cc3d284e80724421a), checked on 2026-11-25.
- [Abyss-W4tcher's AArch64 implementation, PR #1088](https://github.com/volatilityfoundation/volatility3/pull/1088), based on [`5ee05ce7`](https://github.com/Abyss-W4tcher/volatility3/commit/5ee05ce7b440c0d6a0d45f7f9a343b702c7b38e4): original architecture support.
- [AVML](https://github.com/microsoft/avml) and [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) are external acquisition and symbol-generation tools, not tools authored by this project.
- Kmsg newest-record recovery and its unit tests are adopted from **ricardojrdez**'s [PR #2101](https://github.com/volatilityfoundation/volatility3/pull/2101), still unmerged when incorporated on 2026-11-16.

## ICLA scope

Only this fork's own work is donated under the maintainer's Volatility Foundation Individual Contributor License Agreement: the new files marked "Donated under VFI Individual Contributor Licensing Agreement", and, in files inherited from Volatility 3 or PR #1088, only the changes made after the baselines above (`git diff 46d73b64 HEAD`; for `layers/arm.py` and `automagic/linux.py`, the diff against `5ee05ce7`). Everything else is inherited and keeps its original notices and the Volatility Software License: unchanged Volatility 3 code, including tests relocated from upstream `test/` and `README.upstream.md`; the PR #1088 code; the PR #2101 Kmsg loop and test module, marked "Submitted on behalf of a third-party: ricardojrdez"; the ISFs under `symbols/linux/`, generated with dwarf2json; and `uv.lock`.

## Work added in this fork

| Area | Contribution |
| --- | --- |
| Integration | The AArch64 support proposed in [PR #1088](https://github.com/volatilityfoundation/volatility3/pull/1088) in 2024 had received no further commits after October 2024 as of this integration. This project adapted that work to the current Volatility 3 codebase, incorporating the latest official release, [v2.28.2](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2), and subsequent upstream development changes checked on 2026-11-25, through architecture declarations and plugin or shared-core fixes. See [coverage](TESTING.md#coverage) for the breakdown of existing implementations. |
| Analysis fixes | Address-range handling, PID bounds, kernel-thread attribution, kallsyms decoding, syscall analysis, socket candidates, sparse-memory page conversion, module reconstruction and framebuffer decoding. Bash skips a process whose memory cannot be read, such as one created during live acquisition, instead of aborting the whole plugin. Interfaces no longer treats the `/aliases` node's own `name` and `phandle` properties as alias definitions. Changes to shared code can benefit several plugins. |
| New Raspberry Pi plugins | **Developed eight new Raspberry Pi-specific plugins in this repository:** Rpi, Model, Boot, Interfaces, Console, Firmware, DtChanges and Gpio. They recover and interpret Device Tree properties, board identity, boot configuration, peripheral and console settings, firmware metadata, retained-boot-FDT differences, and GPIO consumer/configuration state. Several share a common DT reader. See the [catalog](RPI_PLUGINS.md). |
| Validation | Acquired physical Pi 4 captures across the documented distributions, generated matching ISFs, and compared selected results with capture-time references and controlled fixtures. Existing regression runs measure consistency separately from correctness. |

Four representative fixes provide focused before/after comparison points:

| Existing capability | Change introduced here |
| --- | --- |
| Bash history recovery | Preserve full configured ARM64 user-address ranges and enable the existing Bash plugin. |
| Process scanning | Correct PID bounds and enable AArch64 scanning. |
| Socket scanning | Reject unresolved candidates and deduplicate actual socket addresses rather than a placeholder; enable AArch64. |
| Cached-file recovery | Resolve ARM64 sparse-memory `struct page` addresses, enabling existing InodePages/RecoverFs code to recover resident file contents. |

## Boundaries

Hardware evidence covers one physical Pi 4. GPIO reports consumer labels and cached request/configuration state; controlled userspace lifecycle experiments used gpio-sim on Pi and QEMU. EEPROM configuration recovery and substantive DT-change positive cases have synthetic coverage.

## Upstream readiness

Reviewed against [PR #2110](https://github.com/volatilityfoundation/volatility3/pull/2110), head `98426cef5bf15760b09d8e964349b5824a51de0e`, on 2026-12-04. It was open and unmerged. The test conventions also reference the ongoing [#2118 discussion](https://github.com/volatilityfoundation/volatility3/issues/2118). These proposals are not a certification or a separate contest eligibility rule.

The code has now been refactored against that review snapshot:

- Pi plugin implementations now live in `volatility3/plugins/linux/rpi` while retaining their CLI/import names. They no longer inherit from another plugin to share behavior. They use separately versioned evidence readers with explicit context/module/layer inputs and declared requirements.
- Output uses stable typed columns and absent values, preserves full raw bytes, separates physical and virtual addresses, and logs diagnostics. Firmware timestamps are datetimes with timeline support. Boot arguments remain verbatim; generated-name matches are not hidden or asserted to have authenticated provenance.
- FDT structures are declared in an ISF and parsed through Volatility objects. Existing public helper contracts are retained as deprecated compatibility APIs until at least 2027-12-04.
- Unit tests are grouped under `test/unit/`, unittest assertion classes have been converted to pytest, and new Pi integration fixtures build real byte layers and symbol objects. Unit tests require no `--volatility`; image tests retain their separate invocation.
- The fork version is 2.29.0 with its API transition documented in API_CHANGES.md. This is not an upstream release number or a claim of upstream approval.

An upstream contribution still needs per-change duplicate-PR research, a rebase onto the then-current `develop`, and small reviewable PRs: shared groundwork first, then plugins individually. Inherited #1088/#2101 work must remain attributed. The deprecated compatibility implementations intentionally retain their old tuple/string behavior; they are not used as the current output contract. These changes do not replace human review, establish forensic correctness for every possible capture, or guarantee acceptance.

## Submission case

This project adapts Linux memory-forensic capabilities to the tested ARM64 captures and adds Raspberry Pi configuration analysis. Four controlled comparisons demonstrate the recovery improvements:

| Capability | Change | Result without → with the fix |
| --- | --- | --- |
| Bash history recovery | ARM64 user-address-range handling | 0/6 → 6/6 known entries, matching PID, process name and timestamps to the second |
| Process scanning | PsScan PID bounds | 105/144 → 144/144 stable reference PID/PPID pairs; PID 171671 recovered |
| Cached-file recovery | ARM64 sparse-memory page conversion | Error and 0 bytes → 2,135 bytes, exactly matching the reference file |
| Socket scanning | Candidate handling and deduplication | Exception → all ten controlled endpoints found once each |

Each comparison used the same memory dump and symbols, comparing the integrated implementation with a version in which the relevant fix was reversed while ARM64 support remained enabled.

The Raspberry Pi plugins recover and interpret Device Tree properties, compare retained boot-time FDT with the live Device Tree, and recover GPIO consumer labels and cached configuration from gpiolib descriptors. The [representative sample](DUMP_SAMPLES.md#representative-gpio-and-linux-forensic-demo) demonstrates board identification, GPIO state, processes, sockets and file artifacts, including 39 bytes recovered through Maps with a matching reference SHA-256. The [evidence matrix](TESTING.md#evidence-matrix) documents the validation method for each capability.
