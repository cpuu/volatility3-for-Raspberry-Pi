# Memory dump samples

Two memory samples are planned for submission to the Volatility Plugin Contest 2026 and will be made public after judging is complete. Both are **uncompressed LiME** captures, each in its own folder with its ISF, capture-time references, analysis output and checksums:

| Folder | Purpose |
| --- | --- |
| `01-ubuntu26-gpio-demo/` | [Representative GPIO and Linux forensic demo](#representative-gpio-and-linux-forensic-demo): Pi plugins, GPIO, processes, sockets and file recovery |
| `02-raspberrypios-bash-demo/` | [Bash history demo](#bash-history-demo): six controlled Bash commands on Raspberry Pi OS with a custom kernel and 39-bit virtual addresses |

Eight additional samples are listed below as original Snappy-compressed AVML files. Sizes are rounded decimal GB (1 GB = 1,000,000,000 bytes).

## Representative GPIO and Linux forensic demo

| Field | Recorded value |
|---|---|
| Capture date | 2026-11-19 |
| Distribution | Ubuntu 26.04.1 LTS, AArch64 |
| Board | Raspberry Pi 4 Model B Rev 1.4, 8 GB |
| Kernel / page size | `7.0.0-1023-raspi` / 4,096 bytes |
| Kernel Build ID | `e1460768fbd96b9063864daf8330650751eb2f09` |
| Acquisition | AVML 0.21.0, `/proc/kcore`, uncompressed LiME |
| Filename / size | `RPi4-Ubuntu26-Aarch64-7-1023.lime` / 8,443,150,080 bytes (8.44 GB) |
| Checksum file | `RPi4-Ubuntu26-Aarch64-7-1023.lime.sha256` |
| SHA-256 | `bc195a3b0232aa1020ddb396a45750cc30d5bddd249344e8d316dbc876c157d9` |
| ISF | [`ubuntu-7.0.0-1023-raspi-arm64.json.xz`](symbols/linux/ubuntu-7.0.0-1023-raspi-arm64.json.xz) |
| ISF SHA-256 | `07e46196ade1e3f73c5ca2c1a841db1f6f308007af02ea2314dcc6573972f708` |
| Availability | Planned contest submission; public release after judging |

Pi and Mac SHA-256 values matched. The submission package contains, next to the dump and its ISF:

| File | Content |
| --- | --- |
| `before.json`, `after.json` | Capture-time reference state recorded on the Pi before and after GPIO reconfiguration: processes, marker file, sockets and GPIO lines |
| `analysis/` | JSON output and stderr of 17 Volatility commands run on the dump, the exact commands in `analysis/COMMANDS.txt`, and the page extracted by Maps in `analysis/maps/` |
| `EVIDENCE-SHA256SUMS` | SHA-256 of every file above, including the dump; verify with `sha256sum -c EVIDENCE-SHA256SUMS` |

Verified artifacts: gpio-sim controller `volab-userspace-20261112`, with all eight simulated lines and the consumer labels of the six in use; board model; 229 enumerated processes and the controlled `sudo 5867 → python3 5905 → gpio-user 5920 / avml 5922` chain; Python's localhost LISTEN/ESTABLISHED endpoints on ports 48791/51386; SSH listener ownership; the marker file's PID/FD/path/inode; and its 39-byte content recovered with `linux.proc.Maps`, with SHA-256 `4aecf752c1098b10e5db0a7e804867aa2ab5fd8e5ac427c761ca8da487d7b49c` matching the live reference.

## Bash history demo

| Field | Recorded value |
|---|---|
| Capture date | 2026-11-11 |
| Distribution | Raspberry Pi OS 64-bit (Debian 13 / Trixie), AArch64 |
| Board | Raspberry Pi 4 Model B Rev 1.4, 8 GB |
| Kernel / page size | `6.18.60-rpt-rpi-v8-volab` (custom DWARF build) / 4,096 bytes, 39-bit virtual addresses |
| Kernel Build ID | `3a42005ed29aa5b93fdc29fd9aefce3f3a399623` |
| Acquisition | AVML 0.21.0, `/proc/kcore`, Snappy-compressed AVML converted to LiME |
| Filename / size | `RPi4-RaspberryPiOS-Aarch64-6.18.60.lime` / 8,443,150,080 bytes (8.44 GB) |
| Checksum file | `RPi4-RaspberryPiOS-Aarch64-6.18.60.lime.sha256` |
| SHA-256 | `503f00563a5a6cf90800b1ff4e041caedcd8d802196dd36a177342683da93809` |
| Source AVML SHA-256 | `c5daccbe3f46835f73a744fae52419373b4c9dcc900ab9bade166f844eaac22d` (listed below) |
| ISF | [`raspberrypios-6.18.60-rpt-rpi-v8-arm64.json.xz`](symbols/linux/raspberrypios-6.18.60-rpt-rpi-v8-arm64.json.xz) |
| ISF SHA-256 | `12df63cfddd6b51e50217cda6dc8034d9bb6f3fda4e53c0a944147b1770fbf01` |
| Availability | Planned contest submission; public release after judging |

The submission package contains, next to the dump and its ISF:

| File | Content |
| --- | --- |
| `reference/bash/expected.json` | The six commands sent to an interactive Bash (PID 2015, parent 2014) and their send/complete times |
| `reference/bash/history-after.txt` | That shell's own `history -w` output, with epoch timestamps, written after acquisition |
| `reference/bash/terminal.log` | The terminal transcript |
| `reference/bash/scenario.py` | The script that ran the shell and commands |
| `analysis/` | JSON output and stderr of 13 Volatility commands, with the exact commands in `analysis/COMMANDS.txt` |
| `EVIDENCE-SHA256SUMS` | SHA-256 of every file above, including the dump |

Verified artifacts: Bash recovers all six controlled commands from PID 2015, with command text and timestamps matching `reference/bash/expected.json` and `history-after.txt` to the second.

## Eight additional compressed AVML captures

| Distribution | Kernel | Capture date (KST) | Size (GB) | SHA-256 |
|---|---|---|---:|---|
| Ubuntu 24.04.5 LTS | 6.8.0-1064-raspi | 2026-11-10 | 6.40 | `387bad4bbdc47618ecf3ae642d4a0e1df5461ea3e8e49b0c8507a34a3d51db03` |
| Ubuntu 24.04.5 LTS | 6.8.0-1068-raspi | 2026-11-10 | 6.48 | `d7f3c905115610fce465d0f92a094442fabc1259a272ef306194589fffd77b4a` |
| Ubuntu 24.04.5 LTS | 6.17.0-1021-raspi | 2026-11-10 | 6.35 | `57e211ea93c2f80361ad0d0b200c8fb8366e14845afe9f4382e55bf23547810a` |
| Ubuntu 24.04.5 LTS | 7.0.0-1023-raspi | 2026-11-10 | 6.42 | `c99672c9b85fbe26884080f6ad40029d1b7d628860b0b49b7624b58c3e9a95e7` |
| Ubuntu 26.04.1 LTS | 7.0.0-1017-raspi | 2026-11-12 | 3.73 | `068a0116e49bfeb7dd50b7aec2041d88cc99d8ca3cab6af207df647059309442` |
| Raspberry Pi OS 64-bit (Debian 13 / Trixie) | 6.18.60-rpt-rpi-v8-volab | 2026-11-11 | 2.09 | `c5daccbe3f46835f73a744fae52419373b4c9dcc900ab9bade166f844eaac22d` (submitted as LiME in `02-raspberrypios-bash-demo/`) |
| Kali Linux 2026.3 | 6.12.34-kali-rpi-v8 | 2026-11-11 | 3.20 | `2a55bb273bbd65a47dc3ce56a405d417338a89d425bde864ee15b9fb9cc29696` |
| Fedora 45 Server | 7.2.11-300.fc45.aarch64 | 2026-11-11 | 1.05 | `10ce77b5acad954d65f0466aab6906913198cd5e6720831954955273365b9a49` |

Apart from the Raspberry Pi OS capture submitted as the Bash history demo, these compressed captures are not hosted directly in this repository due to their size. To request access, email [cpuu@korea.ac.kr](mailto:cpuu@korea.ac.kr), and I will arrange a way to share the requested files. After downloading, verify that each file's SHA-256 matches the value above before using it.

The README examples use the two uncompressed demos above. For an earlier compressed capture, use the matching ISF and, if needed, convert it to LiME using the `avml convert` command in AVML 0.21.0.
