# Raspberry Pi plugins

Eight plugins analyze captured Device Tree and gpiolib evidence. They require matching kernel symbols and a supported memory layer; the tested physical hardware remains Raspberry Pi 4. The plugin names are unchanged; implementations now live in `volatility3/plugins/linux/rpi`. The shared readers now live in `volatility3.framework.symbols.linux.raspberrypi` and do not import plugins or renderer types.

## Run a plugin

From the repository root:

```sh
uv sync --locked --python 3.12 --extra full
uv run --no-sync python vol.py -s symbols -f /path/to/memory.lime linux.rpi.model.Model
uv run --no-sync python vol.py -s symbols -f /path/to/memory.lime -r json linux.rpi.gpio.Gpio
```

All columns are stable across options. Booleans, numbers, addresses and timestamps retain their types; unavailable values use Volatility absent-value objects (JSON null). Empty strings, empty byte properties and numeric zero remain valid evidence. Diagnostics go to logging, not fabricated data rows. Check stderr and the command exit status when interpreting empty or partial output.

## Plugins and evidence

| Plugin | Evidence and principal fields |
| --- | --- |
| `linux.rpi.rpi.Rpi` | Captured DT properties with full `RawHex`; separate `NodeVirtual`, `PropertyVirtual`, `ValueVirtual` and `ValuePhysical` columns. A declared blconfig region is recovered from physical memory without padding. Arbitrary property bytes are not guessed to be strings or integers. |
| `linux.rpi.model.Model` | Verbatim `Board`, one `Compatible` value per row, separate string and numeric serial sources, raw `RevisionCode`, numeric `RAMBytes`, documented manufacturer/SoC/type fields. Unknown codes remain available in raw form. Legacy revision codes with ambiguous RAM do not get an invented size. |
| `linux.rpi.boot.Boot` | Numeric `BootMode` and `Partition`, named `BootMedia`, boolean `TryBoot` plus `TryBootRaw`, exact `OSPrefix` and `BootArgs`. Boot arguments are not retokenized into an asserted root filesystem. |
| `linux.rpi.interfaces.Interfaces` | One compatible/alias per row with path, controller, raw `DTStatus`, boolean `Available`/`ParentsAvailable`, and `USBMode`. Configuration does not prove driver binding or electrical activity. |
| `linux.rpi.console.Console` | Raw firmware stdout, its binding-resolved target, raw compatible/status and availability, plus exact `BootArgs`. Boot arguments are not interpreted as a list of active consoles. |
| `linux.rpi.firmware.Firmware` | Full firmware version, UTC datetime build/update fields and their raw integers, U-Boot version, a physical UEFI table address and raw warning bytes. Timeline events describe firmware build/update times, never inferred system boot time. |
| `linux.rpi.dtchanges.DtChanges` | Raw differences between retained FDT and live DT with value addresses. `MatchesGeneratedName` flags a structural pattern, not authenticated provenance. All differences are included. Incomplete input raises an error; a complete equal comparison yields zero rows. |
| `linux.rpi.gpio.Gpio` | All descriptors with typed `Requested`, `Output`, `ActiveLow`, raw flags, virtual descriptor address and consumer layout. Unrequested direction/polarity is absent, not current hardware state. Confirmed Pi 4 BCM2711 mappings alone receive a physical header pin. |

## Bounds and uncertainty

DT traversal defaults to 16,384 nodes, 1,024 properties per node and 65,536 bytes per property. EEPROM recovery is capped at 65,536 bytes. GPIO defaults to 64 devices, 4,096 lines per device and 1,024 bytes per string. These are configurable defensive budgets against corrupt lists/allocations, not assumptions about kernel structure sizes. FDT allocation and nesting budgets are 16 MiB and 256 levels.

Kernel nodes, properties, descriptors and label layouts are read through matching ISF types. The fixed FDT wire layout is declared in `symbols/generic/fdt.json`, independently of host/kernel endianness. Cycles, duplicate paths/properties, malformed values and unavailable memory are diagnosed. Readable siblings remain available; a partial DT is not used to infer equality or absence in DtChanges.

No output is an integrity or malware verdict. Retained FDT is not an authenticated baseline. GPIO is cached kernel state, not a voltage reading. Physical EEPROM recovery and substantive DT-change positive cases retain the validation limitations described in [TESTING.md](TESTING.md).

## Migration from the previous output

- `--details`, `--include-generated`, GPIO `--all` and GPIO `--chip` are accepted temporarily with deprecation warnings when supplied. They no longer change columns or suppress records. Use the standard CLI filters/column hiding instead.
- `--allow-generic` still opts Rpi/Gpio into analysis without established Pi identity. It is an analysis-scope choice, not a display option.
- `Status`, summary rows, human-formatted numbers and inline diagnostic text are removed from current plugin output. Addresses with different spaces no longer share a column.
- Model emits a row for each compatible value and preserves the original model string. Interfaces may emit multiple rows for a node's compatible/alias values. Count evidence by its keys, not by the old row count.
- DtChanges includes generated-name-pattern matches by default; an equal comparison has no synthetic `No changes` row. Always inspect diagnostics before interpreting zero rows.
- Existing public tuple/string helpers remain importable from their original modules. They emit deprecation warnings and preserve their return contracts until at least 2027-12-04. These compatibility implementations are isolated under `_legacy`; current plugins do not use them for output.
- Old examples and historical counts are archived in [the previous output catalog](doc/rpi-output-v1.md). Saved JSON from that schema must not be compared byte-for-byte with the new output.

The new separately versioned reader entry points are `evidence.DeviceTree.collect(context, module_name, ...)`, `evidence.DeviceTree.eeprom(context, module_name, ...)`, `gpio.Gpio.records(context, module_name, ...)` and `fdt.Fdt.read(context, layer_name, offset)`. Pure interpretation takes an explicit per-run `Snapshot`.
