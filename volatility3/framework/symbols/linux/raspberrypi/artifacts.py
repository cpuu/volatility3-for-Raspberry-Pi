# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Binding-specific interpretation of captured Pi properties, with raw provenance."""

import datetime
import logging
from typing import Iterator, Optional, Tuple, Union

from volatility3.framework import interfaces
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework.symbols.linux.raspberrypi import evidence

vollog = logging.getLogger(__name__)
Value = Optional[Union[str, int, bool, datetime.datetime]]
Row = Tuple[Value, ...]

# Properties of the /aliases node itself rather than alias definitions.
_ALIAS_NODE_METADATA = frozenset({"name", "phandle", "linux,phandle"})


def _hex(raw: Optional[bytes]) -> Optional[str]:
    return None if raw is None else raw.hex()


def _parents_available(snapshot: evidence.Snapshot, path: str) -> Optional[bool]:
    """Aggregate ancestor availability without treating unreadable nodes as enabled."""
    states = []
    parent = path.rsplit("/", 1)[0] or "/"
    while True:
        states.append(snapshot.status(parent)[1])
        if parent == "/":
            break
        parent = parent.rsplit("/", 1)[0] or "/"
    return False if False in states else (None if None in states else True)


class Artifacts(interfaces.configuration.VersionableInterface):
    """Typed rows for Pi bindings; no renderer types or textual failure sentinels."""

    _version = (1, 0, 0)

    @classmethod
    def model(cls, snapshot: evidence.Snapshot) -> Iterator[Row]:
        """Report model text verbatim and independently decoded revision fields."""
        code = snapshot.integer("/system", "linux,revision")
        ram, maker, soc, board_type, revision = None, None, None, None, None
        if code is not None and code & (1 << 23):
            memory_code = (code >> 20) & 7
            ram = (256 * 1024 * 1024) << memory_code if memory_code < 7 else None
            if memory_code == 7:
                size = snapshot.integer("/chosen", "rpi-sdram-size-gbit")
                ram = size * 128 * 1024 * 1024 if size else None
            maker = raspberrypi.BOARD_MAKERS.get((code >> 16) & 15)
            soc = raspberrypi.BOARD_SOC.get((code >> 12) & 15)
            board_type = (code >> 4) & 255
            revision = code & 15
        board_name = raspberrypi.BOARD_TYPES.get(board_type)
        hardware_revision = None
        if code is not None and not code & (1 << 23):
            legacy = raspberrypi.OLD_BOARD_REVISIONS.get(code & 0xFFFF)
            if legacy is not None:
                board_name, hardware_revision, ram, maker = legacy
                soc = "BCM2835"
        serial_raw = snapshot.integer("/system", "linux,serial", size=8)
        serial_text = snapshot.text("/", "serial-number")
        compatibles = snapshot.strings("/", "compatible") or [None]
        for compatible in compatibles:
            yield (
                snapshot.text("/", "model"),
                compatible,
                serial_text,
                serial_raw,
                code,
                ram,
                maker,
                soc,
                board_type,
                revision,
                board_name,
                hardware_revision,
            )

    @classmethod
    def boot(cls, snapshot: evidence.Snapshot) -> Iterator[Row]:
        """Keep bootargs verbatim; do not reconstruct shell tokens or actual mounts."""
        path = "/chosen/bootloader"
        trial = snapshot.integer(path, "tryboot")
        if trial not in (None, 0, 1):
            vollog.warning("Unknown tryboot value: %d", trial)
        mode = snapshot.integer(path, "boot-mode")
        yield (
            mode,
            raspberrypi.BOOT_MODES.get(mode),
            snapshot.integer(path, "partition"),
            None if trial not in (0, 1) else bool(trial),
            trial,
            snapshot.text("/chosen", "os_prefix"),
            snapshot.text("/chosen", "bootargs"),
        )

    @classmethod
    def console(cls, snapshot: evidence.Snapshot) -> Iterator[Row]:
        """Resolve stdout aliases using DT bindings; bootargs remain unmodified."""
        source = (
            "stdout-path"
            if ("/chosen", "stdout-path") in snapshot.properties
            else "linux,stdout-path"
        )
        stdout = snapshot.text("/chosen", source)
        path = None
        if stdout is not None:
            target = stdout.split(":", 1)[0]
            path = (
                target if target.startswith("/") else snapshot.text("/aliases", target)
            )
            if path is not None and (not path.startswith("/") or ":" in path):
                vollog.warning("Invalid stdout alias target for %s", target)
                path = None
        status, available = snapshot.status(path) if path is not None else (None, None)
        compatibles = snapshot.strings(path, "compatible") if path is not None else None
        for compatible in compatibles or [None]:
            yield (
                stdout,
                path,
                source if stdout is not None else None,
                compatible,
                status,
                available,
                _parents_available(snapshot, path) if path else None,
                snapshot.text("/chosen", "bootargs"),
            )

    @classmethod
    def firmware(cls, snapshot: evidence.Snapshot) -> Iterator[Row]:
        """Return full strings and real UTC datetimes, explicitly firmware times."""
        path = "/chosen/bootloader"
        stamps = []
        for name in ("build-timestamp", "update-timestamp"):
            values = [
                snapshot.integer(path, key)
                for key in (name, name.replace("-", "_"))
                if (path, key) in snapshot.properties
            ]
            if not values or None in values or len(set(values)) != 1:
                if values:
                    vollog.warning(
                        "Invalid or conflicting firmware timestamp: %s", name
                    )
                stamps.extend((None, None))
            else:
                number = values[0]
                stamp = (
                    datetime.datetime.fromtimestamp(number, datetime.timezone.utc)
                    if number
                    else None
                )
                stamps.extend((stamp, number))
        address = snapshot.integer("/chosen", "linux,uefi-system-table", size=8)
        if address == 0:
            vollog.warning("Null UEFI system-table pointer")
            address = None
        yield (
            snapshot.text(path, "version"),
            *stamps,
            snapshot.text("/chosen", "u-boot,version"),
            address,
            _hex(snapshot.raw("/chosen", "user-warnings")),
        )

    @classmethod
    def interfaces(cls, snapshot: evidence.Snapshot) -> Iterator[Row]:
        """One compatible/alias per row; report DT configuration, not live activity."""
        aliases = {}
        for path, name in snapshot.properties:
            # The kernel recreates "name" for every unflattened node and may add
            # phandles; these are node metadata, not alias definitions.
            if path == "/aliases" and name not in _ALIAS_NODE_METADATA:
                target = snapshot.text(path, name)
                if target is not None and target.startswith("/"):
                    aliases.setdefault(target, []).append(name)
                elif target is not None:
                    vollog.warning(
                        "Invalid Device Tree alias target at /aliases:%s", name
                    )
        for path in sorted(snapshot.nodes | aliases.keys()):
            for compatible in snapshot.strings(path, "compatible") or [None]:
                binding = raspberrypi.INTERFACE_BINDINGS.get(compatible)
                if binding is None and path not in aliases:
                    continue
                # An alias is evidence even without a known controller binding.
                # Do not infer hardware type from an alias's spelling.
                kind, controller = binding if binding is not None else (None, None)
                status, available = snapshot.status(path)
                for alias in sorted(aliases.get(path, [])) or [None]:
                    yield (
                        path,
                        alias,
                        compatible,
                        kind,
                        controller,
                        status,
                        available,
                        _parents_available(snapshot, path),
                        snapshot.text(path, "dr_mode") if kind == "USB" else None,
                    )

    @classmethod
    def changes(cls, boot: evidence.Snapshot, live: evidence.Snapshot) -> Iterator[Row]:
        """Compare raw bytes, including synthesis-pattern matches; no integrity verdict.

        Incomplete trees raise ValueError so absence/equality is not inferred from
        failed acquisition. Empty output means no differences in these two trees.
        """
        if not boot.complete or not live.complete:
            raise ValueError("Cannot compare incomplete Device Trees")
        if not boot.is_pi() or not live.is_pi():
            raise ValueError("Raspberry Pi identity not established in both trees")
        for path in sorted(boot.nodes ^ live.nodes):
            yield (
                "NodeAdded" if path in live.nodes else "NodeRemoved",
                path,
                None,
                None,
                None,
                None,
                None,
                False,
            )
        for key in sorted(boot.properties.keys() | live.properties.keys()):
            old, new = boot.properties.get(key), live.properties.get(key)
            old_raw, new_raw = old.raw if old else None, new.raw if new else None
            if (old is not None and old_raw is None) or (
                new is not None and new_raw is None
            ):
                raise ValueError("Unreadable DT comparison property")
            if old_raw == new_raw:
                continue
            path, name = key
            kind = "Added" if old is None else "Removed" if new is None else "Modified"
            basename = path.rsplit("/", 1)[-1].rsplit("@", 1)[0]
            generated = (
                old is None
                and name == "name"
                and path in boot.nodes
                and new_raw == basename.encode("ascii") + b"\0"
            )
            yield (
                kind,
                path,
                name,
                _hex(old_raw),
                _hex(new_raw),
                old.value_address if old else None,
                new.value_address if new else None,
                generated,
            )
