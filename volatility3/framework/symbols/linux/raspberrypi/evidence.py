# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Typed, bounded Device Tree evidence; no renderer or plugin dependencies."""

import dataclasses
import logging
from typing import Dict, List, Optional, Set, Tuple

from volatility3.framework import interfaces
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework.symbols.linux.raspberrypi import devicetree

vollog = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class Property:
    """A captured property; None means an unreadable value, not an empty value."""

    path: str
    name: str
    node_address: int
    property_address: int
    value_address: int
    length: int
    raw: Optional[bytes]


@dataclasses.dataclass
class Snapshot:
    """Per-run evidence. Incomplete nodes cannot establish missing properties."""

    properties: Dict[Tuple[str, str], Property]
    nodes: Set[str]
    incomplete: Set[str]
    complete: bool

    def raw(self, path: str, name: str) -> Optional[bytes]:
        """Return captured bytes, or None for absent/unreadable evidence."""
        prop = self.properties.get((path, name))
        return prop.raw if prop is not None else None

    def strings(self, path: str, name: str) -> Optional[List[str]]:
        """Decode a binding-defined ASCII string list without guessing encodings."""
        raw = self.raw(path, name)
        if raw is None:
            return None
        if not raw.endswith(b"\0"):
            vollog.warning("Unterminated DT string at %s:%s", path, name)
            return None
        try:
            return raw[:-1].decode("ascii", errors="strict").split("\0")
        except UnicodeDecodeError:
            vollog.warning("Non-ASCII DT string at %s:%s", path, name)
            return None

    def text(self, path: str, name: str) -> Optional[str]:
        """Return a single DT string, preserving a legitimate empty string."""
        values = self.strings(path, name)
        if values is None:
            return None
        if len(values) != 1:
            vollog.warning("Expected one DT string at %s:%s", path, name)
            return None
        return values[0]

    def integer(self, path: str, name: str, *, size: int = 4) -> Optional[int]:
        """Decode a binding-defined big-endian integer of the exact width."""
        raw = self.raw(path, name)
        if raw is None:
            return None
        if len(raw) != size:
            vollog.warning("Invalid DT integer width at %s:%s", path, name)
            return None
        return int.from_bytes(raw, "big")

    def status(self, path: str) -> Tuple[Optional[str], Optional[bool]]:
        """Return raw status and binding-defined availability, keeping uncertainty."""
        if path not in self.nodes:
            return None, None
        if (path, "status") not in self.properties:
            # DTSpec defaults only when the node's property list was fully read.
            return None, None if path in self.incomplete else True
        value = self.text(path, "status")
        return value, None if value is None else value in ("ok", "okay")

    def is_pi(self) -> bool:
        """Require an unambiguous root compatible property naming Raspberry Pi."""
        compatible = self.strings("/", "compatible")
        return bool(
            compatible and any(v.startswith("raspberrypi,") for v in compatible)
        )


class DeviceTree(interfaces.configuration.VersionableInterface):
    """Shared capture reader; keeps symbol-driven traversal independent of UI."""

    _version = (1, 0, 0)

    @classmethod
    def collect(
        cls,
        context: interfaces.context.ContextInterface,
        module_name: str,
        *,
        max_nodes: int = raspberrypi.MAX_NODES,
        max_properties: int = raspberrypi.MAX_PROPERTIES,
        max_value: int = raspberrypi.MAX_VALUE,
    ) -> Snapshot:
        """Read bounded kernel objects; log partial reads and retain valid siblings.

        Raises:
            SymbolError: The kernel lacks the required DT symbols/types.
            ValueError: A bound is invalid or the root pointer is null.
        """
        if min(max_nodes, max_properties, max_value) <= 0:
            raise ValueError("Device Tree bounds must be positive")
        kernel = context.modules[module_name]
        layer = context.layers[kernel.layer_name]
        root = int(kernel.object_from_symbol("of_root"))
        if not root:
            raise ValueError("of_root is NULL")
        snapshot = Snapshot({}, set(), set(), True)
        duplicate_nodes = set()
        for node, path, address, status in devicetree.DeviceTree._walk_nodes(
            kernel, root, max_nodes
        ):
            if node is None:
                vollog.warning("DT traversal at %#x: %s", address, status)
                snapshot.complete = False
                snapshot.incomplete.add(path)
                continue
            if path in snapshot.nodes:
                vollog.warning("Duplicate DT node path: %s", path)
                duplicate_nodes.add(path)
                snapshot.incomplete.add(path)
                snapshot.complete = False
                continue
            snapshot.nodes.add(path)
            for (
                prop_address,
                name,
                value_address,
                length,
                raw,
                status,
            ) in devicetree.DeviceTree._read_properties(
                kernel, layer, node, max_properties, max_value
            ):
                key = (path, name)
                if status != "ok":
                    vollog.warning("DT property at %s:%s: %s", path, name, status)
                    snapshot.incomplete.add(path)
                    snapshot.complete = False
                if not name:
                    continue
                if key in snapshot.properties:
                    vollog.warning("Duplicate DT property: %s:%s", path, name)
                    snapshot.properties[key] = dataclasses.replace(
                        snapshot.properties[key], raw=None
                    )
                    snapshot.incomplete.add(path)
                    snapshot.complete = False
                    continue
                snapshot.properties[key] = Property(
                    path,
                    name,
                    address,
                    prop_address,
                    value_address,
                    length,
                    raw if status == "ok" else None,
                )
        for key, prop in list(snapshot.properties.items()):
            if key[0] in duplicate_nodes:
                snapshot.properties[key] = dataclasses.replace(prop, raw=None)
        return snapshot

    @classmethod
    def eeprom(
        cls,
        context: interfaces.context.ContextInterface,
        module_name: str,
        *,
        snapshot: Snapshot,
        max_size: int = raspberrypi.MAX_EEPROM,
    ) -> Optional[Tuple[str, int, bytes]]:
        """Read the declared blconfig physical range without padding or text guesses.

        Missing aliases return None. Ambiguous metadata raises ValueError;
        unreadable physical bytes raise InvalidAddressException.
        """
        path = snapshot.text("/aliases", "blconfig")
        if path is None:
            return None
        if (
            max_size <= 0
            or not path.startswith("/reserved-memory/")
            or len(path.split("/")) != 3
        ):
            raise ValueError("Unsupported EEPROM alias or size bound")
        if path in snapshot.incomplete or "/reserved-memory" in snapshot.incomplete:
            raise ValueError("Incomplete EEPROM metadata")
        compatible = snapshot.strings(path, "compatible") or []
        if "raspberrypi,bootloader-config" not in compatible:
            raise ValueError("Unexpected EEPROM compatible")
        if snapshot.raw("/reserved-memory", "ranges") != b"":
            raise ValueError("Unsupported EEPROM address translation")
        address_cells = snapshot.integer("/reserved-memory", "#address-cells")
        size_cells = snapshot.integer("/reserved-memory", "#size-cells")
        if address_cells not in (1, 2) or size_cells not in (1, 2):
            raise ValueError("Unsupported EEPROM cell widths")
        raw = snapshot.raw(path, "reg")
        if raw is None or len(raw) != 4 * (address_cells + size_cells):
            raise ValueError("Missing or multiple EEPROM ranges")
        address = int.from_bytes(raw[: 4 * address_cells], "big")
        size = int.from_bytes(raw[4 * address_cells :], "big")
        if not 0 < size <= max_size or address + size > 1 << 64:
            raise ValueError("Invalid EEPROM range")
        kernel = context.modules[module_name]
        layer = context.layers[kernel.layer_name]
        physical_name = layer.config.get("memory_layer")
        if not physical_name or physical_name not in context.layers:
            raise ValueError("Physical memory layer unavailable")
        data = context.layers[physical_name].read(address, size, pad=False)
        if len(data) != size:
            raise ValueError("Short EEPROM read")
        return path, address, data
