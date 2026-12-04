# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Shared bounded Device Tree traversal and Raspberry Pi interface decoding."""

import logging
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, deprecation
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework.objects import utility


vollog = logging.getLogger(__name__)


class DeviceTree(interfaces.configuration.VersionableInterface):
    """Traversal helpers shared by the Raspberry Pi plugin family."""

    _version = (1, 1, 0)

    @classmethod
    def _string(cls, pointer: interfaces.objects.ObjectInterface) -> str:
        return utility.pointer_to_string(
            pointer, raspberrypi.MAX_STRING, errors="strict", encoding="ascii"
        )

    @classmethod
    def _walk_nodes(
        cls, kernel: interfaces.context.ModuleInterface, root: int, limit: int
    ) -> Iterator[Tuple[Optional[interfaces.objects.ObjectInterface], str, int, str]]:
        """Iterative bounded traversal; shared/cyclic links are explicitly diagnosed."""
        seen = set()
        stack = [(root, "/", True)]
        while stack:
            address, parent, is_root = stack.pop()
            if address in seen:
                yield None, parent, address, "node-cycle-or-shared-link"
                continue
            if len(seen) >= limit:
                yield None, parent, address, "node-limit-reached"
                return
            seen.add(address)
            try:
                node = kernel.object("device_node", offset=address, absolute=True)
                if is_root:
                    path = "/"
                else:
                    name = cls._string(node.full_name)
                    # full_name is a basename in newer kernels, an absolute path in older ones.
                    path = (
                        name
                        if name.startswith("/")
                        else parent.rstrip("/") + "/" + name
                    )
                yield node, path, address, "ok"
                sibling = int(node.sibling)
                child = int(node.child)
                if sibling:
                    stack.append((sibling, parent, False))
                if child:
                    stack.append((child, path, False))
            except (exceptions.InvalidAddressException, UnicodeError):
                yield None, parent, address, "unreadable-node-or-links"

    @classmethod
    def _read_properties(
        cls,
        kernel: interfaces.context.ModuleInterface,
        layer: interfaces.layers.DataLayerInterface,
        node: interfaces.objects.ObjectInterface,
        limit: int,
        max_value: int,
    ) -> Iterator[Tuple[int, str, int, int, bytes, str]]:
        seen = set()
        try:
            address = int(node.properties)
        except (exceptions.InvalidAddressException, UnicodeError):
            yield 0, "", 0, 0, b"", "unreadable-property-head"
            return
        while address:
            if address in seen:
                yield address, "", 0, 0, b"", "property-cycle"
                return
            if len(seen) >= limit:
                yield address, "", 0, 0, b"", "property-limit-reached"
                return
            seen.add(address)
            try:
                prop = kernel.object("property", offset=address, absolute=True)
                next_address = int(prop.next)
            except (exceptions.InvalidAddressException, UnicodeError):
                yield address, "", 0, 0, b"", "unreadable-property-link"
                return
            name, length, value_address = "", 0, 0
            try:
                name = cls._string(prop.name)
                length = int(prop.length)
                value_address = int(prop.value)
                if length < 0 or length > max_value:
                    yield (
                        address,
                        name,
                        value_address,
                        length,
                        b"",
                        "invalid-or-oversized-length",
                    )
                elif length and not value_address:
                    yield (
                        address,
                        name,
                        value_address,
                        length,
                        b"",
                        "null-value-pointer",
                    )
                else:
                    data = (
                        layer.read(value_address, length, pad=False) if length else b""
                    )
                    yield address, name, value_address, length, data, "ok"
            except (exceptions.InvalidAddressException, UnicodeError):
                yield address, name, value_address, length, b"", "unreadable-property"
            address = next_address

    @classmethod
    @deprecation.method_being_removed(
        "Use evidence.DeviceTree.collect(context, module_name).", "2027-12-04"
    )
    def walk_nodes(
        cls, kernel: interfaces.context.ModuleInterface, root: int, limit: int
    ) -> Iterator[Tuple[Optional[interfaces.objects.ObjectInterface], str, int, str]]:
        """Compatibility traversal; preserves the existing public tuple contract."""
        return cls._walk_nodes(kernel, root, limit)

    @classmethod
    @deprecation.method_being_removed(
        "Use evidence.DeviceTree.collect(context, module_name).", "2027-12-04"
    )
    def read_properties(
        cls,
        kernel: interfaces.context.ModuleInterface,
        layer: interfaces.layers.DataLayerInterface,
        node: interfaces.objects.ObjectInterface,
        limit: int,
        max_value: int,
    ) -> Iterator[Tuple[int, str, int, int, bytes, str]]:
        """Compatibility property iterator; preserves the existing tuple contract."""
        return cls._read_properties(kernel, layer, node, limit, max_value)


# Preserve the existing import path for callers outside this plugin family.
INTERFACE_BINDINGS = raspberrypi.INTERFACE_BINDINGS


def interface_strings(raw: Optional[bytes]) -> Optional[List[str]]:
    """Strict DT string-list decoding; None denotes unreadable/malformed data."""
    if raw is None or not raw.endswith(b"\0"):
        return None
    try:
        parts = raw[:-1].decode("ascii").split("\0")
    except UnicodeDecodeError:
        return None
    if any(not p or any(ord(c) < 32 or ord(c) > 126 for c in p) for p in parts):
        return None
    return parts
