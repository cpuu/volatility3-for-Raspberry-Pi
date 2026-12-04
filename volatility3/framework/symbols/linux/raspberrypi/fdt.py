# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""DTSpec v0.4 FDT parsing through Volatility ISF objects."""

from typing import List, Tuple, Set

from volatility3.framework import contexts, interfaces
from volatility3.framework.layers import physical
from volatility3.framework.symbols import intermed
from volatility3.framework.constants.linux import raspberrypi

DTCHANGES_MAX_FDT_SIZE = raspberrypi.FDT_MAX_SIZE
HEADER_FIELDS = (
    "magic",
    "totalsize",
    "off_dt_struct",
    "off_dt_strings",
    "off_mem_rsvmap",
    "version",
    "last_comp_version",
    "boot_cpuid_phys",
    "size_dt_strings",
    "size_dt_struct",
)


class _Reader:
    """Isolated byte layer for a fixed-format FDT, independent of host architecture."""

    def __init__(self, blob: bytes) -> None:
        self.context = contexts.Context()
        self.layer_name = self.context.layers.free_layer_name("fdt")
        self.context.layers.add_layer(
            physical.BufferDataLayer(self.context, "fdt", self.layer_name, blob)
        )
        self.table_name = intermed.IntermediateSymbolTable.create(
            self.context, "fdt", "generic", "fdt"
        )

    def object(self, name: str, offset: int) -> interfaces.objects.ObjectInterface:
        """Read a declared structure or integer at an FDT-relative byte offset."""
        return self.context.object(
            self.table_name + "!" + name, layer_name=self.layer_name, offset=offset
        )


def read_header(blob: bytes) -> Tuple[int, int, int, int, int, int]:
    reader = _Reader(blob)
    if len(blob) < 40:
        raise ValueError("Truncated FDT header")
    header = reader.object("fdt_header", 0)
    values = tuple(int(getattr(header, name)) for name in HEADER_FIELDS)
    magic, total, tree, strings, reserve, version, compatible, _, nstrings, ntree = (
        values
    )
    if magic != 0xD00DFEED:
        raise ValueError("Invalid FDT magic")
    if not 40 <= total <= DTCHANGES_MAX_FDT_SIZE:
        raise ValueError("FDT totalsize exceeds bounds")
    if version < 17 or compatible > 17:
        raise ValueError("Only version 17-compatible FDT headers are supported")
    for offset, size in ((tree, ntree), (strings, nstrings)):
        if offset < 40 or size > total or offset > total - size:
            raise ValueError("FDT block outside declared totalsize")
    if tree % 4 or ntree % 4 or reserve % 8 or not 40 <= reserve <= total - 16:
        raise ValueError("Invalid FDT alignment or reservation offset")
    if tree < strings + nstrings and strings < tree + ntree:
        raise ValueError("Overlapping FDT structure and strings blocks")
    return total, tree, strings, reserve, nstrings, ntree


def parse_blob(
    blob: bytes,
) -> Tuple[List[Tuple[str, str, int, bytes]], Set[str]]:
    """Return (node path, property, value offset, raw bytes), validating first."""
    total, tree, strings, reserve, nstrings, ntree = read_header(blob)
    if len(blob) != total:
        raise ValueError("FDT input size differs from totalsize")
    reader = _Reader(blob)
    limit = tree + ntree
    cursor = reserve
    while True:
        if cursor + 16 > total:
            raise ValueError("Unterminated FDT reservation map")
        if (cursor < limit and tree < cursor + 16) or (
            cursor < strings + nstrings and strings < cursor + 16
        ):
            raise ValueError("FDT reservation map overlaps another block")
        entry = reader.object("fdt_reserve_entry", cursor)
        address, length = int(entry.address), int(entry.length)
        cursor += 16
        if address == 0 and length == 0:
            break
    cursor = tree
    stack, rows, seen_nodes, seen_properties = [], [], set(), set()
    root_seen = False
    while cursor + 4 <= limit:
        token = int(reader.object("u32", cursor))
        cursor += 4
        if token == 1:  # FDT_BEGIN_NODE
            end = blob.find(b"\0", cursor, limit)
            if end < 0:
                raise ValueError("Unterminated FDT node name")
            name = blob[cursor:end].decode("ascii", errors="strict")
            if (
                "/" in name
                or (not stack and (root_seen or name))
                or (stack and not name)
            ):
                raise ValueError("Invalid FDT node nesting/name")
            if len(stack) >= raspberrypi.FDT_MAX_DEPTH:
                raise ValueError("FDT depth exceeds limit")
            stack.append(name)
            root_seen = True
            path = "/" + "/".join(stack[1:])
            if path in seen_nodes:
                raise ValueError("Duplicate FDT node")
            seen_nodes.add(path)
            cursor = (end + 4) & ~3
        elif token == 2:  # FDT_END_NODE
            if not stack:
                raise ValueError("Unbalanced FDT end node")
            stack.pop()
        elif token == 3:  # FDT_PROP
            if not stack or cursor + 8 > limit:
                raise ValueError("FDT property outside a node or truncated")
            entry = reader.object("fdt_property", cursor)
            length, nameoff = int(entry.length), int(entry.nameoff)
            cursor += 8
            if length > limit - cursor or nameoff >= nstrings:
                raise ValueError("FDT property exceeds block bounds")
            end = blob.find(b"\0", strings + nameoff, strings + nstrings)
            if end < 0:
                raise ValueError("Unterminated FDT property name")
            name = blob[strings + nameoff : end].decode("ascii", errors="strict")
            if not name or "/" in name:
                raise ValueError("Invalid FDT property name")
            path = "/" + "/".join(stack[1:])
            if (path, name) in seen_properties:
                raise ValueError("Duplicate FDT property")
            seen_properties.add((path, name))
            rows.append((path, name, cursor, blob[cursor : cursor + length]))
            cursor = (cursor + length + 3) & ~3
        elif token == 4:  # FDT_NOP
            continue
        elif token == 9:  # FDT_END
            if stack or not root_seen:
                raise ValueError("FDT ends before root is closed")
            return rows, seen_nodes
        else:
            raise ValueError(f"Unknown FDT token {token}")
    raise ValueError("Missing FDT_END token")


class Fdt(interfaces.configuration.VersionableInterface):
    """Capture reader for a bounded retained flattened Device Tree."""

    _version = (1, 0, 0)

    @classmethod
    def read(
        cls,
        context: interfaces.context.ContextInterface,
        layer_name: str,
        offset: int,
    ) -> Tuple[List[Tuple[str, str, int, bytes]], Set[str]]:
        """Read a validated FDT; value offsets in the result are blob-relative.

        Raises ValueError for malformed input and InvalidAddressException for
        unavailable memory. Reads never pad missing evidence.
        """
        layer = context.layers[layer_name]
        total, *_ = read_header(
            layer.read(offset, raspberrypi.FDT_HEADER_SIZE, pad=False)
        )
        return parse_blob(layer.read(offset, total, pad=False))
