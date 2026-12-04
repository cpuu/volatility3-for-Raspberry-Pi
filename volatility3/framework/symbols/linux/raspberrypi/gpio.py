# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Symbol-driven gpiolib evidence readers; raw flags are never pin voltages."""

import logging
from typing import Iterator, List, Optional, Tuple, Sequence, TypedDict

from volatility3.framework import exceptions, interfaces
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework.symbols.linux.raspberrypi import devicetree as common

vollog = logging.getLogger(__name__)
FLAG_NAMES = raspberrypi.FLAG_NAMES
PI4_HEADER = raspberrypi.PI4_HEADER


class Record(TypedDict):
    chip: str
    controller: Optional[str]
    offset: int
    name: Optional[str]
    consumer: Optional[str]
    flags: int
    address: int
    header: Optional[int]
    layout: str
    notes: List[str]


def read_string(
    layer: interfaces.layers.DataLayerInterface,
    address: int,
    limit: int = raspberrypi.MAX_STRING,
) -> Optional[str]:
    if not address:
        return None
    data = bytearray()
    for i in range(limit):
        raw = layer.read(address + i, 1, pad=False)
        if len(raw) != 1:
            raise ValueError("short GPIO string read")
        if raw == b"\0":
            if any(c < 32 or c > 126 for c in data):
                raise ValueError("non-printable GPIO string")
            return data.decode("ascii")
        data.extend(raw)
    raise ValueError("GPIO string exceeds limit or is unterminated")


def label_layout(kernel: interfaces.context.ModuleInterface) -> Tuple[int, str]:
    """Inspect the actual label member type; type existence alone is insufficient."""
    member = kernel.get_type("gpio_desc").child_template("label")
    subtype = member.vol.subtype.type_name.split("!")[-1]
    if subtype == "char":
        return 0, "char-pointer"
    if subtype == "gpio_desc_label":
        return kernel.get_type("gpio_desc_label").relative_child_offset(
            "str"
        ), "rcu-label"
    raise ValueError("Unsupported gpio_desc.label type: " + subtype)


def node_compatibles(
    kernel: interfaces.context.ModuleInterface,
    layer: interfaces.layers.DataLayerInterface,
    node: interfaces.objects.ObjectInterface,
) -> List[str]:
    values = []
    for _, name, _, _, raw, status in common.DeviceTree._read_properties(
        kernel, layer, node, 1024, 65536
    ):
        if status != "ok":
            raise ValueError("Incomplete DT properties: " + status)
        if name == "compatible":
            values.append(common.interface_strings(raw))
    if len(values) != 1 or values[0] is None:
        raise ValueError("Missing, duplicate or invalid compatible")
    return values[0]


def platform_compatibles(
    kernel: interfaces.context.ModuleInterface,
    layer: interfaces.layers.DataLayerInterface,
) -> List[str]:
    if not kernel.has_symbol("of_root"):
        return []
    root = int(kernel.object_from_symbol("of_root"))
    if not root:
        return []
    return node_compatibles(
        kernel, layer, kernel.object("device_node", offset=root, absolute=True)
    )


def pi4_controller(
    kernel: interfaces.context.ModuleInterface,
    layer: interfaces.layers.DataLayerInterface,
    gdev: interfaces.objects.ObjectInterface,
    compatible: Sequence[str],
) -> bool:
    """Only map a confirmed Pi 4 B and its real BCM2711 DT controller."""
    if "raspberrypi,4-model-b" not in compatible or not int(gdev.chip):
        return False
    chip = gdev.chip.dereference()
    if not int(chip.parent):
        return False
    parent = chip.parent.dereference()
    if not parent.has_member("of_node") or not int(parent.of_node):
        return False
    return "brcm,bcm2711-gpio" in node_compatibles(
        kernel, layer, parent.of_node.dereference()
    )


def scan_gpio(
    kernel: interfaces.context.ModuleInterface,
    layer: interfaces.layers.DataLayerInterface,
    *,
    max_chips: int = raspberrypi.MAX_CHIPS,
    max_lines: int = raspberrypi.MAX_LINES,
    max_string: int = raspberrypi.MAX_STRING,
    compatible: Sequence[str] = (),
) -> Iterator[Record]:
    """Yield readable descriptors; log bad entries and reject malformed lists."""
    if min(max_chips, max_lines, max_string) <= 0:
        raise ValueError("GPIO bounds must be positive")
    label_offset, layout = label_layout(kernel)
    head = kernel.object_from_symbol("gpio_devices")
    end, previous, cursor = head.vol.offset, head.vol.offset, int(head.next)
    offset = kernel.get_type("gpio_device").relative_child_offset("list")
    size = kernel.get_type("gpio_desc").size
    if size <= 0:
        raise ValueError("Invalid GPIO descriptor size")
    seen = set()
    while cursor != end:
        if not cursor or cursor in seen:
            raise ValueError("NULL/cyclic GPIO device list")
        if len(seen) >= max_chips:
            raise ValueError("GPIO chip limit reached")
        seen.add(cursor)
        gdev = kernel.object("gpio_device", offset=cursor - offset, absolute=True)
        if int(gdev.list.prev) != previous:
            raise ValueError("Inconsistent GPIO device list backlink")
        count, descs = int(gdev.ngpio), int(gdev.descs)
        if not 0 < count <= max_lines or not descs:
            raise ValueError("Invalid/oversized GPIO descriptor array")
        chip_id = int(gdev.id)
        if chip_id < 0:
            raise ValueError("Invalid GPIO chip id")
        controller = read_string(layer, int(gdev.label), max_string)
        header, header_note = False, ""
        try:
            header = pi4_controller(kernel, layer, gdev, compatible)
        except (
            exceptions.InvalidAddressException,
            AttributeError,
            ValueError,
        ) as error:
            header_note = "header mapping unavailable: " + str(error)
        detached = not int(gdev.chip)
        for line in range(count):
            address = descs + line * size
            try:
                desc = kernel.object("gpio_desc", offset=address, absolute=True)
                if int(desc.gdev) != gdev.vol.offset:
                    raise ValueError("GPIO descriptor back-pointer mismatch")
                flags = int(desc.flags)
                notes = [
                    note
                    for note in (header_note, "detached controller" if detached else "")
                    if note
                ]
                strings = []
                for pointer in (int(desc.name), int(desc.label)):
                    try:
                        strings.append(
                            read_string(
                                layer,
                                pointer
                                + (
                                    label_offset if len(strings) == 1 and pointer else 0
                                ),
                                max_string,
                            )
                        )
                    except (exceptions.InvalidAddressException, ValueError) as error:
                        strings.append(None)
                        notes.append(str(error))
                name, consumer = strings
                if not flags & 1 and consumer:
                    notes.append("consumer label present without request flag")
                yield {
                    "chip": f"gpiochip{chip_id}",
                    "controller": controller,
                    "offset": line,
                    "name": name,
                    "consumer": consumer,
                    "flags": flags,
                    "address": address,
                    "header": PI4_HEADER[line]
                    if header and line in PI4_HEADER
                    else None,
                    "layout": layout,
                    "notes": notes,
                }
            except (exceptions.InvalidAddressException, ValueError) as error:
                vollog.warning(
                    "Skipping corrupt GPIO descriptor %#x: %s", address, error
                )
                continue
        previous, cursor = cursor, int(gdev.list.next)
    if int(head.prev) != previous:
        raise ValueError("Inconsistent GPIO list tail")


class Gpio(interfaces.configuration.VersionableInterface):
    """Per-run GPIO scanning entry point with explicit context and bounds."""

    _version = (1, 0, 0)

    @classmethod
    def records(
        cls,
        context: interfaces.context.ContextInterface,
        module_name: str,
        *,
        max_chips: int = raspberrypi.MAX_CHIPS,
        max_lines: int = raspberrypi.MAX_LINES,
        max_string: int = raspberrypi.MAX_STRING,
    ) -> Iterator[Record]:
        """Yield captured descriptors; invalid lists raise rather than inventing rows."""
        kernel = context.modules[module_name]
        layer = context.layers[kernel.layer_name]
        compatible = platform_compatibles(kernel, layer)
        yield from scan_gpio(
            kernel,
            layer,
            max_chips=max_chips,
            max_lines=max_lines,
            max_string=max_string,
            compatible=compatible,
        )
