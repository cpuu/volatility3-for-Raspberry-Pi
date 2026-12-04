# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated gpio tuple/string APIs; new plugins use typed evidence readers."""

from volatility3.plugins.linux.rpi import common
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework import deprecation, exceptions
import logging


FLAG_NAMES = raspberrypi.FLAG_NAMES


PI4_HEADER = raspberrypi.PI4_HEADER


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def read_string(layer, address, limit=256):
    if not address:
        return ""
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


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def label_layout(kernel):
    """Inspect the actual label member type; type existence alone is insufficient."""
    member = kernel.get_type("gpio_desc").vol.members["label"][1]
    subtype = member.vol.subtype.type_name.split("!")[-1]
    if subtype == "char":
        return 0, "char-pointer"
    if subtype == "gpio_desc_label":
        return kernel.get_type("gpio_desc_label").relative_child_offset(
            "str"
        ), "rcu-label"
    raise ValueError("Unsupported gpio_desc.label type: " + subtype)


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def flag_summary(flags):
    requested = bool(flags & 1)
    unknown = flags & ~sum(1 << bit for bit in FLAG_NAMES)
    notes = []
    if unknown:
        notes.append(f"unknown flag bits {unknown:#x}")
    if flags & (1 << 7) and flags & (1 << 8):
        notes.append("conflicting drive flags")
    if sum(bool(flags & (1 << bit)) for bit in (13, 14, 15)) > 1:
        notes.append("conflicting bias flags")
    # Released descriptors can retain direction/configuration bits.
    return (
        "Yes" if requested else "No",
        ("Output" if flags & 2 else "Input") if requested else "Not requested",
        ("Yes" if flags & 64 else "No") if requested else "Not requested",
        ", ".join(name for bit, name in FLAG_NAMES.items() if flags & (1 << bit))
        or "(none)",
        "; ".join(notes),
    )


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def node_compatibles(kernel, layer, node):
    values = []
    for _, name, _, _, raw, status in common.DeviceTree.read_properties(
        kernel, layer, node, 1024, 65536
    ):
        if status != "ok":
            raise ValueError("Incomplete DT properties: " + status)
        if name == "compatible":
            values.append(common.interface_strings(raw))
    if len(values) != 1 or values[0] is None:
        raise ValueError("Missing, duplicate or invalid compatible")
    return values[0]


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def platform_compatibles(kernel, layer):
    if not kernel.has_symbol("of_root"):
        return []
    root = int(kernel.object_from_symbol("of_root"))
    if not root:
        return []
    return node_compatibles(
        kernel, layer, kernel.object("device_node", offset=root, absolute=True)
    )


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def pi4_controller(kernel, layer, gdev, compatible):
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


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def scan_gpio(
    kernel, layer, *, max_chips=64, max_lines=4096, max_string=256, compatible=()
):
    """Yield bounded GPIO records; raise on invalid lists or descriptors."""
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
                            + (label_offset if len(strings) == 1 and pointer else 0),
                            max_string,
                        )
                    )
                except (exceptions.InvalidAddressException, ValueError) as error:
                    strings.append("(unreadable)")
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
                "header": str(PI4_HEADER[line])
                if header and line in PI4_HEADER
                else "-",
                "layout": layout,
                "notes": notes,
            }
        previous, cursor = cursor, int(gdev.list.next)
    if int(head.prev) != previous:
        raise ValueError("Inconsistent GPIO list tail")


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def display_row(record, details=False):
    requested, direction, active_low, flags, warning = flag_summary(record["flags"])
    notes = record["notes"] + ([warning] if warning else [])
    row = (
        record["chip"],
        record["controller"],
        record["offset"],
        record["header"],
        record["name"] or "(unnamed)",
        record["consumer"] or "(none)",
        requested,
        direction,
        active_low,
        "; ".join(notes) or "ok",
    )
    return (
        row + (hex(record["flags"]), flags, hex(record["address"]), record["layout"])
        if details
        else row
    )


vollog = logging.getLogger(__name__)
