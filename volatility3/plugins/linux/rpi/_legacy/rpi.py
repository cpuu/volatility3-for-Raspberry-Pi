# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated rpi tuple/string APIs; new plugins use typed evidence readers."""

import logging
import struct
import datetime
from volatility3.framework import deprecation, exceptions


vollog = logging.getLogger(__name__)


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def decode_value(name, data, path=""):
    """Conservative DT decoding; raw bytes remain available in every output row."""
    if not data:
        return "boolean", "present"
    # Raspberry Pi documentation: /chosen/bootloader uses big-endian u32
    # properties. Scope interpretation to the exact node to avoid confusing
    # similarly named properties in other hardware bindings.
    # https://www.raspberrypi.com/documentation/computers/configuration.html
    if path == "/chosen/bootloader" and len(data) == 4:
        number = int.from_bytes(data, "big")
        if name == "boot-mode":
            modes = {
                1: "SD/eMMC",
                2: "network",
                3: "RPIBOOT",
                4: "USB mass storage",
                5: "BCM USB mass storage",
                6: "NVMe",
                7: "HTTP",
            }
            return (
                "Pi boot mode (u32)",
                f"{number:#x}: {modes.get(number, 'unknown/reserved')}",
            )
        if name in {
            "build_timestamp",
            "update_timestamp",
            "build-timestamp",
            "update-timestamp",
        }:
            meaning = (
                "EEPROM build"
                if name in {"build_timestamp", "build-timestamp"}
                else "EEPROM update"
            )
            stamp = datetime.datetime.fromtimestamp(
                number, datetime.timezone.utc
            ).isoformat()
            return (
                "Pi EEPROM timestamp (u32)",
                f"{number}: {stamp} ({meaning}; not boot time)",
            )
        if name == "tryboot":
            return "Pi tryboot (u32)", f"{number}: " + (
                {0: "not set", 1: "set at boot"}.get(number, "unknown value")
            )
        if name == "signed":
            labels = {
                0: "SIGNED_BOOT configured",
                2: "ROM development key revoked",
                3: "customer key digest in OTP",
            }
            flags = [label for bit, label in labels.items() if number & (1 << bit)]
            unknown = number & ~0xD
            if unknown:
                flags.append(f"reserved bits {unknown:#x}")
            return "Pi signed flags (u32)", f"{number:#x}: " + (
                ", ".join(flags) or "no reported flags"
            ) + " (firmware-reported; not attestation)"
        if name in {"partition", "count", "arg1", "pm_rsts", "rsts", "capabilities"}:
            return "Pi bootloader u32", f"{number} ({number:#x})"
    if name in {
        "linux,revision",
        "linux,serial",
        "boot-mode",
        "partition",
        "reset-status",
    }:
        if len(data) in (4, 8):
            return "big-endian integer", hex(int.from_bytes(data, "big"))
    if data.endswith(b"\0"):
        parts = data[:-1].split(b"\0")
        if all(
            part and all(32 <= c < 127 or c in (9, 10, 13) for c in part)
            for part in parts
        ):
            return "string-list", " | ".join(part.decode("ascii") for part in parts)
    if len(data) % 4 == 0:
        return "big-endian cells (uninterpreted)", " ".join(
            hex(x[0]) for x in struct.iter_unpack(">I", data)
        )
    return "bytes", data.hex()


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def eeprom_region(tree, max_size=65536):
    """Resolve blconfig through validated DT metadata, never guessed addresses.

    Returns (path, physical address, byte size). Only identity-mapped reserved
    memory with one reg tuple is supported; reject ambiguous translations.
    tree maps paths to property-name/raw-byte dictionaries.
    """
    alias = tree.get("/aliases", {}).get("blconfig")
    if alias is None:
        raise ValueError("alias-absent-or-unreadable")
    if not alias.endswith(b"\0") or b"\0" in alias[:-1]:
        raise ValueError("invalid-alias")
    try:
        path = alias[:-1].decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("invalid-alias")
    if not path.startswith("/reserved-memory/") or len(path.split("/")) != 3:
        raise ValueError("unsupported-alias-target")
    if path not in tree:
        raise ValueError("target-absent-or-unreadable")
    target = tree[path]
    if b"raspberrypi,bootloader-config" not in target.get("compatible", b"").rstrip(
        b"\0"
    ).split(b"\0"):
        raise ValueError("unexpected-compatible")
    parent = tree.get("/reserved-memory", {})
    if parent.get("ranges") != b"":
        raise ValueError("unsupported-or-missing-ranges")
    cells = []
    for key in ("#address-cells", "#size-cells"):
        value = parent.get(key, b"")
        if len(value) != 4 or int.from_bytes(value, "big") not in (1, 2):
            raise ValueError("unsupported-or-missing-cells")
        cells.append(int.from_bytes(value, "big"))
    ac, sc = cells
    reg = target.get("reg", b"")
    if len(reg) != 4 * (ac + sc):
        raise ValueError("invalid-or-multiple-reg")
    address = int.from_bytes(reg[: 4 * ac], "big")
    size = int.from_bytes(reg[4 * ac :], "big")
    if size == 0 or size > max_size or address + size > 1 << 64:
        raise ValueError("invalid-or-oversized-region")
    return path, address, size


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def read_eeprom(physical, address, size):
    """Read exactly the declared bytes; never pad missing evidence with zeros."""
    try:
        raw = physical.read(address, size, pad=False)
    except exceptions.InvalidAddressException:
        return b"", "", "unavailable-in-physical-layer"
    if len(raw) != size:
        return raw, "", "short-read"
    # Preserve all bytes; a single trailing NUL is a text terminator, not data
    # to silently discard from the raw evidence.
    text_bytes = raw[:-1] if raw.endswith(b"\0") else raw
    if not text_bytes:
        return raw, "", "empty-text"
    if any(c not in (9, 10, 13) and not 32 <= c < 127 for c in text_bytes):
        return raw, "", "non-text-region"
    text = text_bytes.decode("ascii")
    # Do not evaluate conditional sections or collapse repeated keys. Preserve
    # source text, including comments/order. A printable region alone is not
    # sufficient evidence of configuration content.
    if not any(
        "=" in line and line.split("=", 1)[0].strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
    ):
        return raw, text, "unrecognized-config-text"
    return raw, text, "recovered"


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def category(path, name):
    if path == "/" and name in {"model", "compatible", "serial-number"}:
        return "board-identity"
    if path == "/system" or path.startswith("/system/"):
        return "board-identity"
    if path == "/chosen" or path.startswith("/chosen/"):
        return "boot-configuration"
    if path == "/hat" or path.startswith("/hat/"):
        return "hat-metadata"
    if path == "/aliases":
        return "peripheral-alias"
    if name in {"status", "compatible", "pinctrl-names", "gpio-line-names", "label"}:
        return "hardware-configuration"
    return "device-tree"
