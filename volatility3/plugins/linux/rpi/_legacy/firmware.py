# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated firmware tuple/string APIs; new plugins use typed evidence readers."""

import datetime
from volatility3.plugins.linux.rpi import common
from volatility3.framework import deprecation


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def firmware_summary(properties, diagnostics=(), details=False):
    """Interpret firmware-reported metadata; dates are NOT system boot times."""
    import re

    notes = list(diagnostics)
    compat = common.interface_strings(properties.get(("/", "compatible")))
    if not compat or not any(c.startswith("raspberrypi,") for c in compat):
        raise ValueError("Root compatible does not establish Raspberry Pi identity")
    unavailable = "Not available"
    boot = "/chosen/bootloader"

    def string(path, name, optional=False):
        key = (path, name)
        if key not in properties:
            if not optional:
                notes.append(f"{name} missing")
            return None
        value = common.interface_strings(properties[key])
        if not value or len(value) != 1:
            notes.append(f"invalid {name}")
            return None
        return value[0]

    version = string(boot, "version")
    display_version = version or unavailable
    if version and not details and re.fullmatch(r"[0-9a-fA-F]{13,64}", version):
        display_version = version[:12] + "..."

    def timestamp(name):
        # Accept both actual hyphenated and documented underscored names.
        entries = [
            properties[(boot, key)]
            for key in (name, name.replace("-", "_"))
            if (boot, key) in properties
        ]
        if not entries:
            notes.append(f"{name} missing")
            return unavailable
        if any(v is None or len(v) != 4 for v in entries):
            notes.append(f"invalid {name} length")
            return unavailable
        if len(set(entries)) != 1:
            notes.append(f"conflicting {name} spellings")
            return unavailable
        number = int.from_bytes(entries[0], "big")
        if number == 0:
            notes.append(f"{name} is zero (unspecified)")
            return "Unspecified (0)"
        return datetime.datetime.fromtimestamp(number, datetime.timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%SZ"
        )

    build, update = timestamp("build-timestamp"), timestamp("update-timestamp")
    uboot = string("/chosen", "u-boot,version", optional=True)
    additional = (
        "U-Boot " + uboot
        if uboot
        else (
            "Unknown" if ("/chosen", "u-boot,version") in properties else "Not reported"
        )
    )
    uefi, address = "Not reported", "Not available"
    key = ("/chosen", "linux,uefi-system-table")
    if key in properties:
        raw = properties[key]
        if raw is None or len(raw) != 8 or int.from_bytes(raw, "big") == 0:
            uefi = "Unknown"
            notes.append("invalid UEFI system-table pointer")
        else:
            uefi = "Present"
            address = f"0x{int.from_bytes(raw, 'big'):x}"
    warning_key = ("/chosen", "user-warnings")
    raw_warning = properties.get(warning_key)
    warning, warning_hex = "Not reported", ""
    if warning_key in properties:
        if raw_warning is None:
            warning = "Unknown"
            notes.append("unreadable user-warnings")
        else:
            warning_hex = raw_warning.hex()
            content = raw_warning[:-1] if raw_warning.endswith(b"\0") else raw_warning
            # This property can be newline-terminated rather than a DT string.
            if any(c not in (9, 10, 13) and not 32 <= c < 127 for c in content):
                warning = "Unknown (non-text)"
                notes.append("invalid user-warnings text")
            else:
                warning = (
                    content.decode("ascii")
                    .replace("\\", "\\\\")
                    .replace("\r", "\\r")
                    .replace("\n", "\\n")
                    .replace("\t", "\\t")
                    or "(empty)"
                )
    row = (
        display_version,
        build,
        update,
        additional,
        uefi,
        warning,
        "; ".join(dict.fromkeys(notes)) or "ok",
    )
    return row + (address, warning_hex) if details else row
