# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated interfaces tuple/string APIs; new plugins use typed evidence readers."""

from volatility3.plugins.linux.rpi import common
from volatility3.framework import deprecation
from volatility3.framework.constants.linux import raspberrypi


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def interface_rows(tree, diagnostics=()):
    """DT configuration inventory, not driver binding or electrical activity.

    tree[path][property] is raw bytes or None for known corrupt data. A None
    property name marks an incompletely read node so absent status isn't assumed.
    """
    import re

    root_compat = common.interface_strings(tree.get("/", {}).get("compatible"))
    if not root_compat or not any(p.startswith("raspberrypi,") for p in root_compat):
        raise ValueError("Root compatible does not establish Raspberry Pi identity")
    candidates, alias_errors = {}, []
    for path, props in tree.items():
        compat = common.interface_strings(props.get("compatible")) or []
        match = next(
            (
                raspberrypi.INTERFACE_BINDINGS[c]
                for c in compat
                if c in raspberrypi.INTERFACE_BINDINGS
            ),
            None,
        )
        if match:
            candidates[path] = [match[0], match[1], []]
    for name, raw in tree.get("/aliases", {}).items():
        if name is None or not re.fullmatch(r"(serial\d+|i2c\d*|spi\d+|usb\d*)", name):
            continue
        target = common.interface_strings(raw)
        if not target or len(target) != 1 or not target[0].startswith("/"):
            alias_errors.append(f"{name}: invalid alias")
            continue
        path = target[0]
        kind = (
            "UART"
            if name.startswith("serial")
            else "I2C"
            if name.startswith("i2c")
            else "SPI"
            if name.startswith("spi")
            else "USB"
        )
        if path not in candidates:
            compat = common.interface_strings(tree.get(path, {}).get("compatible"))
            candidates[path] = [
                kind,
                compat[0] if compat else "Not specified (alias)",
                [],
            ]
        candidates[path][2].append(name)

    def state(path):
        if path not in tree:
            return "Unknown", False
        props = tree[path]
        if "status" not in props:
            return ("Unknown", False) if None in props else ("okay (implicit)", True)
        values = common.interface_strings(props["status"])
        if not values or len(values) != 1:
            return "Unknown", False
        return values[0], values[0] in ("ok", "okay")

    for path, (kind, controller, aliases) in sorted(
        candidates.items(), key=lambda p: (p[1][0], p[0])
    ):
        notes = []
        local, _ = state(path)
        if local == "Unknown":
            notes.append("node/status unavailable or invalid")
        parent = path.rsplit("/", 1)[0] or "/"
        parent_problems = []
        while True:
            value, available = state(parent)
            if not available:
                parent_problems.append(f"{value}: {parent}")
            if parent == "/":
                break
            parent = parent.rsplit("/", 1)[0] or "/"
        props = tree.get(path, {})
        if None in props:
            notes.append("incomplete node properties")
        mode = "-"
        if kind == "USB":
            values = common.interface_strings(props.get("dr_mode"))
            mode = values[0] if values and len(values) == 1 else "Not specified"
            if "dr_mode" in props and (not values or len(values) != 1):
                mode = "Unknown"
                notes.append("invalid dr_mode")
        compat = common.interface_strings(props.get("compatible"))
        yield (
            ", ".join(sorted(aliases)) if aliases else path.rsplit("/", 1)[-1],
            kind,
            controller,
            local,
            "; ".join(parent_problems) or "okay",
            mode,
            "; ".join(notes) or "ok",
            path,
            " | ".join(compat) if compat else "Not available",
        )
    for note in list(diagnostics) + alias_errors:
        yield ("-", "Diagnostic", "-", "Unknown", "Unknown", "-", note, "-", "-")
