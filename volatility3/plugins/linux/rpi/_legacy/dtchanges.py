# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated dtchanges tuple/string APIs; new plugins use typed evidence readers."""

from volatility3.framework.symbols.linux.raspberrypi import fdt
from volatility3.plugins.linux.rpi import common
from volatility3.framework import deprecation


DTCHANGES_MAX_FDT_SIZE = 16 * 1024 * 1024


DTCHANGES_SCOPE = (
    "comparison=retained-FDT-vs-live-DT; baseline=not-authenticated; "
    "integrity=not-assessed; differences-do-not-establish-maliciousness"
)


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def dtchanges_fdt_header(blob):
    """Compatibility wrapper for the versioned FDT reader."""
    return fdt.read_header(blob)


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def dtchanges_parse_fdt(blob):
    """Compatibility wrapper for the versioned FDT reader."""
    return fdt.parse_blob(blob)


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def dtchanges_compare(
    boot, live, boot_nodes, live_nodes, diagnostics=(), include_generated=False
):
    """Compare raw bytes only; incomplete reads never imply absence or equality.

    Maps contain (path, property): (raw bytes, kernel virtual value address).
    Generated-name classification is structural, not proof of provenance.
    """
    if diagnostics:
        return [("Unavailable", "", "", "", "", "; ".join(diagnostics), "", "", "", "")]
    for label, values in (("boot", boot), ("live", live)):
        compatible = common.interface_strings(
            values.get(("/", "compatible"), (b"", 0))[0]
        )
        if not compatible or not any(s.startswith("raspberrypi,") for s in compatible):
            return [
                (
                    "Unavailable",
                    "",
                    "",
                    "",
                    "",
                    label + ": Raspberry Pi identity not established",
                    "",
                    "",
                    "",
                    "",
                )
            ]

    def preview(raw):
        if raw is None:
            return "(absent)"
        strings = common.interface_strings(raw)
        value = (
            repr(" | ".join(strings))
            if strings
            else ("(empty)" if not raw else "hex:" + raw[:48].hex())
        )
        return value[:120] + (
            "..." if len(value) > 120 or (not strings and len(raw) > 48) else ""
        )

    rows, generated, unchanged = [], 0, 0
    for path in sorted(boot_nodes ^ live_nodes):
        rows.append(
            (
                "NodeAdded" if path in live_nodes else "NodeRemoved",
                path,
                "",
                "",
                "",
                "ok",
                "",
                "",
                "",
                "",
            )
        )
    for key in sorted(boot.keys() | live.keys()):
        old, oldaddr = boot.get(key, (None, None))
        new, newaddr = live.get(key, (None, None))
        if old == new:
            unchanged += 1
            continue
        path, name = key
        kind = "Added" if old is None else ("Removed" if new is None else "Modified")
        basename = path.rsplit("/", 1)[-1].rsplit("@", 1)[0]
        # Only hide name synthesis on nodes already present in the retained blob.
        if (
            old is None
            and name == "name"
            and path in boot_nodes
            and new == basename.encode("ascii") + b"\0"
        ):
            generated += 1
            kind = "GeneratedName"
            if not include_generated:
                continue
        rows.append(
            (
                kind,
                path,
                name,
                preview(old),
                preview(new),
                "ok",
                "" if oldaddr is None else hex(oldaddr),
                "" if newaddr is None else hex(newaddr),
                "" if old is None else old.hex(),
                "" if new is None else new.hex(),
            )
        )
    summary = (
        f"boot={len(boot)}; live={len(live)}; unchanged={unchanged}; "
        f"generated-name={generated}; {DTCHANGES_SCOPE}"
    )
    return [
        ("Summary" if rows else "No changes", "", "", "", "", summary, "", "", "", "")
    ] + rows
