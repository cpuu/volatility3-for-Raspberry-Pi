# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Deprecated console tuple/string APIs; new plugins use typed evidence readers."""

from volatility3.plugins.linux.rpi import common
from volatility3.framework import deprecation
from volatility3.framework.constants.linux import raspberrypi


@deprecation.method_being_removed(
    "Use the typed evidence API and current plugin output.", "2027-12-04"
)
def console_summary(tree, diagnostics=()):
    """Compare declared firmware stdout with console= requests, not active consoles."""
    import shlex

    notes = list(diagnostics)
    compat = common.interface_strings(tree.get("/", {}).get("compatible"))
    if not compat or not any(c.startswith("raspberrypi,") for c in compat):
        raise ValueError("Root compatible does not establish Raspberry Pi identity")
    chosen = tree.get("/chosen", {})
    source = "stdout-path" if "stdout-path" in chosen else "linux,stdout-path"
    output = chosen.get(source)
    values = common.interface_strings(output)
    firmware, path = "Not available", "Not available"
    if output is None or not values or len(values) != 1:
        notes.append("stdout missing or invalid")
    else:
        firmware = values[0]
        target = firmware.split(":", 1)[0]
        if target.startswith("/"):
            path = target
        else:
            alias = common.interface_strings(tree.get("/aliases", {}).get(target))
            if (
                alias
                and len(alias) == 1
                and alias[0].startswith("/")
                and ":" not in alias[0]
            ):
                path = alias[0]
            else:
                notes.append("stdout alias missing or invalid")
    controller, local, parents = "Not available", "Unknown", "Unknown"
    if path in tree:
        props = tree[path]
        target_compat = common.interface_strings(props.get("compatible"))
        if target_compat:
            controller = next(
                (
                    raspberrypi.INTERFACE_BINDINGS[c][1]
                    for c in target_compat
                    if c in raspberrypi.INTERFACE_BINDINGS
                ),
                target_compat[0],
            )
        else:
            notes.append("controller compatible missing or invalid")

        def state(node):
            if node not in tree:
                return "Unknown", False
            p = tree[node]
            if "status" not in p:
                return ("Unknown", False) if None in p else ("okay (implicit)", True)
            v = common.interface_strings(p["status"])
            if not v or len(v) != 1:
                return "Unknown", False
            return v[0], v[0] in ("ok", "okay")

        local, available = state(path)
        if not available:
            notes.append("stdout target unavailable in DT")
        parent = path.rsplit("/", 1)[0] or "/"
        problems = []
        while True:
            value, available = state(parent)
            if not available:
                problems.append(f"{value}: {parent}")
            if parent == "/":
                break
            parent = parent.rsplit("/", 1)[0] or "/"
        parents = "; ".join(problems) or "okay"
        if problems:
            notes.append("stdout ancestor unavailable in DT")
        if None in props:
            notes.append("incomplete stdout target properties")
    elif path != "Not available":
        notes.append("stdout target not found")
    raw = chosen.get("bootargs")
    requests = []
    consoles = "Not available"
    if raw == b"\0":
        consoles = "(none specified)"
    else:
        args = common.interface_strings(raw)
        if not args or len(args) != 1:
            notes.append("bootargs missing or invalid")
        else:
            lexer = shlex.shlex(args[0], posix=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            lexer.quotes = '"'
            lexer.escape = ""
            try:
                for token in lexer:
                    if token == "--":
                        break
                    if token.startswith("console="):
                        requests.append(token[8:])
                consoles = (
                    " | ".join(r or "(empty)" for r in requests)
                    if requests
                    else "(none specified)"
                )
                if any(not r for r in requests):
                    notes.append("empty console= value")
            except ValueError:
                notes.append("malformed bootargs quoting")
    if None in chosen:
        notes.append("incomplete chosen properties")
    return (
        firmware,
        controller,
        local,
        parents,
        consoles,
        "; ".join(dict.fromkeys(notes)) or "ok",
        path,
        f"/chosen/{source}" if output is not None else "Not available",
    )
