# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Shared real Volatility memory/symbol fixtures for Pi unit tests."""

import json
import struct

import pytest

from volatility3.framework import contexts
from volatility3.framework.layers import physical
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.linux.raspberrypi import evidence


@pytest.fixture
def snapshot_factory():
    """Build explicit capture records for pure binding interpretation tests."""

    def build(tree, *, complete=True):
        props = {}
        for path, entries in tree.items():
            for name, raw in entries.items():
                props[path, name] = evidence.Property(
                    path,
                    name,
                    4096,
                    8192,
                    12288 + len(props) * 256,
                    len(raw) if raw is not None else 0,
                    raw,
                )
        return evidence.Snapshot(props, set(tree), set(), complete)

    return build


@pytest.fixture
def dt_factory(tmp_path):
    """Construct byte-backed kernel objects; pointers, loops and corruptions are real reads."""

    def build(tree, *, fdt_blob=None):
        memory = bytearray(2 * 1024 * 1024)
        cursor = 0x1000

        def allocate(data):
            nonlocal cursor
            address = cursor
            memory[address : address + len(data)] = data
            cursor = (cursor + max(len(data), 1) + 7) & ~7
            return address

        def base(name):
            return {"kind": "base", "name": name}

        def pointer(name):
            return {
                "kind": "pointer",
                "subtype": base(name)
                if name == "char"
                else {"kind": "struct", "name": name},
            }

        def structure(size, fields):
            return {
                "kind": "struct",
                "size": size,
                "fields": {
                    name: {"offset": offset, "type": typ}
                    for name, offset, typ in fields
                },
            }

        nodes = {path: allocate(bytes(32)) for path in tree}
        properties = {}
        for path, entries in tree.items():
            addresses = []
            for name, raw in entries.items():
                address = allocate(bytes(32))
                name_address = allocate(name.encode() + b"\0")
                value_address = allocate(raw)
                struct.pack_into(
                    "<Qi4xQQ", memory, address, name_address, len(raw), value_address, 0
                )
                if addresses:
                    struct.pack_into("<Q", memory, addresses[-1] + 24, address)
                addresses.append(address)
                properties[path, name] = address
            children = [
                child
                for child in nodes
                if child != "/" and (child.rsplit("/", 1)[0] or "/") == path
            ]
            name_address = allocate((path.rsplit("/", 1)[-1] or "/").encode() + b"\0")
            struct.pack_into(
                "<QQQ",
                memory,
                nodes[path],
                name_address,
                addresses[0] if addresses else 0,
                nodes[children[0]] if children else 0,
            )
            for left, right in zip(children, children[1:]):
                struct.pack_into("<Q", memory, nodes[left] + 24, nodes[right])
        struct.pack_into("<Q", memory, 0x100, nodes["/"])
        if fdt_blob is not None:
            memory[0x100000 : 0x100000 + len(fdt_blob)] = fdt_blob
            struct.pack_into("<Q", memory, 0x108, 0x100000)
        schema = {
            "metadata": {"format": "6.2.0"},
            "base_types": {
                "pointer": {
                    "kind": "int",
                    "size": 8,
                    "signed": False,
                    "endian": "little",
                },
                "char": {"kind": "char", "size": 1, "signed": True, "endian": "little"},
                "int": {"kind": "int", "size": 4, "signed": True, "endian": "little"},
            },
            "user_types": {
                "device_node": structure(
                    32,
                    [
                        ("full_name", 0, pointer("char")),
                        ("properties", 8, pointer("property")),
                        ("child", 16, pointer("device_node")),
                        ("sibling", 24, pointer("device_node")),
                    ],
                ),
                "property": structure(
                    32,
                    [
                        ("name", 0, pointer("char")),
                        ("length", 8, base("int")),
                        ("value", 16, pointer("char")),
                        ("next", 24, pointer("property")),
                    ],
                ),
            },
            "symbols": {
                "of_root": {"address": 0x100, "type": pointer("device_node")},
                "initial_boot_params": {"address": 0x108, "type": pointer("char")},
            },
            "enums": {},
        }
        path = tmp_path / "dt.json"
        path.write_text(json.dumps(schema))
        context = contexts.Context()
        layer = physical.BufferDataLayer(
            context,
            "memory",
            "memory",
            bytes(memory),
            metadata={"architecture": "Intel64"},
        )
        context.layers.add_layer(layer)
        context.symbol_space.append(
            intermed.IntermediateSymbolTable(
                context, "symbols.fixture", "fixture", path.as_uri()
            )
        )
        module = context.module("fixture", layer.name, 0)
        return context, module, layer, nodes, properties

    return build


@pytest.fixture
def plugin_factory():
    """Instantiate actual configurable plugin classes with their declared defaults."""

    def build(plugin_class, context, kernel, **options):
        path = "plugins." + plugin_class.__name__
        for requirement in plugin_class.get_requirements():
            if requirement.default is not None:
                context.config[path + "." + requirement.name] = requirement.default
        context.config[path + ".kernel"] = kernel.name
        for name, value in options.items():
            context.config[path + "." + name] = value
        return plugin_class(context, path)

    return build


@pytest.fixture
def fdt_factory():
    """Independent DTSpec byte encoder; production parser does not use struct."""

    def build(tree):
        names = list(dict.fromkeys(name for props in tree.values() for name in props))
        strings = b""
        offsets = {}
        for name in names:
            offsets[name] = len(strings)
            strings += name.encode() + b"\0"

        def padded(raw):
            return raw + bytes((-len(raw)) % 4)

        def node(path):
            data = struct.pack(">I", 1) + padded(
                (path.rsplit("/", 1)[-1] if path != "/" else "").encode() + b"\0"
            )
            for name, raw in tree[path].items():
                data += struct.pack(">III", 3, len(raw), offsets[name]) + padded(raw)
            for child in tree:
                if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                    data += node(child)
            return data + struct.pack(">I", 2)

        structure = node("/") + struct.pack(">I", 9)
        header = struct.pack(
            ">10I",
            0xD00DFEED,
            56 + len(structure) + len(strings),
            56,
            56 + len(structure),
            40,
            17,
            16,
            0,
            len(strings),
            len(structure),
        )
        return header + bytes(16) + structure + strings

    return build
