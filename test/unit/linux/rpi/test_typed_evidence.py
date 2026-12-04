# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Behavioral regressions for typed evidence and real plugin entry points."""

import datetime
import struct

import pytest

from volatility3.framework import renderers
from volatility3.framework.symbols.linux.raspberrypi import artifacts, evidence, fdt
from volatility3.plugins.linux.rpi import (
    boot,
    console,
    dtchanges,
    firmware,
    interfaces,
    model,
    rpi,
)


@pytest.fixture
def tree():
    return {
        "/": {
            "compatible": b"raspberrypi,4-model-b\0brcm,bcm2711\0",
            "model": b"Raspberry Pi 4 Model B Rev 1.4\0",
            "serial-number": b"1000000015089641\0",
        },
        "/system": {
            "linux,revision": bytes.fromhex("00d03114"),
            "linux,serial": bytes.fromhex("1000000015089641"),
        },
        "/chosen": {
            "os_prefix": b"\0",
            "bootargs": b'root="PARTLABEL=a b" console=ttyS0,115200 -- root=init\0',
            "stdout-path": b"serial0:115200n8\0",
        },
        "/chosen/bootloader": {
            "boot-mode": bytes.fromhex("00000001"),
            "partition": bytes(4),
            "tryboot": bytes(4),
            "version": b"123456789abcdef\0",
            "build-timestamp": bytes.fromhex("00000001"),
            "update-timestamp": bytes(4),
        },
        "/aliases": {"serial0": b"/soc/serial@7e201000\0"},
        "/soc": {},
        "/soc/serial@7e201000": {"compatible": b"arm,pl011\0", "status": b"okay\0"},
    }


@pytest.mark.parametrize(
    "plugin_class",
    [
        rpi.Rpi,
        model.Model,
        boot.Boot,
        console.Console,
        firmware.Firmware,
        interfaces.Interfaces,
        dtchanges.DtChanges,
    ],
)
def test_real_plugin_schema_is_fixed(
    dt_factory, fdt_factory, plugin_factory, tree, plugin_class
):
    context, kernel, *_ = dt_factory(tree, fdt_blob=fdt_factory(tree))
    plugin = plugin_factory(plugin_class, context, kernel)
    grid = plugin.run()
    rows = []
    grid.populate(
        lambda node, accumulator: accumulator.append(node.values) or accumulator, rows
    )
    assert all(len(row) == len(grid.columns) for row in rows)
    assert all(column.name != "Status" for column in grid.columns)
    if plugin_class is not dtchanges.DtChanges:
        assert rows
    plugin.config["details"] = True
    assert plugin.run().columns == grid.columns


def test_board_evidence_is_not_rewritten(snapshot_factory, tree):
    rows = list(artifacts.Artifacts.model(snapshot_factory(tree)))
    assert {row[1] for row in rows} == {"raspberrypi,4-model-b", "brcm,bcm2711"}
    assert all(
        row[0] == "Raspberry Pi 4 Model B Rev 1.4"
        and row[4] == 0xD03114
        and row[5] == 8 * 1024**3
        for row in rows
    )
    assert rows[0][2] == "1000000015089641"


def test_empty_zero_and_absent_are_distinct(dt_factory, plugin_factory, tree):
    context, kernel, *_ = dt_factory(tree)
    grid = plugin_factory(boot.Boot, context, kernel).run()
    rows = []
    grid.populate(
        lambda node, accumulator: accumulator.append(node.values) or accumulator, rows
    )
    assert rows[0][2:6] == [0, False, 0, ""]
    assert rows[0][6] == 'root="PARTLABEL=a b" console=ttyS0,115200 -- root=init'
    del tree["/chosen"]["os_prefix"]
    context, kernel, *_ = dt_factory(tree)
    grid = plugin_factory(boot.Boot, context, kernel).run()
    rows = []
    grid.populate(
        lambda node, accumulator: accumulator.append(node.values) or accumulator, rows
    )
    assert isinstance(rows[0][5], renderers.NotAvailableValue)


def test_firmware_dates_preserve_raw_and_full_version(snapshot_factory, tree):
    row = next(artifacts.Artifacts.firmware(snapshot_factory(tree)))
    assert row[0] == "123456789abcdef"
    assert row[1] == datetime.datetime(
        1970, 1, 1, 0, 0, 1, tzinfo=datetime.timezone.utc
    )
    assert row[2:5] == (1, None, 0)
    tree["/chosen/bootloader"]["build_timestamp"] = bytes.fromhex("00000002")
    assert next(artifacts.Artifacts.firmware(snapshot_factory(tree)))[1:3] == (
        None,
        None,
    )


def test_firmware_timeline_does_not_invent_boot_time(dt_factory, plugin_factory, tree):
    context, kernel, *_ = dt_factory(tree)
    timeline = list(
        plugin_factory(firmware.Firmware, context, kernel).generate_timeline()
    )
    assert len(timeline) == 1 and timeline[0][0] == "EEPROM build"
    assert timeline[0][2].timestamp() == 1


def test_console_resolves_alias_and_preserves_bootargs(snapshot_factory, tree):
    row = next(artifacts.Artifacts.console(snapshot_factory(tree)))
    assert row[:3] == ("serial0:115200n8", "/soc/serial@7e201000", "stdout-path")
    assert row[4:7] == ("okay", True, True)
    assert row[-1] == tree["/chosen"]["bootargs"][:-1].decode()


def test_missing_status_is_not_assumed_on_incomplete_node(snapshot_factory, tree):
    snapshot = snapshot_factory(tree)
    assert snapshot.status("/soc") == (None, True)
    snapshot.incomplete.add("/soc")
    assert snapshot.status("/soc") == (None, None)
    assert next(artifacts.Artifacts.console(snapshot))[6] is None
    snapshot.incomplete.add("/soc/serial@7e201000")
    assert snapshot.status("/soc/serial@7e201000") == ("okay", True)


def test_interface_alias_and_raw_compatible(snapshot_factory, tree):
    row = next(artifacts.Artifacts.interfaces(snapshot_factory(tree)))
    assert row[:5] == (
        "/soc/serial@7e201000",
        "serial0",
        "arm,pl011",
        "UART",
        "PL011 UART",
    )
    assert row[-1] is None


def test_changes_include_synthesis_pattern_without_provenance_claim(
    snapshot_factory, tree
):
    boot_snapshot = snapshot_factory(tree)
    tree["/soc"]["name"] = b"soc\0"
    rows = list(artifacts.Artifacts.changes(boot_snapshot, snapshot_factory(tree)))
    assert len(rows) == 1
    assert rows[0][:5] == ("Added", "/soc", "name", None, "736f6300")
    assert rows[0][-1] is True
    assert not list(artifacts.Artifacts.changes(boot_snapshot, boot_snapshot))
    boot_snapshot.complete = False
    with pytest.raises(ValueError, match="incomplete"):
        list(artifacts.Artifacts.changes(boot_snapshot, snapshot_factory(tree)))


def test_corrupt_property_preserves_other_evidence(dt_factory, tree):
    context, kernel, layer, _, properties = dt_factory(tree)
    layer.write(properties["/", "model"] + 16, struct.pack("<Q", 0xFFFFFFFF))
    snapshot = evidence.DeviceTree.collect(context, kernel.name)
    assert snapshot.raw("/", "model") is None
    assert snapshot.raw("/", "serial-number") == tree["/"]["serial-number"]
    assert snapshot.is_pi() and not snapshot.complete


def test_fdt_reads_big_endian_via_declared_types(fdt_factory, tree):
    blob = fdt_factory(tree)
    rows, nodes = fdt.parse_blob(blob)
    assert nodes == set(tree)
    assert {(path, name): raw for path, name, _, raw in rows} == {
        (path, name): raw for path, props in tree.items() for name, raw in props.items()
    }
    assert all(blob[offset : offset + len(raw)] == raw for _, _, offset, raw in rows)


def test_alias_node_metadata_is_not_an_alias(snapshot_factory, tree, caplog):
    # The kernel recreates "name" on unflattened nodes; phandles may be added.
    tree["/aliases"]["name"] = b"aliases\0"
    tree["/aliases"]["phandle"] = b"\x00\x00\x00\x2a"
    rows = list(artifacts.Artifacts.interfaces(snapshot_factory(tree)))
    assert {row[1] for row in rows} == {"serial0"}
    assert "aliases" not in caplog.text


def test_alias_without_known_binding_is_not_lost(snapshot_factory, tree):
    tree["/aliases"]["i2c0"] = b"/soc/i2c0mux/i2c@0\0"
    tree["/soc/i2c0mux"] = {"status": b"disabled\0"}
    tree["/soc/i2c0mux/i2c@0"] = {}
    row = next(
        row
        for row in artifacts.Artifacts.interfaces(snapshot_factory(tree))
        if row[1] == "i2c0"
    )
    assert row[:5] == ("/soc/i2c0mux/i2c@0", "i2c0", None, None, None)
    assert row[6:8] == (True, False)


def test_old_board_revision_preserves_known_and_ambiguous_fields(
    snapshot_factory, tree
):
    tree["/system"]["linux,revision"] = bytes.fromhex("00000002")
    row = next(artifacts.Artifacts.model(snapshot_factory(tree)))
    assert row[5:8] == (256 * 1024**2, "Egoman", "BCM2835")
    assert row[-2:] == ("B", "1.0")
    tree["/system"]["linux,revision"] = bytes.fromhex("00000015")
    assert next(artifacts.Artifacts.model(snapshot_factory(tree)))[5] is None


@pytest.mark.parametrize("failure", [None, "multiple", "ranges", "partial", "hole"])
def test_new_eeprom_reader_exact_bytes(dt_factory, tree, failure):
    target = "/reserved-memory/nvram@0"
    data = b"[all]\nX=1\nX=2\n\0"
    tree["/aliases"]["blconfig"] = target.encode() + b"\0"
    tree["/reserved-memory"] = {
        "#address-cells": bytes.fromhex("00000002"),
        "#size-cells": bytes.fromhex("00000001"),
        "ranges": b"",
    }
    tree[target] = {
        "compatible": b"raspberrypi,bootloader-config\0",
        "reg": struct.pack(">QI", 0x180000, len(data)),
    }
    if failure == "multiple":
        tree[target]["reg"] *= 2
    if failure == "ranges":
        tree["/reserved-memory"]["ranges"] = bytes(4)
    if failure == "hole":
        tree[target]["reg"] = struct.pack(">QI", 0xFFFFFFFF, len(data))
    context, kernel, layer, *_ = dt_factory(tree)
    layer.config["memory_layer"] = layer.name
    layer.write(0x180000, data)
    snapshot = evidence.DeviceTree.collect(context, kernel.name)
    if failure == "partial":
        snapshot.incomplete.add(target)
    if failure == "hole":
        from volatility3.framework import exceptions

        with pytest.raises(exceptions.InvalidAddressException):
            evidence.DeviceTree.eeprom(context, kernel.name, snapshot=snapshot)
    elif failure:
        with pytest.raises(ValueError):
            evidence.DeviceTree.eeprom(context, kernel.name, snapshot=snapshot)
    else:
        assert evidence.DeviceTree.eeprom(context, kernel.name, snapshot=snapshot) == (
            target,
            0x180000,
            data,
        )


@pytest.mark.parametrize("duplicate", ["property", "node"])
def test_ambiguous_evidence_is_not_first_value_wins(dt_factory, duplicate):
    tree = {
        "/": {
            "compatible": b"raspberrypi,4-model-b\0",
            "first": b"one\0",
            "second": b"two\0",
        },
        "/one": {"value": b"a"},
        "/two": {"value": b"b"},
    }
    context, kernel, layer, nodes, props = dt_factory(tree)
    if duplicate == "property":
        layer.write(props["/", "second"], layer.read(props["/", "first"], 8))
    else:
        layer.write(nodes["/two"], layer.read(nodes["/one"], 8))
    snapshot = evidence.DeviceTree.collect(context, kernel.name)
    assert not snapshot.complete
    assert (
        snapshot.raw("/", "first") is None
        if duplicate == "property"
        else snapshot.raw("/one", "value") is None
    )
