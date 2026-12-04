# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Offline corruption and decoding tests, independent of captured Pi data."""

import pytest
from volatility3.plugins.linux.rpi import rpi as rpi
import struct


class TestRpi:
    def test_binary_not_misreported_as_text(self):
        assert rpi.decode_value("x", b"\x00\x00\x00\x01") == (
            "big-endian cells (uninterpreted)",
            "0x1",
        )
        assert rpi.decode_value("x", b"abc") == ("bytes", "616263")
        assert (
            rpi.decode_value(
                "compatible", b"raspberrypi,4-model-b\x00brcm,bcm2711\x00"
            )[1]
            == "raspberrypi,4-model-b | brcm,bcm2711"
        )
        assert rpi.decode_value("linux,revision", b"\x00\xc01\x12")[1] == "0xc03112"
        assert rpi.decode_value("flag", b"") == ("boolean", "present")

    def test_pi_semantics_are_scoped_and_unknown_bits_preserved(self):
        assert (
            "SD/eMMC"
            in rpi.decode_value(
                "boot-mode", bytes.fromhex("00000001"), "/chosen/bootloader"
            )[1]
        )
        assert (
            "SD/eMMC"
            not in rpi.decode_value("boot-mode", bytes.fromhex("00000001"), "/other")[1]
        )
        signed = rpi.decode_value(
            "signed", bytes.fromhex("0000000f"), "/chosen/bootloader"
        )[1]
        assert "reserved bits 0x2" in signed
        assert "not attestation" in signed
        assert (
            "not boot time"
            in rpi.decode_value(
                "build_timestamp", bytes.fromhex("00000001"), "/chosen/bootloader"
            )[1]
        )


@pytest.mark.parametrize(
    "compatible", [b"linux,dummy-virt\0", b"", b"raspberrypi,4-model-b"]
)
def test_generator_rejects_non_pi_and_unterminated_identity(
    dt_factory, plugin_factory, compatible
):
    context, kernel, *_ = dt_factory({"/": {"compatible": compatible}})
    plugin = plugin_factory(rpi.Rpi, context, kernel)
    with pytest.raises(ValueError, match="does not establish Raspberry Pi identity"):
        list(plugin._generator())


def test_generator_generic_override_keeps_raw_evidence(dt_factory, plugin_factory):
    context, kernel, *_ = dt_factory(
        {
            "/": {"compatible": b"linux,dummy-virt\0"},
            "/chosen": {},
            "/chosen/bootloader": {"boot-mode": bytes.fromhex("00000001")},
        }
    )
    plugin = plugin_factory(rpi.Rpi, context, kernel, **{"allow-generic": True})
    rows = list(plugin._generator())
    assert len(rows) == 2
    assert all(row[0] is False for row in rows)
    assert next(row for row in rows if row[3] == "boot-mode")[-1] == "00000001"


def test_generator_confirmed_pi_preserves_all_raw_bytes(dt_factory, plugin_factory):
    context, kernel, *_ = dt_factory(
        {"/": {"compatible": b"raspberrypi,4-model-b\0", "model": b"Pi\0"}}
    )
    rows = list(plugin_factory(rpi.Rpi, context, kernel)._generator())
    assert len(rows) == 2
    assert all(row[0] is True for row in rows)
    assert next(row for row in rows if row[3] == "model")[-1] == "506900"


def test_cycle_stops_and_preserves_path(dt_factory):
    context, kernel, layer, nodes, _ = dt_factory(
        {"/": {}, "/soc": {}, "/soc/gpio@7e200000": {}}
    )
    layer.write(nodes["/soc/gpio@7e200000"] + 16, struct.pack("<Q", nodes["/soc"]))
    rows = list(rpi.Rpi.walk_nodes(kernel, nodes["/"], 20))
    assert [row[1] for row in rows[:3]] == ["/", "/soc", "/soc/gpio@7e200000"]
    assert rows[-1][3] == "node-cycle-or-shared-link"
    assert len(rows) == 4


def test_node_limit_is_reported(dt_factory):
    _, kernel, _, nodes, _ = dt_factory({"/": {}, "/soc": {}})
    assert (
        list(rpi.Rpi.walk_nodes(kernel, nodes["/"], 1))[-1][3] == "node-limit-reached"
    )


def test_bad_property_lengths_are_not_read(dt_factory, monkeypatch):
    _, kernel, layer, nodes, props = dt_factory(
        {"/": {"bad": b"x", "huge": b"x", "null": b"x", "ok": b"foo\0"}}
    )
    layer.write(props["/", "bad"] + 8, struct.pack("<i", -1))
    layer.write(props["/", "huge"] + 8, struct.pack("<i", 1000))
    layer.write(props["/", "null"] + 16, bytes(8))
    layer.write(props["/", "ok"] + 24, struct.pack("<Q", props["/", "bad"]))
    node = kernel.object("device_node", offset=nodes["/"], absolute=True)
    rows = list(rpi.Rpi.read_properties(kernel, layer, node, 10, 32))
    assert [row[-1] for row in rows] == [
        "invalid-or-oversized-length",
        "invalid-or-oversized-length",
        "null-value-pointer",
        "ok",
        "property-cycle",
    ]
    assert rows[3][4] == b"foo\0"


def test_property_limit_is_reported(dt_factory):
    _, kernel, layer, nodes, _ = dt_factory({"/": {"flag": b"", "next": b""}})
    node = kernel.object("device_node", offset=nodes["/"], absolute=True)
    assert (
        list(rpi.Rpi.read_properties(kernel, layer, node, 1, 32))[-1][-1]
        == "property-limit-reached"
    )


def test_old_absolute_names_and_siblings(dt_factory):
    _, kernel, layer, nodes, _ = dt_factory({"/": {}, "/chosen": {}, "/system": {}})
    layer.write(0x180000, b"/chosen\0")
    layer.write(nodes["/chosen"], struct.pack("<Q", 0x180000))
    assert [row[1] for row in rpi.Rpi.walk_nodes(kernel, nodes["/"], 10)] == [
        "/",
        "/chosen",
        "/system",
    ]
