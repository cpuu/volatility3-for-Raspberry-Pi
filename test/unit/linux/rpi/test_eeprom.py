# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Synthetic positives are parser validation, not physical Pi recovery evidence."""

import pytest
from volatility3.plugins.linux.rpi import rpi as rpi
import struct
from volatility3.framework import contexts
from volatility3.framework.layers import physical, lime

TARGET = "/reserved-memory/nvram@0"
CONFIG = b"[all]\nBOOT_UART=1\nBOOT_ORDER=0xf41\n# preserved\n"


def tree():
    return {
        "/aliases": {"blconfig": TARGET.encode() + b"\x00"},
        "/reserved-memory": {
            "#address-cells": struct.pack(">I", 2),
            "#size-cells": struct.pack(">I", 1),
            "ranges": b"",
        },
        TARGET: {
            "compatible": b"raspberrypi,bootloader-config\x00nvmem-rmem\x00",
            "reg": struct.pack(">QI", 4096, len(CONFIG)),
            "no-map": b"",
        },
    }


def layer(data=CONFIG):
    c = contexts.Context()
    header = struct.pack("<IIQQQ", 1281969477, 1, 4096, 4096 + len(data) - 1, 0)
    c.layers.add_layer(physical.BufferDataLayer(c, "file", "file", header + data))
    c.config["lime.base_layer"] = "file"
    mem = lime.LimeLayer(c, "lime", "lime")
    c.layers.add_layer(mem)
    return mem


class TestEepromTests:
    def test_actual_lime_layer_positive_and_raw_preservation(self):
        path, address, size = rpi.eeprom_region(tree())
        assert path == TARGET
        assert rpi.read_eeprom(layer(), address, size) == (
            CONFIG,
            CONFIG.decode(),
            "recovered",
        )

    def test_hole_is_not_padded_or_reported_empty(self):
        assert rpi.read_eeprom(layer(), 12288, 54) == (
            b"",
            "",
            "unavailable-in-physical-layer",
        )

    def test_partial_range_is_not_reported_recovered(self):
        assert (
            rpi.read_eeprom(layer(), 4096, len(CONFIG) + 1)[2]
            == "unavailable-in-physical-layer"
        )

    def test_null_and_nontext_and_short_read(self, monkeypatch, byte_layer):
        for data, status in [
            (b"\x00", "empty-text"),
            (b"\x00" * 10, "non-text-region"),
            (b"\xff\xff", "non-text-region"),
            (b"just printable", "unrecognized-config-text"),
        ]:
            assert rpi.read_eeprom(byte_layer(data), 0, len(data))[2] == status
        capture = byte_layer(b"X")
        monkeypatch.setattr(capture, "read", lambda *args, **kwargs: b"X")
        assert rpi.read_eeprom(capture, 0, 4)[2] == "short-read"

    def test_trailing_null_and_duplicate_keys_preserved(self):
        data = b"[all]\nX=1\nX=2\n\x00"
        raw, text, status = rpi.read_eeprom(layer(data), 4096, len(data))
        assert raw == data
        assert text == data[:-1].decode()
        assert status == "recovered"

    def test_32bit_and_64bit_sizes(self):
        t = tree()
        t["/reserved-memory"]["#address-cells"] = struct.pack(">I", 1)
        t["/reserved-memory"]["#size-cells"] = struct.pack(">I", 2)
        t[TARGET]["reg"] = struct.pack(">IQ", 4096, 54)
        assert rpi.eeprom_region(t) == (TARGET, 4096, 54)

    def test_malformed_metadata_rejected(self):
        cases = [
            ("/aliases", "blconfig", b"bad"),
            ("/aliases", "blconfig", b"/elsewhere\x00"),
            ("/aliases", "blconfig", TARGET.encode() + b"\x00x\x00"),
            ("/reserved-memory", "ranges", b"nonempty"),
            ("/reserved-memory", "#address-cells", b"\x00"),
            ("/reserved-memory", "#size-cells", struct.pack(">I", 3)),
            (TARGET, "compatible", b"wrong\x00"),
            (TARGET, "reg", b"bad"),
            (TARGET, "reg", struct.pack(">QI", 4096, 0)),
            (TARGET, "reg", struct.pack(">QI", 4096, 65537)),
            (TARGET, "reg", struct.pack(">QI", 2**64 - 2, 4)),
        ]
        for path, key, value in cases:
            t = tree()
            t[path][key] = value
            with pytest.raises(ValueError):
                rpi.eeprom_region(t)

    def test_missing_metadata_not_empty_config(self):
        for path, key in [
            ("/aliases", "blconfig"),
            ("/reserved-memory", "ranges"),
            ("/reserved-memory", "#size-cells"),
            (TARGET, "reg"),
        ]:
            t = tree()
            del t[path][key]
            with pytest.raises(ValueError):
                rpi.eeprom_region(t)
