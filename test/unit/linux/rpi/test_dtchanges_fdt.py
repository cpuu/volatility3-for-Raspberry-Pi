# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Independent FDT parser: known fixture and malformed input rejection."""

import pytest
from volatility3.plugins.linux.rpi import dtchanges as fdt
import struct


def fixture():

    def words(*values):
        return struct.pack(">" + "I" * len(values), *values)

    tree = words(1) + b"\x00\x00\x00\x00"
    tree += words(3, 4, 0) + b"Pi\x00\x00"
    tree += words(1) + b"chosen\x00\x00"
    tree += words(1) + b"bootloader\x00\x00"
    tree += words(3, 4, 6) + words(2)
    tree += words(2, 2, 2, 9)
    strings = b"model\x00partition\x00"
    total = 56 + len(tree) + len(strings)
    header = words(
        3490578157, total, 56, 56 + len(tree), 40, 17, 16, 0, len(strings), len(tree)
    )
    return header + bytes(16) + tree + strings


def changed(offset, value):
    raw = bytearray(fixture())
    struct.pack_into(">I", raw, offset, value)
    return bytes(raw)


class TestFdtTests:
    def test_known_big_endian_properties_and_paths(self):
        rows, nodes = fdt.dtchanges_parse_fdt(fixture())
        assert nodes == {"/", "/chosen", "/chosen/bootloader"}
        assert [(p, n, raw) for p, n, _, raw in rows] == [
            ("/", "model", b"Pi\x00\x00"),
            ("/chosen/bootloader", "partition", b"\x00\x00\x00\x02"),
        ]
        for _, _, offset, raw in rows:
            assert fixture()[offset : offset + len(raw)] == raw

    def test_rejects_bad_header_token_length_and_name_offset(self):
        for offset, value in [
            (0, 0),
            (4, fdt.DTCHANGES_MAX_FDT_SIZE + 1),
            (8, 4294967292),
            (12, 56),
            (16, 56),
            (24, 18),
            (56, 57005),
            (68, 4294967295),
            (72, 4294967295),
        ]:
            with pytest.raises(ValueError):
                fdt.dtchanges_parse_fdt(changed(offset, value))

    def test_rejects_truncation(self):
        for end in (0, 39, 40, len(fixture()) - 1):
            with pytest.raises(ValueError):
                fdt.dtchanges_parse_fdt(fixture()[:end])

    def test_rejects_early_end_and_missing_end(self):
        with pytest.raises(ValueError):
            fdt.dtchanges_parse_fdt(changed(64, 9))
        raw = fixture()
        end_offset = struct.unpack_from(">I", raw, 12)[0] - 4
        with pytest.raises(ValueError):
            fdt.dtchanges_parse_fdt(changed(end_offset, 4))
