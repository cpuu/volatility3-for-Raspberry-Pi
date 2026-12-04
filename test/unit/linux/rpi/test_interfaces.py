# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

import pytest
from volatility3.plugins.linux.rpi import interfaces as rpi


def tree():
    return {
        "/": {"compatible": b"raspberrypi,4-model-b\x00brcm,bcm2711\x00"},
        "/aliases": {"serial0": b"/soc/serial@1\x00"},
        "/soc": {},
        "/soc/serial@1": {
            "compatible": b"arm,pl011\x00arm,primecell\x00",
            "status": b"okay\x00",
        },
    }


class TestInterfacesTests:
    def test_alias_and_controller(self):
        row = list(rpi.interface_rows(tree()))[0]
        assert row[:7] == ("serial0", "UART", "PL011 UART", "okay", "okay", "-", "ok")

    def test_disabled_parent_not_misreported_as_active(self):
        t = tree()
        t["/soc"]["status"] = b"disabled\x00"
        row = list(rpi.interface_rows(t))[0]
        assert row[3] == "okay"
        assert row[4] == "disabled: /soc"

    def test_missing_status_vs_unreadable_properties(self):
        t = tree()
        del t["/soc/serial@1"]["status"]
        assert list(rpi.interface_rows(t))[0][3] == "okay (implicit)"
        t["/soc/serial@1"][None] = None
        assert list(rpi.interface_rows(t))[0][3] == "Unknown"

    def test_alias_dedup_and_aliasless_usb(self):
        t = tree()
        t["/aliases"]["serial1"] = b"/soc/serial@1\x00"
        t["/soc/usb@2"] = {
            "compatible": b"brcm,bcm2835-usb\x00",
            "dr_mode": b"peripheral\x00",
        }
        rows = list(rpi.interface_rows(t))
        assert len(rows) == 2
        assert rows[0][0] == "serial0, serial1"
        assert rows[1][5] == "peripheral"

    def test_broken_alias_visible(self):
        t = tree()
        t["/aliases"]["spi0"] = b"/soc/missing\x00"
        t["/aliases"]["i2c0"] = b"bad"
        rows = list(rpi.interface_rows(t))
        assert any(r[0] == "spi0" and r[3] == "Unknown" for r in rows)
        assert any(r[1] == "Diagnostic" for r in rows)

    def test_non_controller_child_excluded(self):
        t = tree()
        t["/soc/spi@2/device@0"] = {"compatible": b"spidev\x00"}
        assert len(list(rpi.interface_rows(t))) == 1

    def test_bad_status_and_mode_not_defaulted(self):
        t = tree()
        t["/soc/serial@1"]["status"] = b"okay"
        t["/soc/usb@2"] = {"compatible": b"generic-xhci\x00", "dr_mode": b""}
        rows = list(rpi.interface_rows(t))
        assert rows[0][3] == "Unknown"
        assert rows[1][5] == "Unknown"

    def test_fail_reserved_not_available(self):
        for value in ("fail", "reserved", "disabled", "fail-memory"):
            t = tree()
            t["/soc"]["status"] = value.encode() + b"\x00"
            assert value in list(rpi.interface_rows(t))[0][4]

    def test_non_pi_rejected(self):
        t = tree()
        t["/"]["compatible"] = b"linux,dummy-virt\x00"
        with pytest.raises(ValueError):
            list(rpi.interface_rows(t))
