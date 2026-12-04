# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

import pytest
from volatility3.plugins.linux.rpi import console as rpi


def tree():
    return {
        "/": {"compatible": b"raspberrypi,4-model-b\x00"},
        "/soc": {},
        "/aliases": {"serial0": b"/soc/serial@1\x00"},
        "/soc/serial@1": {
            "compatible": b"brcm,bcm2835-aux-uart\x00",
            "status": b"okay\x00",
        },
        "/chosen": {
            "stdout-path": b"serial0:115200n8\x00",
            "bootargs": b"console=ttyS0,115200 console=tty1\x00",
        },
    }


class TestConsoleTests:
    def test_alias_resolution(self):
        assert rpi.console_summary(tree()) == (
            "serial0:115200n8",
            "BCM2835 mini UART",
            "okay",
            "okay",
            "ttyS0,115200 | tty1",
            "ok",
            "/soc/serial@1",
            "/chosen/stdout-path",
        )

    def test_absolute_and_legacy_stdout(self):
        t = tree()
        del t["/chosen"]["stdout-path"]
        t["/chosen"]["linux,stdout-path"] = b"/soc/serial@1:9600n8\x00"
        r = rpi.console_summary(t)
        assert r[6] == "/soc/serial@1"
        assert r[7] == "/chosen/linux,stdout-path"

    def test_primary_wins_over_legacy(self):
        t = tree()
        t["/chosen"]["linux,stdout-path"] = b"bad\x00"
        assert rpi.console_summary(t)[7] == "/chosen/stdout-path"

    def test_disabled_target_and_parent_reported(self):
        t = tree()
        t["/soc/serial@1"]["status"] = b"disabled\x00"
        t["/soc"]["status"] = b"disabled\x00"
        r = rpi.console_summary(t)
        assert r[2:4] == ("disabled", "disabled: /soc")
        assert "target unavailable" in r[5]
        assert "ancestor unavailable" in r[5]

    def test_missing_is_not_disabled(self):
        t = tree()
        del t["/soc/serial@1"]["status"]
        assert rpi.console_summary(t)[2] == "okay (implicit)"
        t["/soc/serial@1"][None] = None
        assert rpi.console_summary(t)[2] == "Unknown"

    def test_console_order_quotes_and_init(self):
        t = tree()
        t["/chosen"]["bootargs"] = (
            b'console="ttyS0,115200" console=tty1 console=tty1 -- console=ignore\x00'
        )
        assert rpi.console_summary(t)[4] == "ttyS0,115200 | tty1 | tty1"

    def test_absent_console_vs_absent_args(self):
        t = tree()
        t["/chosen"]["bootargs"] = b"root=LABEL=writable\x00"
        assert rpi.console_summary(t)[4] == "(none specified)"
        del t["/chosen"]["bootargs"]
        assert rpi.console_summary(t)[4] == "Not available"

    def test_broken_alias_and_malformed_quoting(self):
        t = tree()
        t["/aliases"]["serial0"] = b"not-a-path\x00"
        t["/chosen"]["bootargs"] = b'console="oops\x00'
        r = rpi.console_summary(t)
        assert r[2] == "Unknown"
        assert r[4] == "Not available"
        assert "alias" in r[5]

    def test_non_pi_rejected(self):
        t = tree()
        t["/"]["compatible"] = b"linux,dummy-virt\x00"
        with pytest.raises(ValueError):
            rpi.console_summary(t)
