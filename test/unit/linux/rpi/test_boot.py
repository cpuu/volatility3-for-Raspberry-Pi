# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

import pytest
from volatility3.plugins.linux.rpi import boot as rpi


def props():
    return {
        ("/", "compatible"): b"raspberrypi,4-model-b\x00brcm,bcm2711\x00",
        ("/chosen", "os_prefix"): b"rollback-1017/\x00",
        ("/chosen", "bootargs"): b"console=tty1 root=LABEL=writable rootwait\x00",
        ("/chosen/bootloader", "boot-mode"): bytes.fromhex("00000001"),
        ("/chosen/bootloader", "partition"): bytes.fromhex("00000001"),
        ("/chosen/bootloader", "tryboot"): bytes.fromhex("00000001"),
    }


class TestBootTests:
    def test_known_boot(self):
        assert rpi.boot_summary(props()) == (
            "SD/eMMC",
            "1",
            "Yes",
            "rollback-1017/",
            "LABEL=writable",
            "ok",
        )

    def test_empty_prefix_distinct_from_absent(self):
        p = props()
        p["/chosen", "os_prefix"] = b"\x00"
        assert rpi.boot_summary(p)[3] == "(none)"
        del p["/chosen", "os_prefix"]
        assert rpi.boot_summary(p)[3] == "Not available"
        assert "missing" in rpi.boot_summary(p)[-1]

    def test_unknown_and_malformed_numbers(self):
        p = props()
        p["/chosen/bootloader", "boot-mode"] = (55).to_bytes(4, "big")
        p["/chosen/bootloader", "tryboot"] = (2).to_bytes(4, "big")
        p["/chosen/bootloader", "partition"] = b"\x01"
        row = rpi.boot_summary(p)
        assert row[:3] == ("Unknown (0x37)", "Not available", "Unknown (2)")

    def test_quotes_duplicates_init_arguments(self):
        p = props()
        p["/chosen", "bootargs"] = (
            b'root="LABEL=My Disk" root=/dev/mmcblk0p2 -- root=not-kernel\x00'
        )
        row = rpi.boot_summary(p)
        assert row[4] == "LABEL=My Disk | /dev/mmcblk0p2"
        assert "multiple root=" in row[-1]

    def test_empty_missing_and_malformed_root(self):
        for args in (b"root=\x00", b"console=tty1\x00", b'root="unclosed\x00'):
            p = props()
            p["/chosen", "bootargs"] = args
            assert rpi.boot_summary(p)[-1] != "ok"

    def test_invalid_text_and_non_pi(self):
        p = props()
        p["/chosen", "os_prefix"] = b"bad\x00data\x00"
        assert rpi.boot_summary(p)[3] == "Not available"
        p["/", "compatible"] = b"linux,dummy-virt\x00"
        with pytest.raises(ValueError):
            rpi.boot_summary(p)

    def test_all_boot_modes(self):
        for code, name in [
            (2, "Network"),
            (3, "RPIBOOT"),
            (4, "USB mass storage"),
            (5, "BCM USB mass storage"),
            (6, "NVMe"),
            (7, "HTTP"),
        ]:
            p = props()
            p["/chosen/bootloader", "boot-mode"] = code.to_bytes(4, "big")
            assert rpi.boot_summary(p)[0] == name
