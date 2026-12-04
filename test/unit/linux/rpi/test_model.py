# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

import pytest
from volatility3.plugins.linux.rpi import model as rpi


def props():
    return {
        ("/", "model"): b"Raspberry Pi 4 Model B Rev 1.4\x00",
        ("/", "compatible"): b"raspberrypi,4-model-b\x00brcm,bcm2711\x00",
        ("/", "serial-number"): b"1000000015089641\x00",
        ("/system", "linux,serial"): bytes.fromhex("1000000015089641"),
        ("/system", "linux,revision"): bytes.fromhex("00d03114"),
    }


class TestModelTests:
    def test_pi4_identity(self):
        assert rpi.board_summary(props()) == (
            "Raspberry Pi 4 Model B",
            "raspberrypi,4-model-b",
            "1.4",
            "1000000015089641",
            "0x00d03114",
            "8 GB",
            "Sony UK",
            "BCM2711",
            "ok",
        )

    def test_fedora_missing_code_not_inferred_from_same_model(self):
        p = props()
        del p["/system", "linux,revision"]
        row = rpi.board_summary(p)
        assert row[2] == "1.4"
        assert row[5:7] == ("Not available", "Not available")
        assert "revision code missing" in row[-1]

    def test_unknown_fields_and_high_flags(self):
        assert rpi.decode_board_revision(4040175892) == rpi.decode_board_revision(
            13644052
        )
        d = rpi.decode_board_revision(16777215)
        assert d["ram"] == "Other"
        assert "Unknown" in d["manufacturer"]
        assert "Unknown" in d["soc"]

    def test_old_codes(self):
        d = rpi.decode_board_revision(5)
        assert (d["ram"], d["manufacturer"], d["revision"]) == (
            "256 MB",
            "Qisda",
            "2.0",
        )
        assert rpi.decode_board_revision(21)["ram"] == "256 MB / 512 MB"
        assert rpi.decode_board_revision(0)["manufacturer"] == "Unknown"

    def test_new_pi5_and_other_memory(self):
        assert rpi.decode_board_revision(14696817)["ram"] == "16 GB"
        p = props()
        p["/system", "linux,revision"] = (15741204).to_bytes(4, "big")
        p["/chosen", "rpi-sdram-size-gbit"] = (192).to_bytes(4, "big")
        assert rpi.board_summary(p)[5] == "24576 MB (firmware SDRAM property)"

    def test_serial_fallback_and_conflict(self):
        p = props()
        del p["/", "serial-number"]
        assert rpi.board_summary(p)[3] == "1000000015089641"
        p["/", "serial-number"] = b"0000000000000001\x00"
        assert "serial mismatch" in rpi.board_summary(p)[-1]

    def test_invalid_values_not_guessed(self):
        p = props()
        p["/system", "linux,revision"] = b"\x00"
        assert rpi.board_summary(p)[5] == "Not available"
        p["/", "model"] = b"broken"
        assert rpi.board_summary(p)[0] == "Not available"
        p["/", "compatible"] = b"linux,dummy-virt\x00"
        with pytest.raises(ValueError):
            rpi.board_summary(p)

    def test_soc_revision_conflict(self):
        p = props()
        p["/system", "linux,revision"] = (14696817).to_bytes(4, "big")
        assert "SoC mismatch" in rpi.board_summary(p)[-1]
        assert "revision mismatch" in rpi.board_summary(p)[-1]
