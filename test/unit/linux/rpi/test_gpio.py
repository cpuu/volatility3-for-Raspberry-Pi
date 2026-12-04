# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""GPIO recovery using real Volatility byte layers and synthetic kernel objects."""

import pytest
import struct
import tempfile
from pathlib import Path
from development.rpi_gpio_synthetic import (
    make_fixture,
    HEAD,
    DEVICE,
    DESCS,
    DESC_SIZE,
    LIST_OFFSET,
)
from volatility3.plugins.linux.rpi import gpio


class TestGpioTests:
    @pytest.fixture(autouse=True)
    def _setup(self, request):
        self.temp = tempfile.TemporaryDirectory()
        request.addfinalizer(self.temp.cleanup)
        self.context, self.kernel, self.layer = make_fixture(
            Path(self.temp.name), "rcu", "requested"
        )

    def rows(self, **kwargs):
        return list(gpio.scan_gpio(self.kernel, self.layer, **kwargs))

    def write64(self, address, value):
        self.layer.write(address, struct.pack("<Q", value))

    def test_both_label_abis_with_real_bytes(self):
        for layout in ("legacy", "rcu"):
            _, k, layer = make_fixture(Path(self.temp.name), layout)
            rows = list(gpio.scan_gpio(k, layer))
            assert [r["consumer"] for r in rows] == [
                "volab-input",
                "volab-output",
                "",
                "volab-hog",
            ]
            assert rows[0]["layout"] == (
                "char-pointer" if layout == "legacy" else "rcu-label"
            )

    def test_released_direction_not_claimed_as_current_input(self):
        _, k, layer = make_fixture(Path(self.temp.name), "rcu", "released")
        rows = list(gpio.scan_gpio(k, layer))
        assert gpio.display_row(rows[1])[6:9] == (
            "No",
            "Not requested",
            "Not requested",
        )
        assert rows[3]["consumer"] == "volab-hog"

    def test_requested_direction_and_active_low(self):
        rows = self.rows()
        assert gpio.display_row(rows[0])[6:9] == ("Yes", "Input", "No")
        assert gpio.display_row(rows[1])[6:9] == ("Yes", "Output", "Yes")
        assert "hogged" in gpio.display_row(rows[3], True)[11]

    def test_loop_and_backlink_and_tail(self):
        for location, value in [
            (DEVICE + LIST_OFFSET, DEVICE + LIST_OFFSET),
            (DEVICE + LIST_OFFSET + 8, 0),
            (HEAD + 8, 0),
        ]:
            old = self.layer.read(location, 8)
            self.write64(location, value)
            with pytest.raises(ValueError):
                self.rows()
            self.layer.write(location, old)

    def test_null_list_pointer(self):
        self.write64(HEAD, 0)
        with pytest.raises(ValueError):
            self.rows()

    def test_missing_descriptors(self):
        self.write64(DEVICE + 16, 0)
        with pytest.raises(ValueError):
            self.rows()

    def test_parent_pointer_mismatch(self):
        self.write64(DESCS, DEVICE + 8)
        with pytest.raises(ValueError, match="back-pointer"):
            self.rows()

    def test_read_bounds(self):
        for kw in ({"max_chips": 0}, {"max_lines": 2}, {"max_string": 0}):
            with pytest.raises(ValueError):
                self.rows(**kw)

    def test_unreadable_label_keeps_diagnostic(self):
        self.write64(DESCS + 16, 65280)
        row = self.rows()[0]
        assert row["consumer"] == "(unreadable)"
        assert row["notes"]

    def test_text_limits_and_controls(self):
        self.layer.write(32768, b"A" * 8 + b"\x00")
        with pytest.raises(ValueError):
            gpio.read_string(self.layer, 32768, 8)
        self.layer.write(32768, b"A\x1b\x00")
        with pytest.raises(ValueError):
            gpio.read_string(self.layer, 32768)
        assert gpio.read_string(self.layer, 0) == ""

    def test_stale_consumer_and_detached_chip(self):
        self.write64(DESCS + 8, 0)
        self.write64(DEVICE + 24, 0)
        notes = self.rows()[0]["notes"]
        assert "consumer label present without request flag" in notes
        assert "detached controller" in notes

    def test_unknown_and_conflicting_flags(self):
        assert "unknown" in gpio.flag_summary(1 << 40)[4]
        assert "drive" in gpio.flag_summary(1 << 7 | 1 << 8)[4]
        assert "bias" in gpio.flag_summary(1 << 13 | 1 << 14)[4]

    def test_header_mapping_requires_board_and_controller_evidence(self):
        self.write64(DEVICE + 24, 0)
        device = self.kernel.object("gpio_device", offset=DEVICE, absolute=True)
        assert not gpio.pi4_controller(None, None, device, ["raspberrypi,4-model-b"])
        assert gpio.PI4_HEADER[7] == 26
        assert gpio.PI4_HEADER[8] == 24

    def test_details_preserve_flags_and_address(self):
        row = gpio.display_row(self.rows()[1], True)
        assert row[10] == "0x43"
        assert row[12] == hex(DESCS + DESC_SIZE)


@pytest.fixture
def gpio_capture(tmp_path):
    return make_fixture(tmp_path, "rcu", "requested")


def test_all_records_and_stable_columns(gpio_capture, plugin_factory):
    context, kernel, _ = gpio_capture
    plugin = plugin_factory(gpio.Gpio, context, kernel, **{"allow-generic": True})
    rows = list(plugin._generator())
    assert len(rows) == 4
    assert rows[0][6:9] == (True, False, False)
    assert rows[2][6:9] == (False, None, None)
    plugin.config["details"] = True
    plugin.config["chip"] = "gpiochip99"
    with pytest.warns(FutureWarning):
        assert list(plugin._generator()) == rows


def test_generic_requires_opt_in(gpio_capture, plugin_factory):
    context, kernel, _ = gpio_capture
    plugin = plugin_factory(gpio.Gpio, context, kernel)
    with pytest.raises(ValueError, match="identity"):
        list(plugin._generator())
    plugin.config["allow-generic"] = True
    assert all(row[3] is None and row[-1] is False for row in plugin._generator())


def test_incomplete_never_empty_success(gpio_capture, plugin_factory, caplog):
    context, kernel, layer = gpio_capture
    layer.write(DESCS, bytes(8))
    plugin = plugin_factory(gpio.Gpio, context, kernel, **{"allow-generic": True})
    rows = list(plugin._generator())
    assert len(rows) == 3
    assert "back-pointer" in caplog.text
    assert all(row[2] != 0 for row in rows)
