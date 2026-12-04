# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Raspberry Pi firmware analysis from captured kernel Device Tree data."""

import datetime
from volatility3.framework.configuration import requirements
from volatility3.framework import renderers
from volatility3.framework import interfaces
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.linux.raspberrypi import artifacts
from volatility3.plugins.linux.rpi import _output
from typing import Iterator, List, Tuple
from volatility3.plugins import timeliner
from volatility3.plugins.linux.rpi._legacy import firmware as _compat


firmware_summary = _compat.firmware_summary


class Firmware(interfaces.plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Recover firmware versions, build/update times and bootloader metadata."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements(legacy=("details",)) + [
            requirements.VersionRequirement(
                name="timeline",
                component=timeliner.TimeLinerInterface,
                version=(1, 0, 0),
            )
        ]

    def _generator(self) -> Iterator[artifacts.Row]:
        _output.Output.deprecated_options(
            options=[name for name in ("details",) if self.config.get(name, False)]
        )
        snapshot = _output.Output.collect(
            self.context,
            self.config["kernel"],
            max_nodes=self.config["max-nodes"],
            max_properties=self.config["max-properties"],
            max_value=self.config["max-value"],
        )
        yield from artifacts.Artifacts.firmware(snapshot)

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("BootloaderVersion", str),
            ("EEPROMBuildUTC", datetime.datetime),
            ("EEPROMBuildRaw", int),
            ("EEPROMUpdateUTC", datetime.datetime),
            ("EEPROMUpdateRaw", int),
            ("UBootVersion", str),
            ("UEFISystemTablePhysical", format_hints.Hex),
            ("WarningsRawHex", str),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )

    def generate_timeline(
        self,
    ) -> Iterator[Tuple[str, timeliner.TimeLinerType, datetime.datetime]]:
        """Firmware build/update times, never inferred system boot timestamps."""
        for row in self._generator():
            for label, index in (("EEPROM build", 1), ("EEPROM update", 3)):
                if row[index] is not None:
                    yield label, timeliner.TimeLinerType.MODIFIED, row[index]
