# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Raspberry Pi model analysis from captured kernel Device Tree data."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.linux.raspberrypi import artifacts
from volatility3.plugins.linux.rpi import _output
from typing import Iterator, List
from volatility3.plugins.linux.rpi._legacy import model as _compat


decode_board_revision = _compat.decode_board_revision
board_summary = _compat.board_summary


class Model(interfaces.plugins.PluginInterface):
    """Recover board identity and decode Raspberry Pi revision fields."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements(legacy=())

    def _generator(self) -> Iterator[artifacts.Row]:
        _output.Output.deprecated_options(
            options=[name for name in () if self.config.get(name, False)]
        )
        snapshot = _output.Output.collect(
            self.context,
            self.config["kernel"],
            max_nodes=self.config["max-nodes"],
            max_properties=self.config["max-properties"],
            max_value=self.config["max-value"],
        )
        yield from artifacts.Artifacts.model(snapshot)

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("Board", str),
            ("Compatible", str),
            ("Serial", str),
            ("SystemSerial", format_hints.Hex),
            ("RevisionCode", format_hints.Hex),
            ("RAMBytes", int),
            ("BoardManufacturer", str),
            ("SoC", str),
            ("BoardTypeCode", int),
            ("RevisionIndex", int),
            ("BoardType", str),
            ("HardwareRevision", str),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )
