# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Raspberry Pi interfaces analysis from captured kernel Device Tree data."""

from volatility3.framework import renderers
from volatility3.framework import interfaces
from volatility3.framework.symbols.linux.raspberrypi import artifacts
from volatility3.plugins.linux.rpi import _output
from typing import Iterator, List
from volatility3.plugins.linux.rpi._legacy import interfaces as _compat


interface_rows = _compat.interface_rows


class Interfaces(interfaces.plugins.PluginInterface):
    """List Device Tree controller bindings, aliases and availability."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements(legacy=("details",))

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
        yield from artifacts.Artifacts.interfaces(snapshot)

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("Path", str),
            ("Alias", str),
            ("Compatible", str),
            ("InterfaceType", str),
            ("Controller", str),
            ("DTStatus", str),
            ("Available", bool),
            ("ParentsAvailable", bool),
            ("USBMode", str),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )
