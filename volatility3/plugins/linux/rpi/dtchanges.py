# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Raspberry Pi dtchanges analysis from captured kernel Device Tree data."""

from volatility3.framework.symbols.linux.raspberrypi import fdt
from volatility3.framework import renderers
from volatility3.framework.configuration import requirements
from volatility3.framework import interfaces
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.linux.raspberrypi import artifacts, evidence
from volatility3.plugins.linux.rpi import _output
from typing import Iterator, List
from volatility3.plugins.linux.rpi._legacy import dtchanges as _compat


dtchanges_fdt_header = _compat.dtchanges_fdt_header
dtchanges_parse_fdt = _compat.dtchanges_parse_fdt
dtchanges_compare = _compat.dtchanges_compare
DTCHANGES_MAX_FDT_SIZE = _compat.DTCHANGES_MAX_FDT_SIZE
DTCHANGES_SCOPE = _compat.DTCHANGES_SCOPE


class DtChanges(interfaces.plugins.PluginInterface):
    """Compare the retained boot FDT with the captured live Device Tree."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements(legacy=("details", "include-generated")) + [
            requirements.VersionRequirement(
                name="fdt", component=fdt.Fdt, version=(1, 0, 0)
            )
        ]

    def _generator(self) -> Iterator[artifacts.Row]:
        _output.Output.deprecated_options(
            options=[
                name
                for name in ("details", "include-generated")
                if self.config.get(name, False)
            ]
        )
        snapshot = _output.Output.collect(
            self.context,
            self.config["kernel"],
            max_nodes=self.config["max-nodes"],
            max_properties=self.config["max-properties"],
            max_value=self.config["max-value"],
        )
        kernel = self.context.modules[self.config["kernel"]]
        address = int(kernel.object_from_symbol("initial_boot_params"))
        if not address:
            raise ValueError("NULL retained FDT pointer")
        properties, nodes = fdt.Fdt.read(self.context, kernel.layer_name, address)
        boot = evidence.Snapshot(
            {
                (path, name): evidence.Property(
                    path, name, 0, 0, address + offset, len(raw), raw
                )
                for path, name, offset, raw in properties
            },
            nodes,
            set(),
            True,
        )
        yield from artifacts.Artifacts.changes(boot, snapshot)

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("Change", str),
            ("Path", str),
            ("Property", str),
            ("BootRawHex", str),
            ("LiveRawHex", str),
            ("BootValueVirtual", format_hints.Hex),
            ("LiveValueVirtual", format_hints.Hex),
            ("MatchesGeneratedName", bool),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )
