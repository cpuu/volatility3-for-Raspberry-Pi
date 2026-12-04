# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Raw Raspberry Pi Device Tree and EEPROM configuration recovery."""

import logging
from volatility3.plugins.linux.rpi import common
from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.linux.raspberrypi import artifacts
from typing import Iterator, List
from volatility3.framework.symbols.linux.raspberrypi import evidence
from volatility3.plugins.linux.rpi import _output
from volatility3.plugins.linux.rpi._legacy import rpi as _compat


vollog = logging.getLogger(__name__)


decode_value = _compat.decode_value
eeprom_region = _compat.eeprom_region
read_eeprom = _compat.read_eeprom
category = _compat.category


class Rpi(common.DeviceTree, interfaces.plugins.PluginInterface):
    """Raw Device Tree properties and declared EEPROM bytes with separate address spaces."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements() + [
            requirements.VersionRequirement(
                name="device_tree", component=common.DeviceTree, version=(1, 1, 0)
            ),
            requirements.BooleanRequirement(
                name="allow-generic",
                description="Analyze an unverified/non-Pi DT",
                default=False,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max-eeprom",
                description="Maximum EEPROM bytes",
                default=65536,
                optional=True,
            ),
        ]

    def _generator(self) -> Iterator[artifacts.Row]:
        snapshot = evidence.DeviceTree.collect(
            self.context,
            self.config["kernel"],
            max_nodes=self.config["max-nodes"],
            max_properties=self.config["max-properties"],
            max_value=self.config["max-value"],
        )
        is_pi = snapshot.is_pi()
        if not is_pi and not self.config.get("allow-generic", False):
            raise ValueError("Root compatible does not establish Raspberry Pi identity")
        for prop in snapshot.properties.values():
            yield (
                is_pi,
                "device-tree",
                prop.path,
                prop.name,
                prop.node_address,
                prop.property_address,
                prop.value_address,
                None,
                prop.length,
                None if prop.raw is None else prop.raw.hex(),
            )
        if is_pi:
            try:
                region = evidence.DeviceTree.eeprom(
                    self.context,
                    self.config["kernel"],
                    snapshot=snapshot,
                    max_size=self.config["max-eeprom"],
                )
                if region is not None:
                    path, address, raw = region
                    yield (
                        True,
                        "eeprom-config",
                        path,
                        "blconfig",
                        None,
                        None,
                        None,
                        address,
                        len(raw),
                        raw.hex(),
                    )
            except (exceptions.InvalidAddressException, ValueError) as error:
                vollog.warning("EEPROM recovery unavailable: %s", error)

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("RaspberryPi", bool),
            ("Source", str),
            ("Path", str),
            ("Property", str),
            ("NodeVirtual", format_hints.Hex),
            ("PropertyVirtual", format_hints.Hex),
            ("ValueVirtual", format_hints.Hex),
            ("ValuePhysical", format_hints.Hex),
            ("Length", int),
            ("RawHex", str),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )
