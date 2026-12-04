# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Recover gpiolib ownership/configuration, not electrical pin levels."""

from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols.linux.raspberrypi import artifacts
from typing import Iterator, List
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux.rpi import _output
import logging
from volatility3.framework.symbols.linux.raspberrypi import gpio as gpio_evidence
from volatility3.plugins.linux.rpi._legacy import gpio as _compat


# Stable gpiolib descriptor flag positions (Linux 6.8/6.12 and newer).
# Unknown bits are retained, never silently interpreted as hardware state.


vollog = logging.getLogger(__name__)


read_string = _compat.read_string
label_layout = _compat.label_layout
flag_summary = _compat.flag_summary
node_compatibles = _compat.node_compatibles
platform_compatibles = _compat.platform_compatibles
pi4_controller = _compat.pi4_controller
scan_gpio = _compat.scan_gpio
display_row = _compat.display_row
FLAG_NAMES = _compat.FLAG_NAMES
PI4_HEADER = _compat.PI4_HEADER


class Gpio(interfaces.plugins.PluginInterface):
    """Report GPIO consumers and cached descriptor configuration."""

    _required_framework_version = (2, 29, 0)
    _version = (1, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return _output.Output.requirements(legacy=("all", "details")) + [
            requirements.VersionRequirement(
                name="gpio_evidence", component=gpio_evidence.Gpio, version=(1, 0, 0)
            ),
            requirements.BooleanRequirement(
                name="allow-generic",
                description="Analyze generic Linux GPIO",
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="chip", description="Deprecated; use CLI filters", optional=True
            ),
            *[
                requirements.IntRequirement(
                    name=name,
                    description="Defensive GPIO traversal budget",
                    default=default,
                    optional=True,
                )
                for name, default in (
                    ("max-chips", raspberrypi.MAX_CHIPS),
                    ("max-lines", raspberrypi.MAX_LINES),
                    ("max-string", raspberrypi.MAX_STRING),
                )
            ],
        ]

    def _generator(self) -> Iterator[artifacts.Row]:
        _output.Output.deprecated_options(
            options=[
                name for name in ("all", "details", "chip") if self.config.get(name)
            ]
        )
        module_name = self.config["kernel"]
        kernel = self.context.modules[module_name]
        layer = self.context.layers[kernel.layer_name]
        compatible = gpio_evidence.platform_compatibles(kernel, layer)
        is_pi = any(value.startswith("raspberrypi,") for value in compatible)
        if not is_pi and not self.config.get("allow-generic", False):
            raise ValueError(
                "Raspberry Pi identity not established; use --allow-generic for generic Linux"
            )
        for record in gpio_evidence.Gpio.records(
            self.context,
            module_name,
            max_chips=self.config["max-chips"],
            max_lines=self.config["max-lines"],
            max_string=self.config["max-string"],
        ):
            for note in record["notes"]:
                vollog.warning("GPIO descriptor %#x: %s", record["address"], note)
            flags = record["flags"]
            requested = bool(flags & 1)
            yield (
                record["chip"],
                record["controller"],
                record["offset"],
                record["header"],
                record["name"],
                record["consumer"],
                requested,
                bool(flags & 2) if requested else None,
                bool(flags & 64) if requested else None,
                flags,
                record["address"],
                record["layout"],
                is_pi,
            )

    def run(self) -> renderers.TreeGrid:
        columns = [
            ("Chip", str),
            ("Controller", str),
            ("Offset", int),
            ("HeaderPin", int),
            ("LineName", str),
            ("Consumer", str),
            ("Requested", bool),
            ("Output", bool),
            ("ActiveLow", bool),
            ("RawFlags", format_hints.Hex),
            ("DescriptorVirtual", format_hints.Hex),
            ("ConsumerLayout", str),
            ("RaspberryPi", bool),
        ]
        return renderers.TreeGrid(
            columns, _output.Output.rows(self._generator(), columns=columns)
        )
