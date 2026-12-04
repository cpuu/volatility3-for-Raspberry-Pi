"""Compatibility imports for the former Raspberry Pi shared helpers."""

from volatility3.framework.symbols.linux.raspberrypi import devicetree


DeviceTree = devicetree.DeviceTree
interface_strings = devicetree.interface_strings
INTERFACE_BINDINGS = devicetree.INTERFACE_BINDINGS
