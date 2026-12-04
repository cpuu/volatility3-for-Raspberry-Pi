# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Device Tree compatible bindings shared by Raspberry Pi plugins."""

import types

INTERFACE_BINDINGS = {
    "arm,pl011-axi": ("UART", "PL011 AXI UART"),
    "arm,pl011": ("UART", "PL011 UART"),
    "brcm,bcm2835-aux-uart": ("UART", "BCM2835 mini UART"),
    "brcm,bcm2711-i2c": ("I2C", "BCM2711 I2C"),
    "brcm,bcm2835-i2c": ("I2C", "BCM2835 I2C"),
    "brcm,bcm2711-hdmi-i2c": ("I2C", "BCM2711 HDMI I2C"),
    "brcm,bcm2835-spi": ("SPI", "BCM2835 SPI"),
    "brcm,bcm2835-aux-spi": ("SPI", "BCM2835 auxiliary SPI"),
    "brcm,bcm2708-usb": ("USB", "BCM2708 USB"),
    "brcm,bcm2835-usb": ("USB", "BCM2835 USB"),
    "brcm,bcm2711-xhci": ("USB", "BCM2711 xHCI"),
    "brcm,xhci-brcm-v2": ("USB", "Broadcom xHCI"),
    "generic-xhci": ("USB", "xHCI"),
}


FLAG_NAMES = {
    0: "requested",
    1: "output",
    2: "export",
    3: "sysfs",
    6: "active-low",
    7: "open-drain",
    8: "open-source",
    9: "irq",
    10: "irq-enabled",
    11: "hogged",
    12: "transitory",
    13: "pull-up",
    14: "pull-down",
    15: "bias-disabled",
    16: "edge-rising",
    17: "edge-falling",
    18: "clock-realtime",
    19: "clock-hte",
}


PI4_HEADER = dict(
    zip(
        (
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
            17,
            18,
            19,
            20,
            21,
            22,
            23,
            24,
            25,
            26,
            27,
        ),
        (
            27,
            28,
            3,
            5,
            7,
            29,
            31,
            26,
            24,
            21,
            19,
            23,
            32,
            33,
            8,
            10,
            36,
            11,
            12,
            35,
            38,
            40,
            15,
            16,
            18,
            22,
            37,
            13,
        ),
    )
)

# Defensive traversal budgets, not kernel ABI sizes. They cap corrupted linked
# lists and allocations; callers can explicitly raise them for larger captures.
MAX_NODES = 16384
MAX_PROPERTIES = 1024
MAX_VALUE = 65536
MAX_EEPROM = 65536
MAX_CHIPS = 64
MAX_LINES = 4096
MAX_STRING = 1024
# DTSpec v0.4 chapter 5: fixed big-endian FDT v17 layout and token values.
FDT_MAGIC = 0xD00DFEED
FDT_VERSION = 17
FDT_MAX_SIZE = 16 * 1024 * 1024  # Allocation budget; not an FDT format maximum.
FDT_MAX_DEPTH = 256  # Bound adversarial nesting independently of blob size.

# Raspberry Pi documented revision-code bit fields and firmware boot-mode values:
# https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#revision-codes
# https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#bootloader-configuration
BOARD_MAKERS = {
    0: "Sony UK",
    1: "Egoman",
    2: "Embest",
    3: "Sony Japan",
    4: "Embest",
    5: "Stadium",
}
BOARD_SOC = {0: "BCM2835", 1: "BCM2836", 2: "BCM2837", 3: "BCM2711", 4: "BCM2712"}
BOOT_MODES = {
    1: "SD/eMMC",
    2: "Network",
    3: "RPIBOOT",
    4: "USB mass storage",
    5: "BCM USB mass storage",
    6: "NVMe",
    7: "HTTP",
}

# Header size in the DTSpec v17 fixed binary representation.
FDT_HEADER_SIZE = 40

# Documented board type codes and legacy revision table, preserving ambiguous RAM.
BOARD_TYPES = {
    0: "A",
    1: "B",
    2: "A+",
    3: "B+",
    4: "2B",
    5: "Alpha",
    6: "CM1",
    8: "3B",
    9: "Zero",
    10: "CM3",
    12: "Zero W",
    13: "3B+",
    14: "3A+",
    16: "CM3+",
    17: "4B",
    18: "Zero 2 W",
    19: "400",
    20: "CM4",
    21: "CM4S",
    23: "5",
    24: "CM5",
    25: "500/500+",
    26: "CM5 Lite",
    27: "CM0",
}
OLD_BOARD_REVISIONS = {
    2: ("B", "1.0", 268435456, "Egoman"),
    3: ("B", "1.0", 268435456, "Egoman"),
    4: ("B", "2.0", 268435456, "Sony UK"),
    5: ("B", "2.0", 268435456, "Qisda"),
    6: ("B", "2.0", 268435456, "Egoman"),
    7: ("A", "2.0", 268435456, "Egoman"),
    8: ("A", "2.0", 268435456, "Sony UK"),
    9: ("A", "2.0", 268435456, "Qisda"),
    13: ("B", "2.0", 536870912, "Egoman"),
    14: ("B", "2.0", 536870912, "Sony UK"),
    15: ("B", "2.0", 536870912, "Egoman"),
    16: ("B+", "1.2", 536870912, "Sony UK"),
    17: ("CM1", "1.0", 536870912, "Sony UK"),
    18: ("A+", "1.1", 268435456, "Sony UK"),
    19: ("B+", "1.2", 536870912, "Embest"),
    20: ("CM1", "1.0", 536870912, "Embest"),
    21: ("A+", "1.1", None, "Embest"),
}

# Tables describe bindings, not mutable per-run caches.
INTERFACE_BINDINGS = types.MappingProxyType(INTERFACE_BINDINGS)
FLAG_NAMES = types.MappingProxyType(FLAG_NAMES)
PI4_HEADER = types.MappingProxyType(PI4_HEADER)
BOARD_MAKERS = types.MappingProxyType(BOARD_MAKERS)
BOARD_SOC = types.MappingProxyType(BOARD_SOC)
BOOT_MODES = types.MappingProxyType(BOOT_MODES)
BOARD_TYPES = types.MappingProxyType(BOARD_TYPES)
OLD_BOARD_REVISIONS = types.MappingProxyType(OLD_BOARD_REVISIONS)
