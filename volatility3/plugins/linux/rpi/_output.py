# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Shared plugin boundary: configuration, deprecation notices and renderer values."""

import logging
import warnings
from typing import Iterator, List, Sequence, Tuple, Type
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.constants.linux import raspberrypi
from volatility3.framework.symbols.linux.raspberrypi import artifacts, evidence
from volatility3.framework.renderers import format_hints


vollog = logging.getLogger(__name__)


class Output(interfaces.configuration.VersionableInterface):
    """Versioned presentation helpers; never called from core evidence readers."""

    _version = (1, 0, 0)

    @classmethod
    def requirements(
        cls, *, legacy: Sequence[str] = ()
    ) -> List[interfaces.configuration.RequirementInterface]:
        """Declare the common reader APIs and retain deprecated cosmetic flags."""
        result = [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["AArch64", "Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pi_evidence", component=evidence.DeviceTree, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(
                name="pi_artifacts", component=artifacts.Artifacts, version=(1, 0, 0)
            ),
            requirements.VersionRequirement(
                name="pi_output", component=cls, version=(1, 0, 0)
            ),
        ]
        for name, default in (
            ("max-nodes", raspberrypi.MAX_NODES),
            ("max-properties", raspberrypi.MAX_PROPERTIES),
            ("max-value", raspberrypi.MAX_VALUE),
        ):
            result.append(
                requirements.IntRequirement(
                    name=name,
                    description="Defensive traversal budget",
                    default=default,
                    optional=True,
                )
            )
        for name in legacy:
            result.append(
                requirements.BooleanRequirement(
                    name=name,
                    description="Deprecated compatibility flag; output now includes all fields and records",
                    default=False,
                    optional=True,
                )
            )
        return result

    @classmethod
    def collect(
        cls,
        context: interfaces.context.ContextInterface,
        module_name: str,
        *,
        max_nodes: int,
        max_properties: int,
        max_value: int,
    ) -> evidence.Snapshot:
        """Read evidence and require an unambiguous Raspberry Pi identity."""
        snapshot = evidence.DeviceTree.collect(
            context,
            module_name,
            max_nodes=max_nodes,
            max_properties=max_properties,
            max_value=max_value,
        )
        if not snapshot.is_pi():
            raise ValueError("Root compatible does not establish Raspberry Pi identity")
        return snapshot

    @classmethod
    def deprecated_options(cls, *, options: Sequence[str]) -> None:
        """Warn about deprecated display options and their removal date."""
        for name in options:
            warnings.warn(
                f"--{name} is no longer recommended and will be removed after 2027-12-04; output now includes all fields and records. Use CLI filters/column hiding.",
                FutureWarning,
            )

    @classmethod
    def rows(
        cls, rows: Iterator[artifacts.Row], *, columns: Sequence[Tuple[str, Type]]
    ) -> Iterator[Tuple[int, Tuple]]:
        """Convert missing values only at the TreeGrid boundary; retain empty strings."""
        for row in rows:
            if len(row) != len(columns):
                raise ValueError("Pi row does not match its declared schema")
            yield (
                0,
                tuple(
                    renderers.NotAvailableValue()
                    if value is None
                    else format_hints.Hex(value)
                    if typ is format_hints.Hex
                    else value
                    for value, (_, typ) in zip(row, columns)
                ),
            )
