# Donated under VFI Individual Contributor Licensing Agreement
# Original contribution by Jaeyou Park (cpuu); see CONTRIBUTION_SCOPE.md.

"""Reusable image-free test fixtures for actual Volatility contexts and layers."""

import pytest

from volatility3.framework import contexts
from volatility3.framework.layers import physical


@pytest.fixture
def byte_layer():
    """Build an independent byte layer without replacing memory reads with fakes."""

    def build(data):
        context = contexts.Context()
        layer = physical.BufferDataLayer(context, "buffer", "buffer", data)
        context.layers.add_layer(layer)
        return layer

    return build
