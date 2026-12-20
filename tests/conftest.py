"""Shared setup for the test suite."""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Fill scapy's on-disk cache before the worker processes start.

    Scapy writes its lookup tables to the user's cache folder on first
    import. On a machine with an empty cache, workers importing it at the
    same moment collide on those files and fail to collect.
    """
    if not hasattr(config, "workerinput"):
        import scapy.layers.inet  # noqa: F401
        import scapy.layers.l2  # noqa: F401
