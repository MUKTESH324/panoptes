"""Panoptes — an AI-assisted web vulnerability scanner for authorized security testing.

Panoptes crawls a target, runs a plugin suite of non-destructive vulnerability
checks, optionally uses an LLM provider to generate context-aware payloads, and
produces findings that can be exported to JSON, SARIF, Markdown and HTML.

Panoptes is built for *authorized* testing only. Every scan is gated by an explicit
authorization flag and a scope allowlist (see :mod:`panoptes.scope`).
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

try:
    # Single source of truth: the installed package version from pyproject.
    __version__ = _pkg_version("panoptes-scanner")
except PackageNotFoundError:  # running from a source tree without an install
    __version__ = "0.0.0+dev"

__all__ = ["__version__"]
