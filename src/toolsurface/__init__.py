"""toolsurface: audit the tool surface of an AI agent (MCP manifests or FastMCP-style Python source)."""

from .load import load, load_manifest, load_python
from .model import CAPS, Finding, Param, Tool
from .scan import Scan, scan

__all__ = ["CAPS", "Finding", "Param", "Scan", "Tool", "load", "load_manifest", "load_python", "scan"]
__version__ = "0.1.0"
