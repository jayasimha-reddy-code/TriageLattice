"""Network alert triage with rule-based approval and simulated containment."""

__version__ = "1.0.0"

from triagelattice.config import Settings, load_settings  # noqa: F401
from triagelattice.errors import TriageLatticeError  # noqa: F401

__all__ = ["Settings", "TriageLatticeError", "__version__", "load_settings"]
