"""Domain API routers for TriageLattice."""

from triagelattice.auth.routes import router as auth_router
from triagelattice.governance.routes import router as governance_router
from triagelattice.incidents.routes import router as incidents_router
from triagelattice.integrations.routes import router as integrations_router
from triagelattice.llm.routes import router as llm_router
from triagelattice.telemetry.routes import router as demo_router

__all__ = [
    "auth_router",
    "governance_router",
    "incidents_router",
    "integrations_router",
    "llm_router",
    "demo_router",
]
