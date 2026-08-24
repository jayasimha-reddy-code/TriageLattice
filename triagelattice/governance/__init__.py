"""Governance package — the deterministic safety core of TriageLattice.

Everything in this package is **strictly non-LLM**.  No function here may call
a model, and no rule may be derived from model output at runtime.  That
constraint is the entire point of the architecture: the LLM proposes, the
PolicyGuardian authorises, the executor acts.
"""

from triagelattice.governance.schemas import (
    ExecutionRecord,
    PolicyDecision,
    PolicyTestCase,
    ProposedAction,
    RuleEvaluation,
)

__all__ = [
    "ExecutionRecord",
    "PolicyDecision",
    "PolicyTestCase",
    "ProposedAction",
    "RuleEvaluation",
]
