"""Shipped test-support package for TriageLattice.

This package holds artefacts that are **not** pytest test modules but that the
product ships and the test suite depends on:

* :mod:`triagelattice.tests.matrix` — the authoritative PolicyGuardian
  adversarial matrix (49 cases), used by ``triagectl.py policy-matrix``,
  by ``POST /api/policy/matrix`` and by ``tests/test_policy_guardian.py``.

It lives *inside* the package rather than under the top-level ``tests/``
directory because it is product surface: the CLI and the HTTP API both import
it, so it must be importable from an installed distribution.  The top-level
``tests/`` directory holds the pytest suite, which is a development artefact.
"""

__all__: list[str] = []
