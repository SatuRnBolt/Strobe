"""Decoupled Dynamic Verification & LLM Reasoning Trace Plugin.

Consumes ``prerequisites.json`` (``construction_plans`` / ``ordered_steps``)
plus captured frontend assets as read-only inputs, synthesizes executable HTTP
requests for ``partial`` / ``unresolved`` steps using an LLM while preserving
full model reasoning/thinking traces, executes them against a live target (with
4xx/5xx error feedback repair), and exports a standalone ``replay_test.py``
script plus structured ``dynamic_verified`` evidence.
"""

from .plugin import run_dynamic_verifier

__all__ = ["run_dynamic_verifier"]
