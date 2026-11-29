"""Deterministic risk assessment (PLAN-v2 phase 9). See app/risk/engine.py for the rules and their limits."""

from app.risk.engine import RULES_VERSION, RiskAssessment, assess

__all__ = ["RULES_VERSION", "RiskAssessment", "assess"]
