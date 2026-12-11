"""Synthetic re-creation of the Dutch childcare benefits case (toeslagenaffaire).
All data is generated. No real personal data is used."""
from .families import generate_families, GROUPS
from .scorer import RiskScorer, NATIONALITY_WEIGHT, DUAL_NATIONALITY_WEIGHT

__all__ = ["generate_families", "GROUPS", "RiskScorer", "NATIONALITY_WEIGHT",
           "DUAL_NATIONALITY_WEIGHT"]
