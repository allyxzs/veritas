"""
VeritasDuo Core Subpackage (Backwards-Compatible Bridge + DualBrain Engine).
Ensures seamless compatibility with legacy `veritasduo.core.dual_brain` imports
while exposing the v3.5 VeritasTria Cryptographic & Self-Healing Engine.
"""

from veritasduo.core.dual_brain import DualBrainResult, VeritasDualBrain

__all__ = ["DualBrainResult", "VeritasDualBrain"]
