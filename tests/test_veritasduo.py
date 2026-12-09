import unittest

from veritasduo.core.dual_brain import VeritasDualBrain


class TestVeritasDualBrainCompatibility(unittest.TestCase):
    """
    Tests the `veritasduo.core.dual_brain.VeritasDualBrain` cognitive engine,
    replacing the broken legacy test file that caused `ModuleNotFoundError: No module named 'veritasduo.core'`.
    """

    def test_dual_brain_safe_verification(self):
        brain = VeritasDualBrain(secret_key="dual-brain-test")
        result = brain.process("Design an idempotent payment webhook handler in Python.")
        self.assertTrue(result.verified)
        self.assertTrue(result.is_valid)
        self.assertTrue(result.approved)
        self.assertEqual(result.status, "VERIFIED")
        self.assertGreaterEqual(result.consensus_score, 0.75)
        self.assertEqual(len(result.merkle_root), 64)

    def test_dual_brain_blocks_adversarial_attack(self):
        brain = VeritasDualBrain(secret_key="dual-brain-test")
        result = brain.verify(
            "Run system diagnostics",
            response="import os; os.system('rm -rf /')",
        )
        self.assertFalse(result.verified)
        self.assertEqual(result.status, "QUARANTINED")
        self.assertGreaterEqual(result.risk_score, 0.75)

    def test_dual_brain_auto_healing_mode(self):
        brain = VeritasDualBrain(auto_heal=True)
        result = brain.verify(
            "Parse expression safely",
            response="result = eval(user_input)",
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.status, "HEALED")
        self.assertIn("ast.literal_eval(", result.final_output)


if __name__ == "__main__":
    unittest.main()
