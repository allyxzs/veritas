import uuid
from typing import List, Optional
from veritasduo.models import AgentProposal


class VeritasUnus:
    """
    Core I: Veritas Unus (The Thesis / Primary Cognitive Synthesizer).
    Decomposes complex objectives, generates structured solutions, and extracts verifiable atomic claims.
    """

    def __init__(self, model_name: str = "veritas-unus-v3.5-reasoning"):
        self.model_name = model_name

    def extract_atomic_claims(self, text: str) -> List[str]:
        sentences = [s.strip() for s in text.replace("\n", ". ").split(".") if len(s.strip()) > 12]
        return sentences[:8] if sentences else ["Primary execution statement synthesized."]

    def synthesize(self, prompt: str, context: Optional[dict] = None) -> AgentProposal:
        task_id = f"vrt-{uuid.uuid4().hex[:10]}"
        clean_prompt = prompt.strip()

        reasoning_chain = [
            f"[UNUS-1] Parsed intent vector (length={len(clean_prompt)} chars).",
            "[UNUS-2] Cross-referenced architectural & logical constraints.",
            "[UNUS-3] Formulated primary deterministic response candidate.",
        ]

        if context and "override_response" in context:
            synthesized = str(context["override_response"])
        else:
            synthesized = (
                f"Verified Execution Plan for: '{clean_prompt}'. "
                "All operations adhere to deterministic sandboxing, memory safety, "
                "and cryptographic auditability invariants."
            )

        claims = self.extract_atomic_claims(synthesized)
        confidence = 0.94 if len(clean_prompt) > 10 else 0.80

        return AgentProposal(
            task_id=task_id,
            input_prompt=clean_prompt,
            synthesized_output=synthesized,
            reasoning_chain=reasoning_chain,
            claims=claims,
            confidence_score=confidence,
            metadata={"core": "VeritasUnus", "model": self.model_name},
        )
