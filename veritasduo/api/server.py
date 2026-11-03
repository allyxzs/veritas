from fastapi import FastAPI
from pydantic import BaseModel
from veritasduo.core.dual_brain import VeritasDualBrain

api_app = FastAPI(
    title="VeritasDuo v2.0 REST API",
    description="Dual-Core Autonomous Verification, OSINT & Code Security Intelligence API",
    version="2.0.0",
)

brain = VeritasDualBrain()


class ClaimRequest(BaseModel):
    claim: str


class OSINTRequest(BaseModel):
    indicator: str


@api_app.get("/health")
def health_check():
    valid, msg = brain.ledger.verify_chain_integrity()
    return {"status": "online", "version": "2.0.0", "ledger_valid": valid, "ledger_info": msg}


@api_app.post("/verify/claim")
def api_verify_claim(payload: ClaimRequest):
    return brain.verify_claim(payload.claim)


@api_app.post("/verify/osint")
def api_verify_osint(payload: OSINTRequest):
    return brain.inspect_osint(payload.indicator)
