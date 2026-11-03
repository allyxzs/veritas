import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass
class VeritasDuoConfig:
    primary_model: str = os.getenv("VERITAS_MODEL_PRIMARY", "gpt-4o")
    secondary_model: str = os.getenv("VERITAS_MODEL_SECONDARY", "gemini-2.5-pro")
    consensus_threshold: float = float(os.getenv("CONSENSUS_THRESHOLD", "0.75"))
    strict_security_mode: bool = os.getenv("STRICT_SECURITY_MODE", "true").lower() == "true"
    ledger_db_path: str = os.getenv("VERITAS_LEDGER_DB", "./veritasduo_ledger.db")
    reports_dir: str = os.getenv("REPORTS_OUTPUT_DIR", "./reports_output")
    api_host: str = os.getenv("API_HOST", "127.0.0.1")
    api_port: int = int(os.getenv("API_PORT", "8080"))


settings = VeritasDuoConfig()
