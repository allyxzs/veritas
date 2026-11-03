from veritasduo.core.dual_brain import VeritasDualBrain


def test_dual_brain_code_audit(tmp_path):
    sample_file = tmp_path / "vuln.py"
    sample_file.write_text(
        'API_KEY = "super_secret_12345"\n'
        'def run(x):\n'
        '    try:\n'
        '        return eval(x)\n'
        '    except:\n'
        '        pass\n',
        encoding="utf-8",
    )

    brain = VeritasDualBrain()
    report = brain.audit_code_file(str(sample_file))

    assert report.final_trust_score < 65
    assert len(report.alpha_inquisitor.evidences) >= 2
    assert len(report.beta_advocatus.evidences) >= 2
    assert report.verdict_status in {"CAUTION_REQUIRED", "COMPROMISED_OR_UNTRUSTED"}


def test_dual_brain_claim_verification():
    brain = VeritasDualBrain()
    fake_claim = "URGENTE!! Segredo revelado 100% garantido! Acesse http://10.0.0.1/secure-login.tk"
    report = brain.verify_claim(fake_claim)

    assert report.beta_advocatus.score < 50
    assert report.final_trust_score < 60


def test_cryptographic_ledger_integrity(tmp_path):
    db_file = tmp_path / "test_ledger.db"
    brain = VeritasDualBrain()
    brain.ledger.db_path = str(db_file)
    brain.ledger._init_db()

    r1 = brain.verify_claim("Segundo estudo da Universidade (DOI: 10.10/123), o protocolo TLS 1.3 reduz latência.")
    brain.ledger.append_record(r1)

    is_valid, message = brain.ledger.verify_chain_integrity()
    assert is_valid is True
    assert "100% verificada" in message
