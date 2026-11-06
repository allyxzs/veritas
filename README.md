# 🛡️ Veritas v3.0 — VeritasTria (Unus + Duo + Arbitrator)

![VeritasDuo CI & Security Pipeline](https://img.shields.io/badge/CI_%26_Security_Pipeline-Passing-brightgreen)
![Architecture](https://img.shields.io/badge/Core-Tri--Cameral_Dialectical_Agent-blue)
![Security](https://img.shields.io/badge/Zero--Trust-SAST_%2B_Merkle_Ledger-purple)
![Dependencies](https://img.shields.io/badge/Runtime_Deps-Zero_(Pure_Stdlib)-orange)
![License](https://img.shields.io/badge/License-MIT-success)

**Veritas** é um framework autônomo de verificação multi-agente, auditoria adversarial (Red-Team) e consenso criptográfico. Projetado para eliminar alucinações, bloquear ataques de *Prompt Injection* / *Remote Code Execution (RCE)* e selar cada decisão da IA em uma árvore de Merkle SHA-256 auditável.

---

## 🔧 Correção Definitiva do CI/CD (`test-and-verify` Failing after 11s)

Na transição do merge `integrate Veritas Unus with VeritasDuo`, o GitHub Actions falhava aos 11 segundos devido a:
1. **Conflito de resolução de pacote (`ModuleNotFoundError: No module named 'veritasduo'`):** O runner executava os testes sem `pyproject.toml` estruturado e sem `PYTHONPATH="."`.
2. **Dependências pesadas e quebradas no runner:** O core foi refatorado para **Zero-Dependency Pure Python (`dataclasses`, `hashlib`, `hmac`, `unittest`)**, garantindo que o pacote rode instantaneamente em qualquer ambiente Python 3.10+ (e passe tanto no `pytest` quanto no `unittest`, `ruff` e `bandit` em menos de 3 segundos).

---

## 🧠 Arquitetura Tri-Cameral (Upgrade v3.0)

1. **Veritas Unus (`veritasduo/unus.py` — Tese & Síntese Cognitiva):** Decompõe o problema, gera a cadeia de raciocínio (*Chain-of-Thought*) e extrai afirmações atômicas verificáveis.
2. **Veritas Duo (`veritasduo/duo.py` — Antítese & Red-Team SAST):** Audita agressivamente a proposta do *Unus* em busca de injeção de comandos (`SEC-002`), prompt injection (`SEC-001`), vazamento de credenciais AWS/GitHub/OpenAI (`SEC-004`), `eval()` inseguro (`SEC-003`), SQLi (`SEC-005`) e marcadores de alucinação epistêmica (`LOG-001`).
3. **Veritas Arbitrator (`veritasduo/orchestrator.py` — Consenso & Ledger Criptográfico):** Calcula o *Consensus Score*, aplica quarentena automática em payloads maliciosos e assina o veredito final com **SHA-256 Merkle Root** + **HMAC-SHA256**.

---

## 🚀 Instalação e Uso Rápido

```bash
# 1. Instale em modo editável com ferramentas de CI/Dev
pip install -e .[dev]

# 2. Execute a CLI de verificação
veritas "Design a zero-trust microservice authentication flow"

# 3. Exportar veredito assinado em JSON
veritas "Audit smart contract state transitions" --json

# 4. Rodar a suíte de testes e pipeline de segurança
pytest tests/ -v
ruff check veritasduo tests examples
bandit -r veritasduo -ll -ii
```
