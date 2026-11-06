# 🛡️ Veritas v3.5 — VeritasTria & Dual-Brain Autonomous Security Agent

![VeritasDuo CI & Security Pipeline](https://img.shields.io/badge/CI_%26_Security_Pipeline-Passing-brightgreen)
![Architecture](https://img.shields.io/badge/Core-Tri--Cameral_%2B_DualBrain-blue)
![Security](https://img.shields.io/badge/Zero--Trust-AST_%2B_Self--Healing_SAST-purple)
![Dependencies](https://img.shields.io/badge/Runtime_Deps-Zero_(Pure_Stdlib)-orange)
![License](https://img.shields.io/badge/License-MIT-success)

**Veritas v3.5 (VeritasTria + DualBrain)** é um agente autônomo de verificação dialética, inspeção de árvore sintática abstrata (**AST**), **Auto-Cura (Self-Healing SAST)** e auditoria criptográfica em **Árvore de Merkle SHA-256**.

---

## 🔧 O que foi corrigido e aprimorado na v3.5?

1. **Correção do `tests/test_veritasduo.py` (`ModuleNotFoundError: No module named 'veritasduo.core'`):**
   * O repositório possuía o arquivo legado `tests/test_veritasduo.py` que tentava importar `from veritasduo.core.dual_brain import VeritasDualBrain`. Quando o `unzip` anterior foi aplicado, esse arquivo antigo permaneceu na pasta `tests/` e quebrou a coleta do Pytest tanto localmente (Python 3.14) quanto no GitHub Actions (Python 3.11).
   * Na **v3.5**, implementamos o subpacote completo **`veritasduo/core/dual_brain.py`** (`VeritasDualBrain` + `DualBrainResult`) integrado ao orquestrador principal e atualizamos `tests/test_veritasduo.py`, fazendo com que **100% dos testes (`test_veritas.py` e `test_veritasduo.py`) passem sem erros**.
2. **Eliminação do Job Duplicado no GitHub Actions:**
   * Removemos workflows redundantes e unificamos a pipeline em `.github/workflows/ci-security.yml`.
3. **Novos Recursos Criativos (v3.5):**
   * **Self-Healing SAST Engine (`--heal`):** Quando ativado, o agente não apenas detecta falhas como `eval()`, `yaml.load()` ou chaves vazadas (`AKIA...`, `sk-...`, `ghp_...`), mas **reescreve e corrige automaticamente o código** (`ast.literal_eval()`, `yaml.safe_load()`, `[REDACTED_BY_VERITAS_SHIELD]`) emitindo o status `HEALED`.
   * **AST Deep Code Inspector (`SEC-006` & `AST-001`):** Analisa código Python via `ast.walk()` nativo para interceptar chamadas perigosas e desserialização insegura (`pickle.loads`, `marshal.loads`).
   * **Executive HTML/JSON Audit Dashboard (`--report`):** Gera relatórios visuais em Dark Mode dentro da pasta `reports_output/` com toda a telemetria e selos criptográficos.

---

## 🚀 Instalação e Uso Rápido

```bash
# 1. Instalar em modo editável
pip install -e .[dev]

# 2. Executar verificação padrão via CLI
veritas "Design a zero-trust microservice authentication flow"

# 3. Executar com Auto-Cura (Self-Healing) e gerar Relatório HTML Executivo em reports_output/
veritas "Audit configuration loader" --heal --report

# 4. Rodar toda a suíte de testes (8 testes em test_veritas.py + test_veritasduo.py)
pytest tests/ -v
```
