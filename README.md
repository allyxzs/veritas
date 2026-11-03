# ⚖️ VERITASDUO v2.0 — Dual-Core Autonomous Verification & Intelligence Engine

> *"Uma mente investiga a evidência. A segunda desafia a premissa. Da colisão entre ambas, emerge a verdade verificável."*

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-2563eb.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI%20Ready-059669.svg)]()
[![Architecture](https://img.shields.io/badge/Core-Dual--Agent%20Consensus-7c3aed.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](LICENSE)

**VeritasDuo** é a evolução de segunda geração do projeto **Veritas** (`allyxzs/veritas`). Enquanto a versão original operava em fluxo linear simples, o **VeritasDuo** introduz uma **Arquitetura de Consenso Dual-Core (Dialectical Multi-Agent System)** capaz de auditar tanto **Afirmações/Dados/OSINT** quanto **Código-Fonte, Logs e Segurança de Sistemas**.

---

## 🧠 O Que Mudou no Upgrade para o VeritasDuo?

1. **Arquitetura Dual-Core (Inquisitor + Advocatus):**
   * **Núcleo Alpha (`Veritas-Inquisitor`):** Focado em extração forense, análise sintática (AST), detecção de padrões, evidências diretas e telemetria.
   * **Núcleo Beta (`Veritas-Advocatus`):** Atua como *Red Team / Devil's Advocate*, procurando falsos positivos, contradições lógicas, vieses, brechas de injeção e falhas de contorno.
   * **Juiz de Síntese (`DualCoreSynthesizer`):** Pondera os laudos dos dois núcleos e emite o **Veritas Trust Score (0 a 100%)** com nível de confiança auditável.
2. **4 Motores Especializados (`engines/`):**
   * `FactCheckEngine`: Verifica consistência textual, detecta padrões de desinformação, *clickbait*, manipulação semântica e calcula índice de confiabilidade.
   * `CyberForensicsEngine`: Auditoria estática avançada (AST + Regex) para scripts, APIs, segredos vazados, *command injection*, entropia de código e más práticas.
   * `OSINTThreatEngine`: Analisador de URLs, domínios, IPs, hashes de arquivos (SHA-256) e cabeçalhos em busca de indicadores de comprometimento (IoCs) e *phishing*.
   * `DeepDiffEngine`: Comparador de integridade de arquivos e configurações com assinatura criptográfica.
3. **Ledger Imutável em Cadeia de Hash (`CryptographicLedger`):**
   * Cada auditoria é gravada em banco SQLite local encadeada com o **hash SHA-256 do registro anterior** (estilo *blockchain local*), permitindo verificar se o histórico de logs sofreu qualquer adulteração.
4. **Exportação Multi-Formato (`exporters/`):**
   * Gera laudos técnicos automaticamente em **HTML (Dashboard Dark Mode)**, **Markdown** e **JSON assinado**.
5. **Interface Tripla:**
   * **CLI Interativa (`Rich` + `Typer`)**, **Modo Debate no Terminal (`chat`)** e **Servidor REST API (`FastAPI`)**.

---

## 📂 Arquitetura de Diretórios

```text
veritasduo/
├── veritasduo/
│   ├── __init__.py
│   ├── config.py                  # Gerenciamento centralizado de configurações (.env)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── models.py              # Schemas Pydantic (Verdicts, Evidences, DualReport)
│   │   ├── dual_brain.py          # Orquestrador Inquisitor vs. Advocatus + Consenso
│   │   └── plugin_loader.py       # Carregador dinâmico de plugins customizados
│   ├── engines/
│   │   ├── __init__.py
│   │   ├── fact_checker.py        # Motor de verificação semântica, lógica e claims
│   │   ├── cyber_forensics.py     # Motor AST + Segurança de Código e Segredos
│   │   └── osint_analyzer.py      # Motor de inspeção de URLs, IPs, Domínios e Hashes
│   ├── memory/
│   │   ├── __init__.py
│   │   └── ledger.py              # Banco SQLite com Hash-Chaining SHA-256 anti-tamper
│   ├── exporters/
│   │   ├── __init__.py
│   │   └── report_builder.py      # Exportador de relatórios HTML, Markdown e JSON
│   ├── api/
│   │   ├── __init__.py
│   │   └── server.py              # Servidor REST FastAPI para integração externa
│   └── plugins/
│       └── sample_plugin.py       # Exemplo de extensão modular para o VeritasDuo
├── prompts/
│   └── dual_system_prompt.md      # Prompts mestres dos núcleos Alpha e Beta
├── examples/
│   ├── target_audit.py            # Script com falhas propositais para teste de auditoria
│   └── sample_claims.txt          # Alegações e URLs para teste de Fact-Checking/OSINT
├── tests/
│   └── test_veritasduo.py         # Suíte completa de testes automatizados (Pytest)
├── .github/workflows/
│   └── veritasduo-ci.yml          # Pipeline CI/CD para GitHub Actions
├── main.py                        # Ponto de entrada CLI de alta performance
├── Dockerfile                     # Containerização pronta para deploy
├── pyproject.toml                 # Empacotamento moderno Python
├── requirements.txt               # Dependências do sistema
├── .env.example                   # Exemplo de variáveis de ambiente
└── LICENSE                        # Licença MIT
```

---

## 🚀 Instalação e Uso (Kali Linux / Ubuntu / Debian)

```bash
# 1. Acesse a pasta do projeto
cd veritasduo

# 2. Crie e ative o ambiente virtual
python3 -m venv venv
source venv/bin/activate

# 3. Instale as dependências
pip install -r requirements.txt
```

### 🔥 Comandos Principais da CLI

* **1. Auditoria Dual-Core de Código e Segurança:**
  ```bash
  python main.py verify-code examples/target_audit.py --export html
  ```
* **2. Verificação de Fatos / Alegações (Fact-Checking Dialético):**
  ```bash
  python main.py verify-claim "URGENTE: Descoberto método 100% garantido que dobra a velocidade da CPU sem custo! Clique em http://192.168.0.1/login-secure-update.tk"
  ```
* **3. Análise Forense OSINT de URL / Domínio / Artefato:**
  ```bash
  python main.py osint "http://secure-login-update-account.xyz/auth?token=admin123"
  ```
* **4. Verificar Integridade Criptográfica do Ledger (Blockchain Local):**
  ```bash
  python main.py ledger --verify
  ```
* **5. Iniciar Servidor API REST (FastAPI):**
  ```bash
  python main.py serve --port 8080
  ```
* **6. Modo Debate Interativo Dual-Core no Terminal:**
  ```bash
  python main.py chat
  ```

---

## 🧪 Rodando a Suíte de Testes

```bash
pytest tests/ -v
```
