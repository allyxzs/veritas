# 🛡️ Veritas 3.6.0 — VeritasTria & Dual-Brain Autonomous Security Agent

![Version](https://img.shields.io/badge/version-3.6.0-blue)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/tests-46%20passed-brightgreen)
![Ruff](https://img.shields.io/badge/ruff-clean-brightgreen)
![Bandit](https://img.shields.io/badge/bandit-0%20issues-brightgreen)
![Dependencies](https://img.shields.io/badge/Runtime_Deps-Zero_(Pure_Stdlib)-orange)
![License](https://img.shields.io/badge/License-MIT-success)

**Veritas 3.6.0 (VeritasTria + DualBrain)** é um agente autônomo de verificação dialética, inspeção de árvore sintática abstrata (**AST**), **Auto-Cura (Self-Healing SAST)** e auditoria criptográfica em **Árvore de Merkle SHA-256** — tudo em **Python puro, zero dependências de runtime**.

![Demonstração — auditoria SAST no terminal](assets/demo.gif)

---

## 🔧 O que mudou na 3.6.0

A v3.5 empilhou funcionalidades novas sobre um CLI quebrado. A 3.6.0 mede, reproduz e corrige — cada bug abaixo foi reproduzido antes de ser afirmado.

### 🚨 Manchete: `main.py` estava completamente morto

O `main.py` da v3.5 importava `typer`, `uvicorn` e `rich` (nenhum instalado, nenhum no `requirements.txt`) **e quatro módulos que não existem** (`veritasduo.config`, `veritasduo.core.plugin_loader`, `veritasduo.exporters.report_builder`, `veritasduo.api.server`). `python main.py --help` caía em `ModuleNotFoundError: No module named 'typer'` — todos os comandos v2.0 (`verify-code`, `verify-claim`, `osint`, `ledger`, `plugins`, `serve`, `chat`) eram inalcançáveis. **Correção:** `main.py` reescrito do zero, **só stdlib**, sobre o motor real da v3.6, com os subcomandos `verify-code`, `verify-claim`, `osint`, `ledger` e `chat`. O `serve` (FastAPI) e o sistema de plugins não existem neste runtime e estão documentados como removidos — não foram fingidos.

### 🚨 Segurança: SEC-004 deixava passar chaves RSA, EC, OpenSSH e criptografadas

O regex só casava o cabeçalho exato `-----BEGIN PRIVATE KEY-----`. Medido: `-----BEGIN RSA PRIVATE KEY-----` (o formato mais comum), EC, OPENSSH e ENCRYPTED retornavam **zero achados** — e um override com uma chave RSA vazada recebia veredicto **VERIFIED**. **Correção:** o padrão agora é `-----BEGIN [A-Z]*PRIVATE KEY-----`. A chave é redigida e o veredicto vira `HEALED` com `--heal`.

![Auto-cura de uma chave RSA vazada](assets/print-heal.png)

### 🔍 Inspetor AST cego para chamadas com atributo (nova regra AST-002)

O inspetor só via builtins pelados (`eval`, `exec`, `compile`, `__import__` — AST-001). Medido: `os.system('ls')`, `pickle.loads(data)` e `yaml.load(f)` retornavam `ast_valid=True` e lista vazia. **Correção:** o inspetor agora resolve nomes pontuados e sinaliza `os.system/popen/exec*/spawn*`, `pickle.load/loads`, `marshal.load/loads`, `yaml.load` e `builtins.eval/exec` como **AST-002**. `subprocess.Popen/call/run/check_output` só contam quando chamados com `shell=True` (paridade com a SEC-003), para não gerar falso positivo em `subprocess.run([...])` legítimo. Equivalentes seguros verificados limpos: `yaml.safe_load`, `json.loads`, `ast.literal_eval`.

### 🩹 Self-healer incompleto

`sanitize_and_heal` não redigia blocos PEM (`modified: False`, chave intacta) e não tocava em `exec(` — um override `exec(user_input)` com auto-cura terminava `QUARANTINED` em vez de `HEALED`. **Correção:** blocos PEM de qualquer tipo são redigidos para `[REDACTED_BY_VERITAS_SHIELD]` e chamadas sem equivalente seguro são neutralizadas para stubs inertes (`exec_bloqueado(`, `os_system_bloqueado(`, `pickle_loads_bloqueado(`…). `eval(` → `ast.literal_eval(` e `yaml.load(` → `yaml.safe_load(` foram mantidos. O re-scan após a cura sai limpo.

### 🐞 SEC-006 furada por `yaml.load(..., Loader=...)`

O padrão `yaml\.load\s*\([^,)]*\)` só aceitava um argumento sem vírgula, então `yaml.load(f, Loader=yaml.UnsafeLoader)` escapava. **Correção:** padrão agora é `yaml\.load\s*\(` (e `pickle.loads?`/`marshal.loads?` foram generalizados da mesma forma).

### 🧹 Módulos legados na raiz divergentes da v3.0

Os arquivos da raiz (`models.py`, `duo.py`, `security.py`, `unus.py`, `cli.py`) eram cópias v3.0 divergentes do pacote: sem o status `HEALED`, sem `ast_valid`, sem a SEC-006, com confianças diferentes. **Correção:** todos viraram *shims* finos que re-exportam `veritasduo.*` — uma única fonte de verdade.

### 🆕 Novo: OSINT offline + ledger JSONL com cadeia de hash

- **`veritasduo/osint.py`** — inspetor heurístico offline, sem rede: HTTP sem TLS, portas não-padrão, punycode/IDN, encurtadores, TLDs suspeitos (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.xyz`, `.top`, `.buzz`…), host IP literal, palavras suspeitas (`login`, `verify`, `secure`, `update`…), possível typosquatting de marca, subdomínios longos/entrópicos e IPs privados/loopback/reservados. Risco = 0.25 por sinal, teto 1.0; LOW < 0.35, MEDIUM < 0.70, HIGH ≥ 0.70.
- **`veritasduo/ledger.py`** — ledger *append-only* em JSONL com cadeia de hash (`append_record`, `list_records`, `verify_chain`), substituindo o ledger SQLite morto (o `veritasduo_ledger.db` commitado é um artefato parado de 2026-11-03; nenhum código o lê — ver Limites).
- **`veritasduo/orchestrator.py`** — `min_confidence`/`max_risk_score` agora leem `VERITAS_MIN_CONFIDENCE` (padrão 0.70) e `VERITAS_MAX_RISK_SCORE` (padrão 0.35) do ambiente; argumento explícito continua vencendo. Parâmetro opt-in `ledger_path` registra o veredicto (falha de I/O nunca quebra uma verificação).

### 🧪 Testes: 8 → 46 (todos verdes)

Novos: `tests/test_security.py` (variantes PEM ×5, bypass do `yaml.load`, AST-002, cura de PEM/`exec`/`pickle`, cura em nível de orquestrador, teto do risk score), `tests/test_ledger_osint.py` (ledger, detecção de adulteração, OSINT) e `tests/test_main.py` (subcomandos de `main.py` via subprocesso, config por env, ledger pela CLI). **46 passed, 19 subtests passed.**

### 🧹 Qualidade: ruff limpo, bandit zerado, Python 3.11+

- `ruff check` em todo o código do repo: **All checks passed!** (87 correções automáticas aplicadas — anotações modernizadas para `list[`/`X | None` — + 16 correções manuais; o arquivo de exemplo intencionalmente vulnerável usa `# noqa` documentado e o script legado `veritas-unus.py` tem ignorados de estilo por arquivo, por ser um artefato v0.1.0 congelado).
- `bandit -r veritasduo main.py`: **No issues identified** (o único achado era um falso positivo: o regex de detecção de segredos marcado como "senha embutida" — suprimido com `# nosec B105` comentado).
- `requires-python` subiu para `>=3.11` (o `datetime.UTC` usado no código exige 3.11+; o Dockerfile já usava `python:3.11-slim`).
- `examples/target_audit.py` agora importa sem `requests` (guardado com try/except) e o token `ghp_` foi alongado para 36 caracteres, para de fato disparar a SEC-004.
- `.env.example` não promete mais `OPENAI_API_KEY`/`GEMINI_API_KEY`/`ANTHROPIC_API_KEY` — não existe código de provedor no repo. Só as variáveis reais (`VERITAS_SECRET_KEY`, limiares) e a declaração de que o motor é determinístico/offline.

![Auditoria SAST de código vulnerável](assets/print-scan.png)

---

## 🚀 Instalação e Uso Rápido

```bash
# 1. Instalar em modo editável (só stdlib em runtime; dev precisa de pytest/ruff/bandit)
pip install -e .[dev]

# 2. Verificação dialética padrão
veritas "Design a zero-trust microservice authentication flow"

# 3. Com Auto-Cura (Self-Healing) e relatório HTML/JSON em reports_output/
veritas "Audit configuration loader" --heal --report

# 4. Saída JSON (para automação)
veritas "Audit configuration loader" --json
```

### CLI `main.py` (stdlib, sem dependências)

```bash
# Auditoria SAST de um arquivo Python (regras SEC-* + inspetor AST; exit 1 se houver achado)
python main.py verify-code examples/target_audit.py

# Verificação dialética de um texto/afirmação (com --heal, --report, --record --ledger)
python main.py verify-claim "Audit zero-trust network policy" --record --ledger audit.jsonl

# OSINT offline de URL, domínio ou IP (sem rede; exit 1 se HIGH)
python main.py osint http://192.168.1.50/secure-login-update.tk

# Ledger: listar e verificar a cadeia de hash
python main.py ledger --list --path audit.jsonl
python main.py ledger --verify --path audit.jsonl

# Chat interativo (comandos: verify <texto> | heal | exit)
python main.py chat

# Configuração por ambiente (argumento explícito vence o env)
VERITAS_MIN_CONFIDENCE=0.99 VERITAS_MAX_RISK_SCORE=0.20 python main.py verify-claim "..."
VERITAS_SECRET_KEY="sua-chave" veritas "..."   # assina os veredictos com HMAC
```

![OSINT offline + verificação do ledger](assets/print-osint-ledger.png)

---

## 🧪 Verificação (o que foi testado de verdade)

| Checagem | Resultado |
|---|---|
| `pytest tests/ -q` | **46 passed, 19 subtests passed** (1.67s) |
| `ruff check` (todo o código) | **All checks passed!** |
| `bandit -r veritasduo main.py` | **No issues identified** |
| `py_compile` em todos os módulos | OK |
| `python main.py --help` / subcomandos | OK (antes: `ModuleNotFoundError: No module named 'typer'`) |
| `python main.py verify-code examples/target_audit.py` | exit 1, 4 achados (SEC-003, SEC-004, AST-001, AST-002), risco 1.00 |
| Chave RSA vazada com `--heal` | **HEALED**, chave redigida para `[REDACTED_BY_VERITAS_SHIELD]` (antes: **VERIFIED**) |
| `os.system` / `pickle.loads` / `yaml.load(f, Loader=...)` | AST-002 / SEC-006 disparam (antes: invisíveis) |
| `veritas "Audit configuration loader" --heal --report` | VERIFIED 97.30%, relatório HTML+JSON em `reports_output/` |
| `examples/demo_dialectic_verification.py` | Cenário 3: HEALED com `yaml.safe_load` + token redigido |
| `veritas-unus.py self-test` | 4 tests OK |
| `python -c "import security, models, duo, unus, crypto, orchestrator"` | shims da raiz OK, `VerdictStatus.HEALED` acessível |
| `python cli.py --help` | OK (shim da raiz, banner v3.6) |

### Limites honestos

- **Motor determinístico/offline.** Não há provedores LLM reais no código (OpenAI/Gemini/Anthropic não existem aqui): Unus e Duo são motores de regras determinísticos, não LLMs. Nada do que o Veritas "gera" vem de um modelo.
- **OSINT é só heurística offline.** Não há consulta de rede (DNS, WHOIS, VirusTotal, reputação): o veredicto vem de padrões no endereço, não de dados ao vivo.
- **`serve` e plugins da v2.0 não existem mais.** O `main.py` da 3.6 é stdlib e não sobe API FastAPI nem carrega plugins — documentado como removido, não fingido.
- **SAST por regex + AST, sem taint tracking.** As regras SEC-* e o inspetor AST são heurísticas; não há análise de fluxo de dados nem rastreamento de contaminação.
- **`veritasduo_ledger.db` commitado é lixo histórico.** SQLite parado de 2026-11-03 (2 linhas); nenhum código o lê ou escreve. O ledger real é o JSONL com cadeia de hash. O arquivo segue no repo por limitação do push por snapshot (sem deleções) e já está no `.gitignore`.
- **CI da 3.6.0 verde no GitHub Actions** (execução nº 6, 09/12/2026): matriz Python 3.11–3.13, ruff, bandit, pytest com coverage e smoke test da CLI — todos com sucesso. O primeiro workflow aplicado falhou no Ruff (EXE001, shebang do `veritas-unus.py` sem bit executável após o push) e foi corrigido na mesma publicação.
- **Docker não foi construído/rodado nesta versão.** O `Dockerfile` (python:3.11-slim) não foi alterado.

---

## 📁 Estrutura

```
veritas/
├── main.py                     # CLI stdlib: verify-code | verify-claim | osint | ledger | chat
├── cli.py / unus.py / duo.py / crypto.py / models.py / orchestrator.py / security.py
│                               # shims da raiz → re-exportam veritasduo.*
├── veritasduo/
│   ├── cli.py                  # CLI "veritas" (Unus + Duo + DualBrain + --heal/--report/--json)
│   ├── orchestrator.py         # Orquestrador DualBrain + config por env + ledger opt-in
│   ├── security.py             # SecurityShield: SEC-001..006, inspetor AST (AST-001/002), self-healing
│   ├── osint.py                # Inspetor OSINT heurístico offline
│   ├── ledger.py               # Ledger JSONL append-only com cadeia de hash
│   ├── unus.py / duo.py        # Motores determinísticos Unus (proposta) e Duo (auditoria)
│   ├── crypto.py               # Merkle tree SHA-256 + HMAC (VERITAS_SECRET_KEY)
│   ├── reporting.py            # Relatório HTML/JSON executivo
│   └── core/dual_brain.py      # VeritasDualBrain (orquestra Unus + Duo)
├── examples/
│   ├── target_audit.py         # Alvo intencionalmente vulnerável (dispara SEC-003/004 + AST-001/002)
│   └── demo_dialectic_verification.py
├── tests/                      # 46 testes (8 originais + 38 novos)
└── .github/workflows/ci-security.yml
```

## 📜 Changelog

Ver [`CHANGELOG.md`](CHANGELOG.md) — 3.6.0 com todas as correções e novidades acima.

## 📄 Licença

MIT — ver [`LICENSE`](LICENSE).
