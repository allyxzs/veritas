# Changelog — Veritas

## [3.6.0] — 2026-12-09

### Corrigido (bugs medidos antes da correção)

- **`main.py` morto (manchete):** o ponto de entrada da v2.0 importava `typer`, `rich` e `uvicorn` (nenhum instalado, nenhum no `requirements.txt`) e quatro módulos inexistentes (`veritasduo.config`, `veritasduo.core.plugin_loader`, `veritasduo.exporters.report_builder`, `veritasduo.api.server`). Qualquer comando morria em `ModuleNotFoundError` antes de fazer qualquer coisa. O `main.py` foi reescrito do zero, só com a biblioteca padrão, sobre o motor real da v3.6: `verify-code`, `verify-claim`, `osint`, `ledger` e `chat` funcionam. O servidor FastAPI (`serve`) e o sistema de plugins da v2.0 não existem mais neste runtime e são documentados como removidos, não simulados.
- **SEC-004 não via chaves RSA/EC/OpenSSH (manchete de segurança):** o padrão só casava o cabeçalho PEM exato `-----BEGIN PRIVATE KEY-----` (PKCS#8). Uma chave `-----BEGIN RSA PRIVATE KEY-----` — o formato mais comum — passava limpa e o veredicto final era `VERIFIED`. O padrão agora casa qualquer `-----BEGIN [A-Z ]*PRIVATE KEY-----` (RSA, EC, OPENSSH, ENCRYPTED, DSA).
- **SEC-006 tinha bypass:** `yaml.load(f, Loader=yaml.UnsafeLoader)` escapava da detecção porque o padrão só aceitava `yaml.load` com um único argumento sem vírgula. Agora qualquer `yaml.load(` é sinalizado.
- **Inspetor AST cego para chamadas por atributo (AST-002):** `os.system()`, `pickle.loads()`, `yaml.load()` e `subprocess.Popen(..., shell=True)` passavam como `ast_valid=True` — só os builtins nus (`eval`, `exec`) eram vistos. O inspetor agora resolve nomes pontilhados e sinaliza essas chamadas (com `shell=True` obrigatório para a família `subprocess`, para não gerar falso positivo em uso legítimo).
- **Auto-cura incompleta:** o healer não redigia blocos PEM de chave privada e não tinha remediação para `exec()` — um texto com `exec(user_input)` terminava em `QUARANTINED` em vez de `HEALED`. Agora blocos PEM são redigidos e chamadas sem equivalente seguro (`exec`, `os.system`, `os.popen`, `pickle/marshal.loads`) são neutralizadas para stubs inertes (`*_bloqueado`).
- **`examples/target_audit.py` quebrado:** importava `requests`, que não é dependência do projeto. O import agora é opcional (o arquivo é um alvo estático de auditoria, não um script para rodar).
- **`.env.example` prometia provedores que não existem:** listava `OPENAI_API_KEY`, `GEMINI_API_KEY` e `ANTHROPIC_API_KEY`, mas não há nenhum código de provedor de LLM no repositório. As chaves foram removidas e o arquivo agora documenta só o que é real.

### Novo

- **Ledger persistente em JSONL com hash chain (`veritasduo/ledger.py`):** substitui o `veritasduo_ledger.db` (SQLite, artefato parado de 2026-11-03 que nenhum código lia). `verify-claim --record` grava o veredicto; `ledger` lista; `ledger --verify` detecta qualquer adulteração (edição, exclusão ou reordenação de linhas). Opt-in — nada escreve no disco sem pedido.
- **OSINT offline (`veritasduo/osint.py` + `main.py osint`):** classifica URL/domínio/IP sem rede e pontua sinais de phishing (punycode, TLD de risco, encurtador, IP literal, palavras suspeitas, possível typosquatting). Heurística — HIGH significa "investigue antes de confiar", nunca "comprovadamente malicioso".
- **Config por ambiente de verdade:** `VERITAS_MIN_CONFIDENCE`, `VERITAS_MAX_RISK_SCORE` e `VERITAS_SECRET_KEY` agora são lidos pelo orquestrador quando os argumentos não são passados (antes o `.env.example` os listava e o código os ignorava).
- **Módulos legados da raiz viraram shims:** `cli.py`, `unus.py`, `duo.py`, `crypto.py`, `models.py`, `orchestrator.py` e `security.py` eram cópias divergentes da v3.0 (o `models.py` da raiz nem tinha o status `HEALED`; o `duo.py` da raiz nem chamava o inspetor AST; o `security.py` da raiz tinha só 5 regras). Agora reexportam o pacote — uma única fonte de verdade.

- **OSINT: IP literal não é "cadeia de subdomínios".** O sinal de "4+ níveis" disparava para `192.168.1.50` (4 rótulos numéricos). Agora o sinal só vale para hosts que não são IP literal.
- **Qualidade de código:** `ruff check` limpo em todo o repo (87 correções automáticas + 16 manuais; `ClassVar` nos atributos de classe mutáveis, `# noqa` documentado no exemplo intencionalmente vulnerável, ignorados por arquivo para o artefato legado `veritas-unus.py`); `bandit -r veritasduo main.py` sem issues (único achado era falso positivo no regex de detecção de segredos, suprimido com `# nosec B105`); `requires-python` subiu para `>=3.11` (uso de `datetime.UTC`); o token `ghp_` de `examples/target_audit.py` foi alongado para 36 caracteres para de fato disparar a SEC-004.

### Testes

- Suíte de 8 para 46 testes (19 subtests): scanner PEM (5 variantes + negativo), bypass do `yaml.load`, inspetor AST por atributo (com e sem `shell=True`, `yaml.safe_load` limpo), healer (PEM, `exec`, `os.system`), ledger (append/list/verify + adulteração), OSINT offline, subcomandos do `main.py` e configuração por ambiente.

## [3.5.0] — 2026-11-06

- VeritasDualBrain core, Self-Healing SAST, AST inspector, CI fixes e o pacote `veritasduo/core/`.
