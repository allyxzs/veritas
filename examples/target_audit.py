# Arquivo de exemplo para testar a auditoria Dual-Core do VeritasDuo v3.6
# ATENÇÃO: código intencionalmente vulnerável — é o alvo do `verify-code`,
# não um exemplo de como escrever código. Não execute em produção.
import hashlib
import subprocess

try:
    import requests  # não é dependência do Veritas; o exemplo é estático
except ImportError:
    requests = None

SECRET_TOKEN = "ghp_99887766554433221100abcdef1234567890"
GLOBAL_STATE = 0


def insecure_pipeline(user_input, command):
    global GLOBAL_STATE
    GLOBAL_STATE += 1
    try:
        weak_hash = hashlib.md5(user_input.encode()).hexdigest()
        res = requests.get("https://internal.example.com/data", verify=False)
        output = eval(user_input)
        subprocess.Popen(command, shell=True)
        return weak_hash, output, res.status_code
    except:  # noqa: E722, S110 — exemplo intencionalmente vulnerável; o bare except é um dos cheiros
        pass
