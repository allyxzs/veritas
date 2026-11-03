# Arquivo de exemplo para testar a auditoria Dual-Core do VeritasDuo v2.0
import hashlib
import subprocess
import requests

SECRET_TOKEN = "ghp_99887766554433221100abcdef123456"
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
    except:
        pass
