"""
VeritasTria v3.6 — Offline heuristic OSINT inspector.

No network calls, no API keys, no external lookups: the indicator is
classified locally (URL / domain / IP) and scored against a fixed set of
phishing / suspicious patterns. Scores are heuristics, not verdicts —
a HIGH score means "investigate before trusting", never "proven malicious".
"""

import ipaddress
import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz", "click", "link",
    "work", "fit", "live", "online", "site", "space", "fun", "icu",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at", "rb.gy",
}

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "secure", "update", "account", "signin", "sign-in",
    "password", "bank", "free", "prize", "winner", "confirm", "wallet",
    "crypto", "support", "helpdesk", "security",
}

BRAND_KEYWORDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "netflix", "binance", "itau", "bradesco", "nubank",
    "caixa", "correios", "receita",
}


@dataclass
class OSINTResult:
    indicator: str
    kind: str  # "url" | "domain" | "ip" | "unknown"
    risk_score: float
    flags: list[str] = field(default_factory=list)
    verdict: str = "LOW"

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator,
            "kind": self.kind,
            "risk_score": self.risk_score,
            "flags": self.flags,
            "verdict": self.verdict,
        }


def _label_entropy(label: str) -> float:
    if not label:
        return 0.0
    counts = {}
    for ch in label:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(label)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def inspect_osint(indicator: str) -> OSINTResult:
    text = (indicator or "").strip()
    flags: list[str] = []
    kind = "unknown"
    host = ""

    # --- classify: bare IP first -------------------------------------------
    try:
        ip = ipaddress.ip_address(text)
        kind = "ip"
        if ip.is_private:
            flags.append("IP privado / rede interna (não roteável na internet)")
        elif ip.is_loopback:
            flags.append("IP de loopback (localhost)")
        elif ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            flags.append("IP reservado / multicast / não especificado")
        else:
            flags.append("IP público literal (sem nome de domínio associado)")
        return _finish(text, kind, flags)
    except ValueError:
        pass

    # --- URL or domain ------------------------------------------------------
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = (parsed.hostname or "").lower()
    if host:
        kind = "url" if "://" in text else "domain"
    else:
        return _finish(text, kind, ["Indicador irreconhecível (não é URL, domínio ou IP)"])

    if kind == "url":
        if parsed.scheme == "http":
            flags.append("HTTP sem TLS (tráfego em claro)")
        if parsed.port is not None and parsed.port not in (80, 443):
            flags.append(f"Porta não padrão: {parsed.port}")

    labels = [l for l in host.split(".") if l]
    tld = labels[-1] if labels else ""

    if host.startswith("xn--") or any(l.startswith("xn--") for l in labels):
        flags.append("Domínio punycode / IDN (possível homograph)")
    if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
        flags.append("Encurtador de URL (destino real escondido)")
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"TLD de alto risco para phishing: .{tld}")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        flags.append("Host é um IP literal, não um domínio")

    lowered = host.lower()
    for kw in sorted(SUSPICIOUS_KEYWORDS):
        if kw in lowered or kw in parsed.path.lower():
            flags.append(f"Palavra suspeita no endereço: '{kw}'")
    for brand in sorted(BRAND_KEYWORDS):
        if brand in lowered and not lowered.endswith(f".{brand}.com") and lowered != f"{brand}.com":
            flags.append(f"Possível typosquatting / uso de marca: '{brand}'")

    # Long, high-entropy subdomain labels look machine-generated.
    for label in labels[:-1]:
        if len(label) >= 20 and _label_entropy(label) > 3.6:
            flags.append(f"Subdomínio longo e aleatório: '{label[:24]}…'")
            break

    if len(labels) >= 4 and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        flags.append("Cadeia de subdomínios incomum (4+ níveis)")

    return _finish(text, kind, flags)


def _finish(text: str, kind: str, flags: list[str]) -> OSINTResult:
    risk = round(min(1.0, len(flags) * 0.25), 2)
    verdict = "HIGH" if risk >= 0.70 else ("MEDIUM" if risk >= 0.35 else "LOW")
    return OSINTResult(indicator=text, kind=kind, risk_score=risk, flags=flags, verdict=verdict)
