"""Decisão SSVC publicada pela CISA (Vulnrichment) no registro oficial do CVE."""
from concurrent.futures import ThreadPoolExecutor

from . import ERROS, Resultado

URL = "https://cveawg.mitre.org/api/cve/"


def extrair(registro):
    for bloco in registro["containers"].get("adp", []):
        for metrica in bloco.get("metrics", []):
            outro = metrica.get("other", {})
            if outro.get("type") == "ssvc":
                opcoes = {k: v for o in outro["content"]["options"] for k, v in o.items()}
                return {"exploracao": opcoes.get("Exploitation"), "automatizavel": opcoes.get("Automatable"),
                        "impacto_tecnico": opcoes.get("Technical Impact")}
    return None


def buscar(cves, http, cache, limite=300):
    salvo = cache.ler("ssvc") or {}
    dados = {c: salvo[c] for c in cves if c in salvo}
    faltam = [c for c in cves if c not in dados]
    consultar, fora = faltam[:limite], len(faltam) - limite

    def um(cve):
        for _ in range(2):   # uma segunda chance para falha passageira
            try:
                r = http.get(URL + cve)
                if r.status_code == 404:
                    return cve, None, False
                r.raise_for_status()
                return cve, extrair(r.json()), False
            except ERROS:
                continue
        return cve, None, True

    with ThreadPoolExecutor(4) as grupo:
        respostas = list(grupo.map(um, consultar))
    falhas = sum(f for *_, f in respostas)
    dados.update({c: d for c, d, f in respostas if not f})
    if dados.keys() - salvo.keys():
        cache.somar("ssvc", dados)
    uteis = {c: d for c, d in dados.items() if d}
    if consultar and falhas == len(consultar) and not uteis:
        return Resultado(situacao="indisponivel", aviso="SSVC indisponível.")
    avisos = ([f"SSVC falhou em {falhas} CVE(s)."] if falhas else []) + \
             ([f"SSVC não consultado para {fora} CVE(s), acima do limite configurado."] if fora > 0 else [])
    return Resultado(uteis, "parcial" if avisos else "ok", " ".join(avisos) or None)
