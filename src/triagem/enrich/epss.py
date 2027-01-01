from . import ERROS, Resultado

URL = "https://api.first.org/data/v1/epss"
LIMITE = 2000   # tamanho máximo do parâmetro cve, com as vírgulas
POR_PAGINA = 100


def lotes(cves):
    atual, tamanho = [], 0
    for cve in cves:
        extra = len(cve) + (1 if atual else 0)
        if atual and (tamanho + extra > LIMITE or len(atual) >= POR_PAGINA):
            yield atual
            atual, tamanho, extra = [], 0, len(cve)
        atual.append(cve)
        tamanho += extra
    if atual:
        yield atual


def buscar(cves, http, cache):
    salvo = cache.ler("epss") or {}
    dados, falhas = {c: salvo[c] for c in cves if c in salvo}, 0
    for lote in lotes(sorted(set(cves) - set(dados))):
        try:
            r = http.get(URL, params={"cve": ",".join(lote), "limit": POR_PAGINA})
            r.raise_for_status()
            dados.update({i["cve"]: float(i["epss"]) for i in r.json()["data"]})
        except ERROS:
            falhas += 1
    if not dados and falhas:
        return Resultado(situacao="indisponivel", aviso="EPSS indisponível.")
    if dados.keys() - salvo.keys():
        cache.gravar("epss", {**salvo, **dados})
    if falhas:
        return Resultado(dados, "parcial", f"EPSS falhou em {falhas} lote(s).")
    return Resultado(dados)
