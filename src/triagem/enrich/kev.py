from . import ERROS, Resultado

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def buscar(cves, http, cache):
    catalogo, situacao, aviso = cache.ler("kev"), "ok", None
    if catalogo is None:
        try:
            r = http.get(URL)
            r.raise_for_status()
            catalogo = {v["cveID"]: {"adicionado_em": v["dateAdded"],
                                     "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
                        for v in r.json()["vulnerabilities"]}
            if not catalogo:
                raise ValueError("catálogo vazio")
            cache.gravar("kev", catalogo)
        except ERROS as e:
            catalogo = cache.ler("kev", vencido=True)
            if catalogo is None:
                return Resultado(situacao="indisponivel", aviso=f"KEV indisponível ({type(e).__name__}).")
            situacao, aviso = "cache_antigo", "KEV fora do ar: usei a última cópia salva."
    return Resultado({c: catalogo[c] for c in cves if c in catalogo}, situacao, aviso)
