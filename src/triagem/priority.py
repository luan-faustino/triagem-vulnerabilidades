"""Prioridade por CVE + máquina. Um sinal vale True, False ou None (não deu para saber)."""

TEXTO = {
    "kev": "está no catálogo KEV da CISA (exploração confirmada)",
    "ransomware": "usada em campanhas de ransomware, segundo a CISA",
    "exposto": "há máquina exposta à internet",
    "caminho_critico": "há máquina crítica ou com caminho até uma (aproximado)",
    "exploit_publico": "há exploit público, segundo a fonte da coleta",
    "severidade_critica": "severidade crítica, segundo a fonte da coleta",
    "severidade_alta": "severidade alta, segundo a fonte da coleta",
}
SINAIS = {*TEXTO, "epss_alto", "severidade_relevante"}


def _relevante(a):
    """Média ou maior. Só é False quando a fonte informa gravidade baixa; sem informação, não rebaixa."""
    if (a["cvss"] or 0) >= 4 or a["severidade"] in ("Medium", "High", "Critical"):
        return True
    return a["cvss"] is None and a["severidade"] != "Low"


def sinais(achado, kev, epss, ativos, epss_minimo):
    cve, maquina = achado["cve"], achado["maquina_id"]
    nota = epss.dados.get(cve) if epss.utilizavel else None
    no_kev = kev.dados.get(cve) if kev.utilizavel else None
    exposto, caminhos = ativos["exposto"], ativos["caminhos"]
    return {
        "kev": bool(no_kev) if kev.utilizavel else None,
        "ransomware": bool(no_kev and no_kev["ransomware"]) if kev.utilizavel else None,
        "epss_alto": None if nota is None else nota >= epss_minimo,
        # Máquina ausente do grafo é "não sei", não "não exposta".
        "exposto": None if exposto is None else exposto.get(maquina),
        "caminho_critico": None if caminhos is None else maquina in caminhos,
        "exploit_publico": achado["exploit"],
        "severidade_critica": achado["severidade"] == "Critical",
        "severidade_alta": achado["severidade"] == "High",
        "severidade_relevante": _relevante(achado),
    }


def _combina(regra, s):
    """True, False ou None quando um sinal desconhecido poderia mudar a resposta."""
    todos = [s[n] for n in regra.get("todos", [])]
    algum = [s[n] for n in regra.get("algum", [])]
    if False in todos or (algum and all(v is False for v in algum)):
        return False
    if None in todos or (algum and True not in algum):
        return None
    return True


def classificar(s, regras):
    """Devolve (prioridade ou None, regra, sinais que faltaram e poderiam subir a prioridade)."""
    faltando = set()
    for regra in regras:
        resposta = _combina(regra, s)
        if resposta:
            return regra["prioridade"], regra, sorted(faltando)
        if resposta is None:
            faltando |= {n for n in regra.get("todos", []) + regra.get("algum", []) if s[n] is None}
    return None, None, sorted(faltando)


def _lista(nomes, limite=3):
    nomes = sorted(set(nomes))
    return ", ".join(nomes[:limite]) + (f" e mais {len(nomes) - limite}" if len(nomes) > limite else "")


def motivos(itens, epss):
    """Explica a prioridade de um grupo, dizendo quais CVEs ou máquinas pesaram."""
    lista = []
    for sinal, texto in TEXTO.items():
        quais = [i["maquina" if sinal in ("exposto", "caminho_critico") else "cve"] for i in itens if i["sinais"][sinal]]
        if quais:
            lista.append(f"{texto}: {_lista(quais)}")
    if altos := {i["cve"]: epss[i["cve"]] for i in itens if i["sinais"]["epss_alto"]}:
        cve = max(altos, key=altos.get)
        mais = f" (e mais {len(altos) - 1} CVE(s) acima do mínimo)" if len(altos) > 1 else ""
        nota = "mais de 99,9" if altos[cve] > 0.999 else f"{altos[cve] * 100:.1f}".replace(".", ",")
        lista.append(f"EPSS de {nota}% de chance de exploração em 30 dias: {cve}{mais}")
    return lista


def validar_regras(regras):
    for r in regras:
        nomes = set(r.get("todos", [])) | set(r.get("algum", []))
        if desconhecidos := nomes - SINAIS:
            raise ValueError(f"Sinal desconhecido nas regras: {', '.join(sorted(desconhecidos))}")
        if not nomes or r.get("prioridade") not in ("P0", "P1", "P2"):
            raise ValueError("Cada regra precisa de uma prioridade (P0, P1 ou P2) e de pelo menos um sinal.")
