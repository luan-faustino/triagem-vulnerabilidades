"""Junta as etapas: classificar, enriquecer, agrupar e gerar os chamados."""
from .grouping import agrupar, chave, normalizar
from .priority import classificar, sinais, validar_regras
from .tickets import FORMATO, comparar, montar, pendente


GRAVIDADES = {"Critical": "crítica", "High": "alta", "Medium": "média", "Low": "baixa", "": "desconhecida"}


def _fora_das_regras(achados, explicados):
    """Conta por gravidade os CVEs avaliados que não entraram em nenhuma regra nem em outro aviso."""
    ordem, pior = list(GRAVIDADES), {}
    for a in achados:
        if a["cve"] not in explicados:
            s = a["severidade"] if a["severidade"] in GRAVIDADES else ""
            pior[a["cve"]] = min(pior.get(a["cve"], ""), s, key=ordem.index)
    return {GRAVIDADES[s]: n for s in ordem if (n := sum(v == s for v in pior.values()))}


def executar(linhas, avisos_coleta, ativos, avisos_ativos, buscar, cfg, anteriores, agora,
             origem="defender", varridas=None):
    """buscar(fonte, cves) devolve um Resultado. varridas: máquinas cobertas pela coleta (None = todas)."""
    regra_cfg = cfg["prioridades"]
    validar_regras(regra_cfg["regras"])
    achados = [normalizar(l) for l in linhas]
    todos = sorted({a["cve"] for a in achados})
    kev, epss = buscar("kev", todos), buscar("epss", todos)

    itens, pendentes, ruido, incertos, baixos = [], set(), set(), set(), set()
    for a in achados:
        s = sinais(a, kev, epss, ativos, regra_cfg["epss_minimo"])
        # Baixa e sem correção é ruído, a menos que esteja no KEV ou que não dê para saber.
        if a["baixa_sem_correcao"] and s["kev"] is False:
            ruido.add(a["cve"])
            continue
        # Detecção incerta só é descartada quando KEV e EPSS responderam e nenhum dos dois pesa.
        if a["confianca_baixa"] and s["kev"] is False and epss.utilizavel and not s["epss_alto"]:
            incertos.add(a["cve"])
            continue
        prioridade, _, faltando = classificar(s, regra_cfg["regras"])
        if prioridade:
            itens.append({**a, "prioridade": prioridade, "sinais": s, "faltando": faltando})
        elif faltando:
            pendentes.add(a["cve"])
        elif s["epss_alto"] and not s["severidade_relevante"]:
            baixos.add(a["cve"])

    relevantes = sorted({i["cve"] for i in itens})
    fora = _fora_das_regras(achados, {*relevantes, *pendentes, *ruido, *incertos, *baixos})
    ssvc, opencti = buscar("ssvc", relevantes), buscar("opencti", relevantes)
    contexto = {"epss": epss.dados, "ssvc": ssvc.dados, "opencti": opencti.dados, "origem": origem}
    hoje = agora.date()
    chamados = [montar(k, lista, contexto, cfg, hoje) for k, lista in agrupar(itens).items()]
    ativos_ok = None not in (ativos["exposto"], ativos["caminhos"])
    chamados = comparar(chamados, anteriores, {chave(a) for a in achados}, not avisos_coleta,
                        kev.situacao == epss.situacao == "ok" and ativos_ok, regra_cfg["prazos_dias"], hoje, varridas)
    atrasados = sum(pendente(t) for t in anteriores)
    fontes = {"kev": kev, "epss": epss, "ssvc": ssvc, "opencti": opencti}
    abertos = [c for c in chamados if c["situacao"] not in ("resolvido", "despriorizado")]
    return {
        "formato": FORMATO, "gerado_em": agora.isoformat(timespec="seconds"),
        "coleta_completa": not avisos_coleta,
        "fontes": {origem: "parcial" if avisos_coleta else "ok",
                   "exposicao": "indisponivel" if ativos["exposto"] is None else "ok",
                   "caminhos": "indisponivel" if ativos["caminhos"] is None else "ok",
                   **{n: r.situacao for n, r in fontes.items()}},
        "avisos": [*avisos_coleta, *avisos_ativos,
                   *([f"{len(ruido)} CVE(s) de severidade baixa ou desconhecida, sem correção e fora do KEV foram ignorados."]
                     if ruido else []),
                   *([f"{len(incertos)} CVE(s) com detecção de baixa confiança, fora do KEV e com EPSS baixo ou sem nota foram ignorados."]
                     if incertos else []),
                   *([f"{len(baixos)} CVE(s) com EPSS alto, mas de gravidade baixa e fora do KEV, não viraram chamado."]
                     if baixos else []),
                   *([f"{sum(fora.values())} CVE(s) foram avaliados e não entraram em nenhuma regra de prioridade: "
                      + ", ".join(f"{n} de gravidade {g}" for g, n in fora.items()) + "."] if fora else []),
                   *([f"{atrasados} chamado(s) da triagem anterior não foram confirmados como enviados; a ação continua pendente."]
                     if atrasados else []), *[r.aviso for r in fontes.values() if r.aviso]],
        "resumo": {"achados": len(achados), "chamados": len(abertos),
                   **{p: sum(c["prioridade"] == p for c in abertos) for p in ("P0", "P1", "P2")},
                   "fora_das_regras": fora},
        "avaliacao_pendente": sorted(pendentes),
        "chamados": chamados}
