"""Monta os chamados em JSON e compara com a execução anterior."""
import hashlib
import json
from datetime import date, timedelta

from .grouping import ORDEM
from .priority import motivos as explicar

FORMATO = "2.0"
ENCERRADOS = ("resolvido", "despriorizado")
# O que a ferramenta de chamados deve fazer em cada situação.
ACOES = {"novo": "criar", "alterado": "atualizar", "sem_mudanca": "nenhuma", "nao_confirmado": "nenhuma",
         "resolvido": "encerrar", "despriorizado": "revisar"}
ETIQUETAS = {"kev": "kev", "ransomware": "ransomware", "epss_alto": "epss-alto", "exposto": "exposto",
             "caminho_critico": "critico"}


def _equipe(item, equipes):
    for trecho, nome in (equipes.get("por_produto") or {}).items():
        if trecho.lower() in item["produto"].lower():
            return nome
    return equipes["padrao"]


def _peso_ssvc(ssvc):
    return -sum(((ssvc.get("exploracao") == "active"), (ssvc.get("automatizavel") == "yes"),
                 (ssvc.get("impacto_tecnico") == "total")))


def _peso_exploracao(t):
    """Primeiro o que já é explorado (KEV), depois a maior chance de exploração (EPSS)."""
    no_kev = [c for c in t["cves"] if c["kev"]]
    # O EPSS que conta é o da falha explorada, não o de outra que esteja no mesmo chamado.
    return (not no_kev, -max((c["epss"] or 0 for c in no_kev or t["cves"]), default=0))


def montar(chave, itens, contexto, cfg, hoje):
    topo = itens[0]
    produto = f"{topo['fabricante']} {topo['produto']}".strip()
    prioridade = topo["prioridade"]
    cves = {}
    for i in itens:
        c = cves.setdefault(i["cve"], {
            "id": i["cve"], "prioridade": i["prioridade"], "severidade": i["severidade"], "cvss": i["cvss"],
            "kev": i["sinais"]["kev"], "epss": contexto["epss"].get(i["cve"]),
            "ssvc": contexto["ssvc"].get(i["cve"]), "opencti": contexto["opencti"].get(i["cve"]),
            **({"pacotes": []} if i["pacotes"] else {})})
        if i["pacotes"]:
            c["pacotes"] = sorted({*c.get("pacotes", []), *i["pacotes"]})
        c["prioridade"] = min(c["prioridade"], i["prioridade"], key=ORDEM.get)
    maquinas = {}
    for i in itens:
        m = maquinas.setdefault(i["maquina_id"], {"id": i["maquina_id"], "nome": i["maquina"], "versoes": [],
                                                  "prioridade": i["prioridade"],
                                                  "exposta": i["sinais"]["exposto"],
                                                  "caminho_critico": i["sinais"]["caminho_critico"]})
        m["prioridade"] = min(m["prioridade"], i["prioridade"], key=ORDEM.get)
        if i["versao"] and i["versao"] not in m["versoes"]:
            m["versoes"].append(i["versao"])
    por_gravidade = lambda x: (ORDEM[x["prioridade"]], x.get("id"))
    lista_cves, lista_maquinas = sorted(cves.values(), key=por_gravidade), sorted(maquinas.values(), key=por_gravidade)
    motivos = explicar([i for i in itens if i["prioridade"] == prioridade], contexto["epss"])
    faltando = sorted({f for i in itens for f in i["faltando"]})
    correcao = topo["correcao"] or topo["correcao_id"]
    passos, validar = _orientacao(contexto["origem"], correcao, lista_cves)
    if incertos := sorted({i["cve"] for i in itens if i["confianca_baixa"]}):
        passos.insert(0, "Confirmar a versão instalada antes de corrigir: a detecção tem confiança baixa e pode ser alarme falso.")
        motivos.append(f"detecção de baixa confiança, a confirmar: {', '.join(incertos[:3])}"
                       + (f" e mais {len(incertos) - 3}" if len(incertos) > 3 else ""))
    etiquetas = [prioridade.lower(), *(n for s, n in ETIQUETAS.items() if any(i["sinais"][s] for i in itens)),
                 *([] if correcao else ["sem-correcao"]), *(["dados-incompletos"] if faltando else []),
                 *(["confirmar"] if incertos else [])]
    curto = _nome_imagem(produto) if contexto["origem"] == "trivy" else produto
    t = {
        "chave": chave, "situacao": "novo", "acao": "criar", "entregue": False, "origens": [contexto["origem"]], "prioridade": prioridade,
        "titulo": (f"[{prioridade}] " + (f"Atualizar {curto}" if correcao else f"Avaliar mitigação em {curto}"))[:255],
        "descricao": "", "passos": passos, "como_validar": validar, "etiquetas": etiquetas,
        "equipe": _equipe(topo, cfg["equipes"]), "detectado_em": hoje.isoformat(),
        "prioridade_desde": hoje.isoformat(), "prazo": None, "motivos": motivos,
        "correcao": {"disponivel": bool(correcao), "nome": topo["correcao"], "id": topo["correcao_id"]},
        "produto": produto, "cves": lista_cves, "maquinas": lista_maquinas,
        "dados_incompletos": bool(faltando), "sinais_indisponiveis": faltando}
    t["descricao"] = _descrever(t)
    return t


def _nome_imagem(ref):
    """'ghcr.io/dono/app' vira 'dono/app'; 'registro/app/app' vira 'app'."""
    partes = [p for p in ref.split("/") if "." not in p and ":" not in p][-2:] or [ref]
    return partes[-1] if len(set(partes)) == 1 else "/".join(partes)


def _orientacao(origem, correcao, cves):
    ids = ", ".join(c["id"] for c in cves[:5]) + (f" e mais {len(cves) - 5}" if len(cves) > 5 else "")
    validar = f"Rodar a varredura de novo ({origem}) e conferir que estes CVEs não aparecem mais: {ids}."
    if not correcao:
        return (["Confirmar se o componente vulnerável é usado e se dá para alcançá-lo.",
                 "Se não for usado, remover. Se for, limitar o acesso ou trocar por uma versão com suporte.",
                 "Registrar a decisão e revisar quando sair uma correção."], validar)
    aplicar = (["Ver se já existe imagem mais nova com os pacotes corrigidos. Se a imagem for própria, refazer o build.",
                "Anotar a versão atual da imagem, para poder voltar."] if origem == "trivy"
               else [f"Aplicar {correcao}."])
    return (["Fazer backup dos dados do serviço.", *aplicar,
             "Testar fora de produção, atualizar e conferir se o serviço voltou."], validar)


def _descrever(t):
    def cortar(linhas, limite, nome):
        return linhas[:limite] + ([f"- e mais {len(linhas) - limite} {nome}"] if len(linhas) > limite else [])

    maquinas = [f"- {m['nome']} ({m['prioridade']}{', versão ' + ', '.join(m['versoes']) if m['versoes'] else ''})"
                for m in t["maquinas"]]
    cves = [f"- {c['id']} ({c['prioridade']})" + (f": {'; '.join(c['pacotes'][:2])}" if c.get("pacotes") else "")
            for c in t["cves"]]
    ameacas = [f"- {c['id']}: {', '.join(c['opencti']['relacionados'])}" for c in t["cves"]
               if (c["opencti"] or {}).get("relacionados")]
    aviso = [f"Atenção: avaliação incompleta, sem dados de {', '.join(t['sinais_indisponiveis'])}.", ""]
    return "\n".join([
        f"Produto: {t['produto']}", f"Correção: {t['correcao']['nome'] or t['correcao']['id'] or 'nenhuma indicada'}", "",
        *(aviso if t["dados_incompletos"] else []),
        "Por que esta prioridade:", *[f"- {m}" for m in t["motivos"]], "",
        "Onde:", *cortar(maquinas, 20, "máquina(s)"), "", "Falhas:", *cortar(cves, 10, "CVE(s), na lista completa"), "",
        *(["Quem usa estas falhas, segundo o OpenCTI:", *cortar(ameacas, 10, "CVE(s)"), ""] if ameacas else []),
        "O que fazer:", *[f"{n}. {p}" for n, p in enumerate(t["passos"], 1)], "",
        f"Como validar: {t['como_validar']}", "", f"Identificador: {t['chave']}"])


def impressao(t):
    # Só o que muda o trabalho de quem corrige; oscilação de EPSS não reabre o chamado.
    base = [t["prioridade"], t["correcao"], sorted(c["id"] for c in t["cves"]),
            sorted((m["id"], m["prioridade"]) for m in t["maquinas"])]
    return hashlib.sha256(json.dumps(base, sort_keys=True).encode()).hexdigest()


def pendente(t):
    """A ação deste chamado ainda não chegou à ferramenta. Arquivo antigo, sem o campo, conta como entregue."""
    return t.get("entregue") is False


def comparar(atuais, anteriores, chaves_coletadas, coleta_completa, fontes_completas, prazos, hoje,
             varridas=None):
    antes = {t["chave"]: t for t in anteriores if t["situacao"] not in ENCERRADOS or pendente(t)}
    for t in atuais:
        velho, acao = antes.pop(t["chave"], None), None
        if velho and velho["situacao"] not in ENCERRADOS:
            t["detectado_em"] = velho["detectado_em"]
            if velho["prioridade"] == t["prioridade"]:
                t["prioridade_desde"] = velho["prioridade_desde"]
            t["situacao"] = "sem_mudanca" if impressao(velho) == impressao(t) else "alterado"
            # O que não foi enviado continua valendo: quem nunca foi criado ainda precisa ser criado.
            if pendente(velho) and (velho["acao"] == "criar" or t["situacao"] == "sem_mudanca"):
                acao = velho["acao"]
        t["acao"] = acao or ACOES[t["situacao"]]
        t["prazo"] = (date.fromisoformat(t["prioridade_desde"]) + timedelta(days=prazos[t["prioridade"]])).isoformat()
    for t in antes.values():
        if t["chave"] in chaves_coletadas:
            situacao = "despriorizado" if fontes_completas else "nao_confirmado"
        else:
            # Máquina que não foi varrida desta vez não prova que a falha sumiu.
            coberto = varridas is None or all(m["id"] in varridas for m in t["maquinas"])
            situacao = "resolvido" if coleta_completa and coberto else "nao_confirmado"
        acao = ACOES[situacao]
        if situacao == "nao_confirmado" and pendente(t):
            acao = t["acao"]
            situacao = t["situacao"] if t["situacao"] in ENCERRADOS else situacao
        # Chamados gravados no formato 1.0 não têm estes campos.
        antigos = {"origens": [], "passos": [], "como_validar": "", "etiquetas": []}
        atuais.append({**antigos, **t, "situacao": situacao, "acao": acao})
    for t in atuais:
        t["entregue"] = t["acao"] == "nenhuma"
    return sorted(atuais, key=lambda t: (t["situacao"] in ENCERRADOS, ORDEM[t["prioridade"]], _peso_exploracao(t),
                                         min((_peso_ssvc(c["ssvc"] or {}) for c in t["cves"]), default=0),
                                         -len(t["maquinas"]), t["titulo"]))
