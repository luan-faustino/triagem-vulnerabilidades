"""Normaliza as linhas do Defender e agrupa por correção."""
import hashlib

ORDEM = {"P0": 0, "P1": 1, "P2": 2}


def _numero(valor):
    try:
        return float(valor)
    except (TypeError, ValueError):
        return None


def normalizar(linha):
    exploit = linha.get("IsExploitAvailable")
    return {
        "cve": linha["CveId"], "maquina_id": linha["DeviceId"], "maquina": linha.get("DeviceName") or linha["DeviceId"],
        "fabricante": linha.get("SoftwareVendor") or "", "produto": linha.get("SoftwareName") or "",
        "versao": linha.get("SoftwareVersion") or "", "severidade": linha.get("VulnerabilitySeverityLevel") or "",
        "correcao": linha.get("RecommendedSecurityUpdate") or None,
        "correcao_id": linha.get("RecommendedSecurityUpdateId") or None,
        "pacotes": linha.get("Pacotes") or [], "baixa_sem_correcao": linha.get("BaixaSemCorrecao", False),
        "confianca_baixa": linha.get("ConfiancaBaixa", False),
        "cvss": _numero(linha.get("CvssScore")),
        "exploit": None if exploit is None else str(exploit).lower() in ("true", "1"),
    }


def chave(a):
    correcao = a["correcao_id"] or a["correcao"] or "sem-correcao"
    base = "|".join((a["fabricante"], a["produto"], correcao)).lower()
    return "vuln-" + hashlib.sha256(base.encode()).hexdigest()[:16]


def agrupar(itens):
    """Recebe achados já classificados e devolve {chave: itens}, do mais grave para o menos."""
    grupos = {}
    for item in itens:
        grupos.setdefault(chave(item), []).append(item)
    for lista in grupos.values():
        lista.sort(key=lambda i: (ORDEM[i["prioridade"]], i["cve"], i["maquina"]))
    return grupos
