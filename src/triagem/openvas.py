"""Lê o relatório XML do OpenVAS/Greenbone e devolve linhas no mesmo formato da coleta do Defender."""
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def _texto(no, caminho):
    return " ".join((no.findtext(caminho) or "").split())


def _numero(texto):
    try:
        return float(texto)
    except ValueError:
        return None


def _severidade(nota):
    return "Critical" if nota >= 9 else "High" if nota >= 7 else "Medium" if nota >= 4 else "Low"


def _cpe(resultado):
    """(fabricante, produto, versão) do produto detectado, ou None se o relatório não informar."""
    for d in resultado.iterfind("detection/result/details/detail"):
        partes = _texto(d, "value").split(":")
        if _texto(d, "name") == "product" and partes[0] == "cpe" and len(partes) >= 4:
            if partes[1] == "2.3":
                partes = partes[:1] + partes[2:]
            return (*(p.replace("_", " ") for p in partes[2:4]), partes[4] if len(partes) > 4 else "")
    return None


def _marcadas(lista, maquinas):
    """Sem lista na configuração, a resposta é 'não sei' (None), não 'nenhuma'."""
    return None if lista is None else {i: i in lista or nome in lista for i, nome in maquinas.items()}


def ler(caminho, cfg):
    """Devolve (linhas, avisos de coleta, ativos, avisos informativos, máquinas varridas até o fim)."""
    bruto = Path(caminho).read_bytes()
    if b"<!DOCTYPE" in bruto or b"<!ENTITY" in bruto:
        raise ValueError("O XML declara entidades, o que um relatório do OpenVAS não faz. Arquivo recusado.")
    try:
        raiz = ET.fromstring(bruto)
    except ET.ParseError as e:
        raise ValueError(f"O arquivo não é um XML válido: {e}") from e
    # O relatório vem aninhado: <report><report>...; o de dentro tem os resultados.
    relatorio = next((r for r in raiz.iter("report") if r.find("results") is not None), None)
    if relatorio is None:
        raise ValueError("Não achei resultados no arquivo. Exporte o relatório do OpenVAS no formato XML.")

    avisos, notas = [], []
    if (estado := _texto(relatorio, "scan_run_status")) != "Done":
        avisos.append(f"A varredura não terminou (situação: {estado or 'desconhecida'}).")
    if erros := int(_numero(_texto(relatorio, "errors/count")) or 0):
        avisos.append(f"A varredura registrou {erros} erro(s); parte dos testes pode não ter rodado.")
    varridas = {_texto(h, "ip") for h in relatorio.iterfind("host") if _texto(h, "end")}

    linhas, maquinas, sem_cve = [], {}, 0
    solucoes = {}
    for r in relatorio.iterfind("results/result"):
        nota = _numero(_texto(r, "severity"))
        if not nota or nota <= 0:
            continue
        ip = " ".join((r.find("host").text or "").split())
        nome = _texto(r, "host/hostname") or ip
        maquinas[ip] = nome
        incerto = (_numero(_texto(r, "qod/value")) or 0) < cfg["qod_minimo"]
        cves = sorted({x.get("id") for x in r.iterfind("nvt/refs/ref") if (x.get("type") or "").lower() == "cve"})
        if not cves:
            sem_cve += nota >= 7
            continue
        nvt = r.find("nvt")
        fabricante, produto, versao = _cpe(r) or ("", _texto(nvt, "name"), "")
        solucao = nvt.find("solution")
        corrige = solucao is not None and solucao.get("type") == "VendorFix"
        # Uma atualização do produto resolve vários testes, então a correção é por produto.
        correcao_id = f"atualizar:{fabricante}:{produto}".lower() if corrige else None
        if corrige:
            texto = re.split(r"(?<=\.)\s", _texto(nvt, "solution"))[0].rstrip(".")
            solucoes.setdefault(correcao_id, {})[texto] = None
        linhas += [{"DeviceId": ip, "DeviceName": nome, "SoftwareVendor": fabricante, "SoftwareName": produto,
                    "SoftwareVersion": versao, "CveId": c, "VulnerabilitySeverityLevel": _severidade(nota),
                    "CvssScore": nota, "RecommendedSecurityUpdateId": correcao_id, "IsExploitAvailable": None,
                    "ConfiancaBaixa": incerto}
                   for c in cves]
    # Se outro teste confirmou a mesma falha na mesma máquina, ela não é mais incerta.
    confirmadas = {(l["DeviceId"], l["CveId"]) for l in linhas if not l["ConfiancaBaixa"]}
    for l in linhas:
        l["ConfiancaBaixa"] = (l["DeviceId"], l["CveId"]) not in confirmadas
        textos = list(solucoes.get(l["RecommendedSecurityUpdateId"], ()))
        l["RecommendedSecurityUpdate"] = (
            None if not textos else f"a correção do fabricante ({textos[0]})" if len(textos) == 1
            else "a versão que atenda a todas as indicações: " + "; ".join(sorted(textos)))

    tipos = {(x.get("type") or "").lower() for x in relatorio.iterfind("results/result/nvt/refs/ref")}
    if "cve" not in tipos and tipos & {"dfn-cert", "cert-bund"}:
        avisos.append("O relatório veio sem nenhum CVE, embora cite boletins ligados a CVEs. Isso acontece quando o "
                      "gvmd ainda não releu a base: reinicie o gvmd e exporte de novo.")
    if sem_cve:
        notas.append(f"{sem_cve} resultado(s) de severidade alta ou crítica sem CVE ficaram fora da triagem. "
                     "Veja no painel do OpenVAS.")
    expostas, criticas = _marcadas(cfg["expostas"], maquinas), _marcadas(cfg["criticas"], maquinas)
    if expostas is None or criticas is None:
        notas.append("Informe em openvas.expostas e openvas.criticas quais máquinas são expostas à internet ou "
                     "críticas; o OpenVAS não sabe disso.")
    ativos = {"exposto": expostas, "caminhos": None if criticas is None else {i for i, v in criticas.items() if v}}
    return linhas, avisos, ativos, notas, varridas
