"""Lê os relatórios JSON do Trivy (um por imagem) e devolve linhas no mesmo formato das outras fontes."""
import json
from pathlib import Path

# O contêiner usa o kernel do servidor; estes pacotes só trazem cabeçalhos e geram alarme falso.
KERNEL = ("linux-libc-dev", "linux-headers", "kernel-headers")


def _nota(v):
    notas = [n for f in (v.get("CVSS") or {}).values() for n in (f.get("V40Score"), f.get("V3Score")) if n]
    return max(notas, default=None)


def _imagem(ref):
    """'registro/nome:1.2@sha256:...' vira ('registro/nome', '1.2')."""
    nome = ref.split("@")[0]
    base, _, tag = nome.rpartition(":")
    return (base, tag) if base and "/" not in tag else (nome, "")


def ler(pasta, cfg):
    """A pasta tem json/*.json e containers.txt, com 'id da imagem, nome da imagem, contêiner' em cada linha."""
    pasta = Path(pasta)
    imagens = {}
    for linha in (pasta / "containers.txt").read_text(encoding="utf-8").splitlines():
        if len(partes := linha.split()) == 3:
            imagens.setdefault(partes[0].removeprefix("sha256:")[:16], (partes[1], []))[1].append(partes[2].lstrip("/"))
    if not imagens:
        raise ValueError(f"{pasta / 'containers.txt'} não lista nenhum contêiner.")

    linhas, avisos, notas, varridas, faltaram, sem_cve, kernel = [], [], [], set(), [], set(), set()
    sem_versao = set()
    for ident, (ref, containers) in imagens.items():
        try:
            dados = json.loads((pasta / "json" / f"{ident}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            faltaram.append(ref)
            continue
        varridas.update(containers)
        nome, tag = _imagem(ref)
        achados = {}
        for r in dados.get("Results") or []:
            for v in r.get("Vulnerabilities") or []:
                cve, pacote, grave = v["VulnerabilityID"], v.get("PkgName", ""), v.get("Severity") in ("HIGH", "CRITICAL")
                if pacote.startswith(KERNEL):
                    kernel.add((ident, cve))
                elif v.get("InstalledVersion", "").startswith("v0.0.0-"):
                    # Versão desconhecida: o Trivy compara com "0.0.0" e acusa falhas antigas já corrigidas.
                    sem_versao.add((pacote, cve))
                elif not cve.startswith("CVE-"):
                    if grave:
                        sem_cve.add((ident, cve))
                else:
                    a = achados.setdefault((cve, bool(v.get("FixedVersion"))), {"v": v, "pacotes": set()})
                    corrige = f", corrigido na {v['FixedVersion']}" if v.get("FixedVersion") else ""
                    a["pacotes"].add(f"{pacote} {v.get('InstalledVersion', '')}{corrige}")
        for (cve, tem_correcao), a in achados.items():
            linhas += [{
                "DeviceId": c, "DeviceName": c, "SoftwareVendor": "", "SoftwareName": nome, "SoftwareVersion": tag,
                "CveId": cve, "VulnerabilitySeverityLevel": (a["v"].get("Severity") or "").capitalize(),
                "CvssScore": _nota(a["v"]), "IsExploitAvailable": None, "Pacotes": sorted(a["pacotes"]),
                "BaixaSemCorrecao": not tem_correcao and a["v"].get("Severity") in ("LOW", "UNKNOWN"),
                "RecommendedSecurityUpdateId": f"imagem:{nome}" if tem_correcao else None,
                "RecommendedSecurityUpdate": "uma versão mais nova da imagem, com os pacotes corrigidos" if tem_correcao else None,
            } for c in containers]

    if faltaram:
        avisos.append(f"{len(faltaram)} imagem(ns) sem relatório legível: {', '.join(sorted(faltaram))}.")
    if sem_cve:
        notas.append(f"{len(sem_cve)} achado(s) de severidade alta ou crítica sem CVE ficaram fora da triagem.")
    if kernel:
        notas.append(f"{len(kernel)} achado(s) em cabeçalhos do kernel foram ignorados: o contêiner usa o kernel do servidor.")
    if sem_versao:
        pacotes = ", ".join(sorted({p for p, _ in sem_versao}))
        notas.append(f"{len(sem_versao)} achado(s) ignorados porque o Trivy não soube a versão de: {pacotes}. "
                     "Confira a versão desses programas à parte.")
    if cfg["expostas"] is None or cfg["criticas"] is None:
        notas.append("Informe em trivy.expostas e trivy.criticas quais contêineres são expostos à internet ou críticos.")
    ativos = {"exposto": None if cfg["expostas"] is None else {c: c in cfg["expostas"] for c in varridas},
              "caminhos": None if cfg["criticas"] is None else set(cfg["criticas"])}
    return linhas, avisos, ativos, notas, varridas
