"""Lê os relatórios JSON do Trivy (um por imagem) e devolve linhas no mesmo formato das outras fontes."""
import json
import shutil
import subprocess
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


def exigir_programas():
    for programa, site in (("docker", "https://docs.docker.com/get-docker/"), ("trivy", "https://trivy.dev")):
        if not shutil.which(programa):
            raise ValueError(f"Não achei o {programa} neste computador. Instale em {site} e rode de novo.")


def varrer_imagem(alvo, destino, origem, plataforma=None):
    """origem: docker (imagem deste computador) ou remote (direto do registro, sem baixar para o Docker)."""
    _rodar("trivy", "image", "--image-src", origem, "--scanners", "vuln", "--format", "json", "--quiet",
           "--output", str(destino), *(["--platform", plataforma] if plataforma else []), alvo)
    return _relatorio(destino)


def varrer(pasta, avisar=print):
    """Roda o Trivy nas imagens dos contêineres ligados neste Docker. Não altera nenhum contêiner."""
    exigir_programas()
    ids = _rodar("docker", "ps", "-q", "--no-trunc").split()
    if not ids:
        raise ValueError("Não há nenhum contêiner ligado neste Docker.")
    linhas = _rodar("docker", "inspect", "--format", "{{.Image}} {{.Config.Image}} {{.Name}}", *ids).splitlines()
    imagens = {}
    for i, linha in enumerate(linhas):
        ident, ref, nome = linha.split()
        if ref.startswith("sha256:"):   # contêiner criado pelo id, sem nome de imagem
            linhas[i], ref = f"{ident} {nome.lstrip('/')} {nome}", nome.lstrip("/")
        imagens.setdefault(ident, ref)
    (pasta / "json").mkdir(parents=True, exist_ok=True)
    (pasta / "containers.txt").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    for n, (ident, ref) in enumerate(imagens.items(), 1):
        avisar(f"[{n}/{len(imagens)}] {ref}")
        ident = ident.removeprefix("sha256:")
        destino = pasta / "json" / f"{ident[:16]}.json"
        destino.unlink(missing_ok=True)   # um relatório antigo passaria por atual se este falhar
        try:
            varrer_imagem(ident, destino, "docker")
        except ValueError as e:
            destino.unlink(missing_ok=True)
            avisar(f"  {e}")
    return pasta


def _rodar(*comando):
    r = subprocess.run(comando, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode:
        motivo = (r.stderr.strip().splitlines() or ["sem detalhe"])[-1].strip()
        if len(motivo) > 250:   # em erros longos, a causa vem no fim
            motivo = "..." + motivo[-250:]
        raise ValueError(f"{comando[0]} falhou: {motivo}")
    return r.stdout


def _relatorio(caminho):
    dados = json.loads(caminho.read_bytes())   # em bytes, porque o ">" do PowerShell grava em UTF-16
    if not isinstance(dados, dict) or "ArtifactName" not in dados:
        raise ValueError(f"{caminho} não é um relatório do Trivy. Gere com: trivy image --format json --output {caminho.name} IMAGEM")
    if dados.get("ArtifactType") != "container_image":
        raise ValueError(f"{caminho} é de uma varredura de {dados.get('ArtifactType') or 'tipo desconhecido'}. "
                         "Por enquanto, só leio varreduras de imagem (trivy image).")
    return dados


def _carregar(caminho):
    """Devolve [(nome da imagem, onde ela roda, relatório ou None)], a partir de um arquivo ou de uma pasta."""
    if caminho.is_file():
        d = _relatorio(caminho)
        return [(d["ArtifactName"], None, d)]
    if not caminho.is_dir():
        raise ValueError(f"Não encontrei {caminho}.")
    if (caminho / "containers.txt").is_file():
        return _carregar_containers(caminho)
    saida = []
    for arquivo in sorted(caminho.glob("*.json")):
        try:
            d = _relatorio(arquivo)
            saida.append((d["ArtifactName"], None, d))
        except (OSError, ValueError):
            saida.append((arquivo.name, None, None))
    if not any(d for *_, d in saida):
        raise ValueError(f"{caminho} não tem nenhum relatório de imagem do Trivy em JSON.")
    return saida


def _carregar_containers(pasta):
    """A pasta tem json/*.json e containers.txt, com 'id da imagem, nome da imagem, contêiner' em cada linha."""
    imagens = {}
    for linha in (pasta / "containers.txt").read_text(encoding="utf-8").splitlines():
        if len(partes := linha.split()) == 3:
            imagens.setdefault(partes[0].removeprefix("sha256:")[:16], (partes[1], []))[1].append(partes[2].lstrip("/"))
    if not imagens:
        raise ValueError(f"{pasta / 'containers.txt'} não lista nenhum contêiner.")
    saida = []
    for ident, (ref, containers) in imagens.items():
        try:
            dados = json.loads((pasta / "json" / f"{ident}.json").read_bytes())
        except (OSError, ValueError):
            dados = None
        saida.append((ref, containers, dados))
    return saida


def ler(caminho, cfg):
    """caminho: um relatório do Trivy, uma pasta com vários ou a pasta gerada por varrer()."""
    return interpretar(_carregar(Path(caminho)), cfg)


def interpretar(entradas, cfg):
    """entradas: [(nome da imagem, contêineres ou None, relatório ou None)]."""

    linhas, avisos, notas, varridas, faltaram, sem_cve, kernel = [], [], [], set(), [], set(), set()
    sem_versao = set()
    for ident, (ref, containers, dados) in enumerate(entradas):
        if dados is None:
            faltaram.append(ref)
            continue
        nome, tag = _imagem(ref)
        # Sem saber o contêiner, vale o nome da imagem sem a versão: atualizar a versão resolve o chamado.
        containers = containers or [nome]
        varridas.update(containers)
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
