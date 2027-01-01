"""Corrige trocando a imagem de um serviço do Docker Compose. Sem aplicar, só avalia e não altera nada.

Nunca edita o compose da pessoa: a versão nova é a que ela escreveu lá (ou a mesma versão, se foi republicada).
"""
import json
import re
import tempfile
import time
from pathlib import Path

from .grouping import ORDEM
from .pipeline import executar
from .registro import candidatas, endereco, versoes
from .trivy import _imagem, _rodar, interpretar, varrer_imagem

# Trocar a imagem destes pode converter os dados, e voltar a imagem não desfaz isso.
BANCOS = re.compile(r"postgres|pgvector|postgis|timescale|mysql|mariadb|percona|mongo|redis|valkey|elasticsearch|opensearch|"
                    r"clickhouse|influxdb|cassandra|couch|neo4j|mssql|oracle|etcd|zookeeper|kafka|rabbitmq|minio|vault|ldap", re.I)
VOLTA = "triagem-volta-"
ESTAVEL = 30   # segundos ligado sem reiniciar, quando o serviço não tem healthcheck


class Servico:
    """Um contêiner ligado e o serviço do Compose que o criou."""

    def __init__(self, container):
        (d,) = json.loads(_rodar("docker", "inspect", "--type", "container", container))
        self.nome, self.ref, self.imagem = d["Name"].lstrip("/"), d["Config"]["Image"], d["Image"]
        self.grava = [m["Destination"] for m in d["Mounts"] if m.get("RW")]
        r = d["Config"]["Labels"] or {}
        self.projeto, self.servico = r.get("com.docker.compose.project"), r.get("com.docker.compose.service")
        self.hash = r.get("com.docker.compose.config-hash")
        self.pasta = r.get("com.docker.compose.project.working_dir")
        arquivos = (r.get("com.docker.compose.project.config_files") or "").split(",")
        self.arquivos = [a for a in arquivos if a and not Path(a).name.startswith(VOLTA)]
        self.ambiente = [a for a in (r.get("com.docker.compose.project.environment_file") or "").split(",") if a]

    def compose(self, *comando, extra=()):
        arquivos = [x for a in (*self.arquivos, *extra) for x in ("-f", str(a))]
        ambiente = [x for a in self.ambiente for x in ("--env-file", a)]
        return _rodar("docker", "compose", "-p", self.projeto, "--project-directory", self.pasta, *ambiente, *arquivos, *comando)

    def declarado(self):
        return json.loads(self.compose("config", "--format", "json", self.servico))["services"][self.servico]

    def so_a_imagem_mudou(self):
        """Compara a configuração atual, com a imagem antiga, à que criou o contêiner."""
        with tempfile.TemporaryDirectory() as t:
            return self.compose("config", "--hash", self.servico, extra=[self.arquivo_volta(t)]).split()[-1] == self.hash

    def arquivo_volta(self, pasta):
        arquivo = Path(pasta).resolve() / f"{VOLTA}{self.nome}.yml"
        arquivo.write_text(json.dumps({"services": {self.servico: {"image": self.ref}}}), encoding="utf-8")
        return arquivo

    def subir(self, extra=()):
        self.compose("up", "-d", "--no-deps", "--no-build", "--pull", "never", self.servico, extra=extra)


def travas(s, cfg, backup_feito):
    """Devolve (serviço declarado no compose ou None, motivos para não trocar automaticamente)."""
    if not (s.projeto and s.arquivos):
        return None, ["não foi criado pelo Docker Compose; troque à mão"]
    try:
        d = s.declarado()
    except (ValueError, KeyError) as e:
        return None, [f"não consegui ler o compose: {e}"]
    if d.get("build"):
        return None, ["a imagem é construída por você: atualize as dependências, refaça o build e varra de novo"]
    if not d.get("image"):
        return None, ["o compose não diz qual é a imagem"]
    motivos = []
    if _imagem(d["image"])[0] != _imagem(s.ref)[0]:
        motivos.append("o compose aponta para uma imagem de outro nome; confira se a origem é confiável e troque à mão")
    if BANCOS.search(_imagem(s.ref)[0]):
        motivos.append("guarda dados: faça backup, leia as notas da versão e troque à mão")
    elif s.grava and not backup_feito:
        motivos.append(f"grava em {', '.join(s.grava[:3])}: faça backup e repita com --backup-feito")
    if {s.nome, _imagem(s.ref)[0]} & set(cfg["trivy"]["criticas"] or []):
        motivos.append("está marcado como crítico: troque à mão, em horário combinado")
    if len(s.compose("ps", "-q", s.servico).split()) != 1:
        motivos.append("tem mais de uma cópia ligada; troque à mão")
    if not s.so_a_imagem_mudou():
        motivos.append("o compose mudou em outros pontos desde que o serviço subiu; aplique essas mudanças antes")
    return d, motivos


def _prioridades(nome, ref, dados, cfg, buscar, agora):
    """({cve: prioridade}, fontes que falharam) de uma imagem, pelas mesmas regras da triagem."""
    linhas, avisos, ativos, notas, varridas = interpretar([(ref, [nome], dados)], cfg["trivy"])
    r = executar(linhas, avisos, ativos, notas, buscar, cfg, [], agora, origem="trivy", varridas=varridas)
    cves = {}
    for c in r["chamados"]:
        for v in c["cves"]:
            cves[v["id"]] = min(cves.get(v["id"], "P2"), v["prioridade"], key=ORDEM.get)
    return cves, [f for f in ("kev", "epss") if r["fontes"][f] not in ("ok", "desligada")]


def comparar(atual, nova):
    """Devolve (resolvidos, novos ou piores, os que continuam), cada um como {cve: prioridade}."""
    piores = {c: p for c, p in nova.items() if c not in atual or ORDEM[p] < ORDEM[atual[c]]}
    return ({c: p for c, p in atual.items() if c not in nova}, piores, {c: p for c, p in nova.items() if c not in piores})


def avaliar(container, cfg, buscar, agora, backup_feito=False):
    """Varre a imagem em uso e a candidata. Só lê: a candidata é analisada no registro, sem baixar para o Docker."""
    s = Servico(container)
    declarado, motivos = travas(s, cfg, backup_feito)
    r = {"container": s.nome, "de": s.ref, "para": None, "digest": None, "criada_em": None, "resolvidos": {}, "novos": {},
         "continuam": {}, "travas": motivos, "servico": s}
    if not declarado:
        return r
    r["para"] = declarado["image"]
    with tempfile.TemporaryDirectory() as t:
        velha = varrer_imagem(s.imagem.removeprefix("sha256:"), Path(t) / "velha.json", "docker")
        nova = varrer_imagem(r["para"], Path(t) / "nova.json", "remote", _plataforma(s.imagem))
    meta = nova["Metadata"]
    r["digest"] = next(iter(meta.get("RepoDigests") or []), None)
    r["criada_em"] = (meta.get("ImageConfig", {}).get("created") or "")[:10] or None
    atual, falhas = _prioridades(s.nome, s.ref, velha, cfg, buscar, agora)
    candidata, falhas_nova = _prioridades(s.nome, r["para"], nova, cfg, buscar, agora)
    r["resolvidos"], r["novos"], r["continuam"] = comparar(atual, candidata)
    if not r["digest"]:
        motivos.append("o registro não informou o identificador da imagem")
    if falhas or falhas_nova:
        motivos.append(f"sem dados completos de {', '.join(sorted({*falhas, *falhas_nova}))}; tente mais tarde")
    if graves := sorted(c for c, p in r["novos"].items() if p != "P2"):
        motivos.append(f"a imagem nova traz falhas urgentes que a atual não tem: {', '.join(graves[:3])}")
    if not r["resolvidos"]:
        motivos.append("não há imagem corrigida nesta versão; procure uma mais nova com --sugerir"
                       if atual else "a imagem em uso não tem falha dentro das regras")
    return r


def sugerir(container, cfg, buscar, agora, http, guardadas, avisar=lambda m: None):
    """Procura a versão mais próxima que corrige sem trazer falha P0 ou P1. Só lê.

    guardadas: dicionário que evita analisar a mesma imagem de novo quando vários contêineres a usam.
    """
    s = Servico(container)
    if s.projeto and s.arquivos and s.declarado().get("build"):
        raise ValueError("a imagem é construída por você: atualize as dependências, refaça o build e varra de novo")
    nome, tag = _imagem(s.ref)
    banco = bool(BANCOS.search(nome))
    r = {"container": s.nome, "de": s.ref, "banco": banco, "analisadas": 0, "melhor": None, "fixada": "@" in s.ref}
    if candidatas(tag, []) is None:
        raise ValueError(f"a etiqueta '{tag or 'latest'}' não tem número de versão, então não há como comparar")
    servidor = endereco(nome)[0]
    limite = f"o registro {servidor} limitou as consultas; espere algumas horas ou use 'docker login'"
    if guardadas.get("limitado") == servidor:
        raise ValueError(limite)
    if nome not in guardadas:
        guardadas[nome] = versoes(nome, http)
    plataforma = _plataforma(s.imagem)
    atual = None
    for nova in candidatas(tag, guardadas[nome], mesma_principal=banco):
        with tempfile.TemporaryDirectory() as t:
            if atual is None:
                dados = varrer_imagem(s.imagem.removeprefix("sha256:"), Path(t) / "v.json", "docker")
                atual, falhas = _prioridades(s.nome, s.ref, dados, cfg, buscar, agora)
                if falhas:
                    raise ValueError(f"sem dados completos de {', '.join(falhas)}; tente mais tarde")
                if not atual:
                    raise ValueError("a imagem em uso não tem falha dentro das regras")
            ref = f"{nome}:{nova}"
            if (ref, plataforma) not in guardadas:
                avisar(f"  analisando {ref}")
                try:
                    guardadas[ref, plataforma] = varrer_imagem(ref, Path(t) / "n.json", "remote", plataforma)
                except ValueError as e:
                    if "TOOMANYREQUESTS" in str(e):
                        guardadas["limitado"] = servidor
                        raise ValueError(limite) from e
                    continue   # versão sem imagem para esta arquitetura, por exemplo
        dados = guardadas[ref, plataforma]
        r["analisadas"] += 1
        candidata, falhas = _prioridades(s.nome, ref, dados, cfg, buscar, agora)
        resolvidos, novos, continuam = comparar(atual, candidata)
        if falhas or not resolvidos or any(p != "P2" for p in novos.values()):
            continue
        sobra = [sum(p == n for p in candidata.values()) for n in ORDEM]
        if r["melhor"] is None or sobra < r["melhor"]["sobra"]:
            r["melhor"] = {"ref": ref, "digest": next(iter(dados["Metadata"].get("RepoDigests") or []), None), "sobra": sobra,
                           "resolvidos": resolvidos, "novos": novos, "continuam": continuam,
                           "principal": nova.lstrip("v").split(".")[0].split("-")[0] != tag.lstrip("v").split(".")[0].split("-")[0]}
        if not any(sobra[:2]):   # sem P0 nem P1: ir mais longe só aumentaria o risco de quebrar
            break
    return r


def _plataforma(imagem):
    """Analisa no registro a mesma arquitetura que está em uso (amd64, arm64...)."""
    return _rodar("docker", "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}{{with .Variant}}/{{.}}{{end}}", imagem).strip()


def _id(ref):
    return _rodar("docker", "image", "inspect", "--format", "{{.Id}}", ref).strip()


def _esperar(nome, imagem, limite):
    """Levanta ValueError se o serviço não ficar de pé com a imagem esperada."""
    inicio = time.monotonic()
    while True:
        (d,) = json.loads(_rodar("docker", "inspect", "--type", "container", nome))
        e, passou = d["State"], time.monotonic() - inicio
        saude = (e.get("Health") or {}).get("Status")
        if d["Image"] != imagem:
            raise ValueError("o contêiner não subiu com a imagem esperada")
        if d["RestartCount"] or e["Status"] in ("exited", "dead", "restarting"):
            raise ValueError("o serviço parou ou ficou reiniciando")
        if saude == "unhealthy":
            raise ValueError("o healthcheck do serviço falhou")
        if e["Running"] and (saude == "healthy" or (saude in (None, "none") and passou >= ESTAVEL)):
            return "healthcheck aprovado" if saude == "healthy" else f"ligado por {ESTAVEL} segundos, sem healthcheck"
        if passou > limite:
            raise ValueError(f"o serviço não ficou pronto em {limite} segundos")
        time.sleep(2)


def reserva(nome):
    return f"triagem-anterior:{nome}"


def aplicar(r, pasta, limite=120):
    """Troca a imagem de um serviço já avaliado. Se algo falhar, volta para a anterior. Devolve (deu certo, explicação)."""
    if r["travas"]:
        raise ValueError(f"{r['container']}: {'; '.join(r['travas'])}.")
    s = r["servico"]
    # Baixa pelo identificador que foi varrido: uma troca da etiqueta no registro não passa despercebida.
    _rodar("docker", "pull", "--quiet", r["digest"])
    nova = _id(r["digest"])
    _rodar("docker", "tag", s.imagem, reserva(s.nome))   # impede que uma limpeza apague a imagem anterior
    if Servico(s.nome).imagem != s.imagem:
        raise ValueError(f"{s.nome} mudou durante a avaliação. Rode de novo.")
    try:
        if "@" not in r["para"]:
            _rodar("docker", "tag", r["digest"], r["para"])
        s.subir()
        return True, _esperar(s.nome, nova, limite)
    except BaseException as e:   # inclui Ctrl+C: não deixa o serviço pela metade
        motivo = "interrompido" if isinstance(e, KeyboardInterrupt) else str(e)
        try:
            return False, f"{motivo}; {voltar(s, pasta, limite)}"
        except ValueError as erro:
            return False, (f"{motivo}; ATENÇÃO, não consegui voltar sozinho ({erro}). "
                           f"A imagem anterior está guardada como {reserva(s.nome)}")


def voltar(s, pasta, limite=120):
    """Recoloca a imagem anterior, guardada em reserva()."""
    if "@" not in s.ref:
        _rodar("docker", "tag", reserva(s.nome), s.ref)
    mudou = s.declarado()["image"] != s.ref
    s.subir([s.arquivo_volta(pasta)] if mudou else [])
    return "voltei para a imagem anterior: " + _esperar(s.nome, _id(reserva(s.nome)), limite)
