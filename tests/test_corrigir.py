"""Correção com Docker, Compose e Trivy simulados. Nenhum contêiner de verdade é tocado."""
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from triagem import cli, corrigir, registro, trivy
from triagem.enrich import Resultado

PADRAO = str(Path(__file__).with_name("padrao.yaml"))
VELHA, NOVA = "sha256:" + "a" * 64, "sha256:" + "b" * 64
DIGEST = "app@sha256:" + "c" * 64


def relatorio(nome, *cves):
    return {"ArtifactName": nome, "ArtifactType": "container_image",
            "Metadata": {"RepoDigests": [DIGEST], "ImageConfig": {"created": "2099-01-01T00:00:00Z"}},
            "Results": [{"Vulnerabilities": [{"VulnerabilityID": c, "PkgName": "x", "InstalledVersion": "1",
                                              "FixedVersion": "2", "Severity": "CRITICAL"} for c in cves]}]}


class DockerFalso:
    def __init__(self):
        self.ref, self.imagem, self.declarada, self.build = "app:1", VELHA, "app:2", None
        self.montagens, self.copias, self.hash, self.saude = [], 1, "h", lambda imagem: "healthy"
        self.etiquetas = {"app:1": VELHA}
        self.por_versao = {}
        self.velha, self.nova, self.comandos, self.falhar = ["CVE-2099-1", "CVE-2099-2"], ["CVE-2099-2"], [], None

    def __call__(self, c, **_):
        c = list(c)
        self.comandos.append(c)
        if self.falhar and self.falhar in " ".join(c):
            return SimpleNamespace(returncode=1, stdout="", stderr="falha simulada")
        return SimpleNamespace(returncode=0, stdout=self.responder(c) or "", stderr="")

    def responder(self, c):
        if c[0] == "trivy":
            remoto = c[c.index("--image-src") + 1] == "remote"
            Path(c[c.index("--output") + 1]).write_text(json.dumps(relatorio(c[-1], *(self.nova if remoto else self.velha) if c[-1] not in self.por_versao
                                                                         else self.por_versao[c[-1]])))
        elif c[1] == "inspect":
            r = {"com.docker.compose." + k: v for k, v in {
                "project": "p", "service": "web", "config-hash": self.hash, "project.working_dir": "/p",
                "project.config_files": "/p/compose.yml,/x/triagem-volta-web-1.yml"}.items()}
            return json.dumps([{"Name": "/web-1", "Image": self.imagem, "RestartCount": 0, "Mounts": self.montagens,
                                "Config": {"Image": self.ref, "Labels": r},
                                "State": {"Status": "running", "Running": True, "Health": {"Status": self.saude(self.imagem)}}}])
        elif c[1] == "tag":
            self.etiquetas[c[3]] = self.etiquetas.get(c[2], c[2])
        elif c[1] == "pull":
            self.etiquetas[c[-1]] = NOVA
        elif c[1] == "image":
            return "linux/arm64/v8" if ".Os" in c[4] else self.etiquetas[c[-1]]
        elif c[1] == "compose":
            extra = [a for a in c if "triagem-volta-" in a]
            if "--format" in c:
                return json.dumps({"services": {"web": {"image": self.declarada, "build": self.build}}})
            if "--hash" in c:
                return "web h"
            if "ps" in c:
                return "id\n" * self.copias
            if "up" in c:
                self.ref = json.loads(Path(extra[0]).read_text())["services"]["web"]["image"] if extra else self.declarada
                self.imagem = self.etiquetas[self.ref]

    def mudancas(self):
        return [c for c in self.comandos if c[1] in ("tag", "pull", "rm", "stop") or "up" in c]


@pytest.fixture
def docker(monkeypatch):
    d = DockerFalso()
    monkeypatch.setattr(trivy.subprocess, "run", d)
    monkeypatch.setattr(trivy.shutil, "which", lambda p: p)
    monkeypatch.setattr(corrigir.time, "sleep", lambda s: None)
    return d


def buscar(fonte, cves):
    return Resultado({c: {"ransomware": True} for c in cves if c == "CVE-2099-9"} if fonte == "kev" else
                     {c: 0.01 for c in cves} if fonte == "epss" else {})


def avaliar(backup=False, fontes=buscar, **trv):
    cfg = cli.carregar_config(PADRAO)
    cfg["trivy"] |= {"expostas": [], "criticas": [], **trv}
    return corrigir.avaliar("web-1", cfg, fontes, datetime.now(timezone.utc), backup)


def test_avaliar_nao_altera_nada(docker):
    r = avaliar()
    assert (r["resolvidos"], r["continuam"], r["novos"], r["travas"]) == ({"CVE-2099-1": "P2"}, {"CVE-2099-2": "P2"}, {}, [])
    assert docker.mudancas() == []


@pytest.mark.parametrize("mudar, trecho", [
    (dict(nova=["CVE-2099-1", "CVE-2099-2"]), "não há imagem corrigida"),
    (dict(nova=["CVE-2099-9"]), "falhas urgentes"),
    (dict(declarada="outro/app:2"), "outro nome"),
    (dict(build={"context": "."}), "construída por você"),
    (dict(montagens=[{"Destination": "/dados", "RW": True}]), "--backup-feito"),
    (dict(copias=2), "mais de uma cópia"),
    (dict(hash="outro"), "mudou em outros pontos"),
    (dict(ref="postgres:16.1", declarada="postgres:16.9", etiquetas={"postgres:16.1": VELHA}), "guarda dados"),
])
def test_travas(docker, tmp_path, mudar, trecho):
    vars(docker).update(mudar)
    r = avaliar()
    assert trecho in " ".join(r["travas"])
    with pytest.raises(ValueError):
        corrigir.aplicar(r, tmp_path)
    assert docker.mudancas() == []


def test_backup_libera_volume_mas_nunca_banco(docker):
    docker.montagens = [{"Destination": "/dados", "RW": True}]
    assert avaliar(backup=True)["travas"] == []
    docker.ref, docker.declarada = "mariadb:11", "mariadb:12"
    assert "guarda dados" in avaliar(backup=True)["travas"][0]


def test_critico_e_fonte_fora_do_ar_travam(docker):
    assert "crítico" in avaliar(criticas=["web-1"])["travas"][0]
    sem_kev = lambda f, c: Resultado(situacao="indisponivel") if f == "kev" else buscar(f, c)
    assert "sem dados completos de kev" in " ".join(avaliar(fontes=sem_kev)["travas"])


def test_aplica_o_que_foi_varrido_e_desfaz(docker, tmp_path):
    certo, _ = corrigir.aplicar(avaliar(), tmp_path)
    assert certo and (docker.ref, docker.imagem) == ("app:2", NOVA)
    assert ["docker", "pull", "--quiet", DIGEST] in docker.comandos and docker.etiquetas["triagem-anterior:web-1"] == VELHA
    s = corrigir.Servico("web-1")
    assert s.arquivos == ["/p/compose.yml"]
    s.ref = "app:1"
    corrigir.voltar(s, tmp_path)
    assert (docker.ref, docker.imagem) == ("app:1", VELHA)


@pytest.mark.parametrize("declarada", ["app:2", "app:1"])
def test_volta_sozinho_se_o_servico_nao_fica_saudavel(docker, tmp_path, declarada):
    docker.declarada = declarada
    docker.saude = lambda imagem: "unhealthy" if imagem == NOVA else "healthy"
    certo, detalhe = corrigir.aplicar(avaliar(), tmp_path)
    assert not certo and "healthcheck" in detalhe and "voltei" in detalhe and (docker.ref, docker.imagem) == ("app:1", VELHA)


def test_volta_tambem_se_for_interrompido(docker, tmp_path, monkeypatch):
    r, esperar = avaliar(), corrigir._esperar
    def interromper(nome, imagem, limite):
        if imagem == NOVA:
            raise KeyboardInterrupt
        return esperar(nome, imagem, limite)
    monkeypatch.setattr(corrigir, "_esperar", interromper)
    certo, detalhe = corrigir.aplicar(r, tmp_path)
    assert not certo and detalhe.startswith("interrompido") and docker.imagem == VELHA


def test_falha_ao_voltar_e_dita_com_clareza(docker, tmp_path):
    r = avaliar()
    docker.falhar = " up "
    certo, detalhe = corrigir.aplicar(r, tmp_path)
    assert not certo and "ATENÇÃO" in detalhe and "triagem-anterior:web-1" in detalhe


def test_comando_avalia_aplica_e_desfaz(docker, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "buscador", lambda cfg: buscar)
    arquivo = tmp_path / "chamados-trivy.json"
    arquivo.write_text(json.dumps({"chamados": [{"origens": ["trivy"], "situacao": "novo", "correcao": {"disponivel": True},
                                                 "maquinas": [{"nome": "web-1"}]}]}), encoding="utf-8")
    base = ["--saida", str(tmp_path), "--config", PADRAO]
    assert cli.main(["corrigir", str(arquivo), *base]) == 0 and docker.mudancas() == []
    assert "Nada foi alterado" in capsys.readouterr().out
    assert cli.main(["corrigir", str(arquivo), "--aplicar", *base]) == 1, "aplicar exige escolher o contêiner"
    assert cli.main(["corrigir", str(arquivo), "--aplicar", "--container", "outro", *base]) == 1 and docker.mudancas() == []
    assert cli.main(["corrigir", str(arquivo), "--aplicar", "--container", "web-1", *base]) == 0 and docker.imagem == NOVA
    voltar = ["corrigir", "--voltar", "--container", "web-1", *base]
    assert cli.main(voltar) == 0 and docker.imagem == VELHA
    assert "ainda pede app:2" in capsys.readouterr().out
    assert cli.main(voltar) == 1
    assert len((tmp_path / "correcoes.jsonl").read_text(encoding="utf-8").splitlines()) == 2


@pytest.mark.parametrize("tag, todas, esperado", [
    ("12.1.1", ["12.1.0", "12.1.2", "12.1.10", "12.2.3", "13.0.1", "13.4.0", "12.1", "latest"], ["12.1.10", "12.2.3", "13.4.0"]),
    ("v3.5.0", ["3.6.0", "v3.6.0", "v3.7.0-rc.1"], ["v3.6.0"]),
    ("2.1-alpine", ["2.2", "2.2-alpine", "2.3-debian"], ["2.2-alpine"]),
    ("22-alpine", ["24-alpine", "20260101-alpine"], ["24-alpine"]),
    ("1.0.0", [f"1.{n}.0" for n in range(1, 10)], ["1.1.0", "1.5.0", "1.6.0", "1.7.0", "1.8.0", "1.9.0"]),
    ("latest", ["1.0"], None), ("", ["1.0"], None),
])
def test_versoes_candidatas(tag, todas, esperado):
    assert registro.candidatas(tag, todas) == esperado


def test_banco_fica_na_mesma_versao_principal():
    assert registro.candidatas("16.6-alpine", ["16.9-alpine", "17.2-alpine"], mesma_principal=True) == ["16.9-alpine"]


@pytest.mark.parametrize("nome, esperado", [
    ("nginx", ("registry-1.docker.io", "library/nginx")), ("a/b", ("registry-1.docker.io", "a/b")),
    ("docker.io/a/b", ("registry-1.docker.io", "a/b")), ("ghcr.io/a/b", ("ghcr.io", "a/b"))])
def test_endereco_do_registro(nome, esperado):
    assert registro.endereco(nome) == esperado


def cliente(responder):
    return httpx.Client(transport=httpx.MockTransport(responder))


def test_lista_versoes_com_token_e_paginas():
    final = {}

    def responder(r):
        if r.url.host == "auth.exemplo":
            assert r.url.params["scope"] == "repo:a"
            return httpx.Response(200, json={"token": "t"})
        if "authorization" not in r.headers:
            return httpx.Response(401, headers={"www-authenticate": 'Bearer realm="https://auth.exemplo/t",service="s",scope="repo:a"'})
        if "last" in r.url.params:
            return httpx.Response(200, json={"tags": ["2"]}, headers=final)
        return httpx.Response(200, json={"tags": ["1"]}, headers={"link": '</v2/a/b/tags/list?last=1>; rel="next"'})
    assert registro.versoes("ghcr.io/a/b", cliente(responder)) == ["1", "2"]
    final["link"] = '<https://outro.exemplo/v2>; rel="next"'
    with pytest.raises(ValueError, match="outro endereço"):
        registro.versoes("ghcr.io/a/b", cliente(responder))


def test_lista_que_nunca_acaba_para(monkeypatch):
    horas = iter(range(0, 1000, 10))
    monkeypatch.setattr(registro.time, "monotonic", lambda: next(horas))
    sem_fim = cliente(lambda r: httpx.Response(200, json={"tags": ["1"]}, headers={"link": '</v2/a/b/tags/list?last=1>; rel="next"'}))
    with pytest.raises(ValueError, match="demorou demais"):
        registro.versoes("ghcr.io/a/b", sem_fim)


@pytest.mark.parametrize("resposta, trecho", [
    (httpx.Response(429), "HTTP 429"), (httpx.Response(401, headers={"www-authenticate": "Basic"}), "exige login"),
    (httpx.Response(401, headers={"www-authenticate": 'Bearer realm="http://aberto/t"'}), "exige login")])
def test_registro_que_nao_responde_e_explicado(resposta, trecho):
    with pytest.raises(ValueError, match=trecho):
        registro.versoes("ghcr.io/a/b", cliente(lambda r: resposta))


def sugerir(monkeypatch, tags, guardadas=None):
    monkeypatch.setattr(corrigir, "versoes", lambda nome, http: tags)
    cfg = cli.carregar_config(PADRAO)
    cfg["trivy"] |= {"expostas": [], "criticas": []}
    return corrigir.sugerir("web-1", cfg, buscar, datetime.now(timezone.utc), None, {} if guardadas is None else guardadas)


def test_sugere_a_mais_proxima_que_resolve(docker, monkeypatch):
    docker.ref, docker.declarada = "app:1.0", "app:1.0"
    docker.por_versao = {"app:1.1": docker.velha, "app:1.2": ["CVE-2099-9"], "app:1.3": [], "app:2.0": []}
    r = sugerir(monkeypatch, ["1.1", "1.2", "1.3", "2.0"])
    assert r["melhor"]["ref"] == "app:1.3" and r["analisadas"] == 3 and not r["melhor"]["principal"]
    assert docker.mudancas() == [] and any("linux/arm64/v8" in c for c in docker.comandos)


def test_sugestao_avisa_mudanca_de_versao_principal_ou_que_nada_serve(docker, monkeypatch):
    docker.ref, docker.declarada = "app:1.0", "app:1.0"
    docker.por_versao = {"app:1.1": ["CVE-2099-9"], "app:2.0": []}
    assert sugerir(monkeypatch, ["1.1", "2.0"])["melhor"]["principal"]
    assert sugerir(monkeypatch, ["1.1"])["melhor"] is None


def test_limite_do_registro_para_de_insistir(docker, monkeypatch):
    docker.ref, docker.declarada, guardadas = "app:1.0", "app:1.0", {}
    original = docker.responder
    def responder(c):
        if "remote" in c:
            raise ValueError("TOOMANYREQUESTS")
        return original(c)
    docker.responder = responder
    for _ in range(2):
        with pytest.raises(ValueError, match="limitou"):
            sugerir(monkeypatch, ["1.1"], guardadas)
    assert sum("remote" in c for c in docker.comandos) == 1


def test_comando_sugerir(docker, tmp_path, monkeypatch, capsys):
    docker.ref, docker.declarada, docker.por_versao = "app:1.0", "app:1.0", {"app:1.1": []}
    monkeypatch.setattr(cli, "buscador", lambda cfg: buscar)
    monkeypatch.setattr(corrigir, "versoes", lambda nome, http: ["1.1"])
    arquivo = tmp_path / "chamados-trivy.json"
    arquivo.write_text(json.dumps({"chamados": [{"origens": ["trivy"], "situacao": "novo", "correcao": {"disponivel": True},
                                                 "maquinas": [{"nome": "web-1"}]}]}), encoding="utf-8")
    base = ["corrigir", str(arquivo), "--saida", str(tmp_path), "--config", PADRAO, "--sugerir"]
    assert cli.main(base) == 0 and docker.mudancas() == []
    saida = capsys.readouterr().out
    assert "app:1.1" in saida and "Nada foi alterado" in saida
    assert cli.main([*base, "--aplicar", "--container", "web-1"]) == 1
