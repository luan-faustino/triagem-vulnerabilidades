"""Envio ao GLPI. O GLPI daqui é simulado; o teste real usa GLPI_TESTE_URL e GLPI_TESTE_TOKEN e GRAVA chamados."""
import copy
import json
import os
import re
import uuid
from pathlib import Path

import httpx
import pytest

from triagem import cli
from triagem.enviar import ErroGlpi, Glpi, endereco, enviar
from triagem.exportar import carregar_modelo

MODELO = carregar_modelo("glpi")
PADRAO = str(Path(__file__).with_name("padrao.yaml"))


class GlpiFalso:
    def __init__(self):
        self.chamados, self.comentarios, self.escritas, self.falhar = {}, [], 0, None

    def __call__(self, r):
        caminho, corpo = r.url.path.split("apirest.php")[1], json.loads(r.content)["input"] if r.content else None
        if caminho == "/initSession":
            ok = r.headers["Authorization"] == "user_token certo"
            return httpx.Response(200, json={"session_token": "s"}) if ok else httpx.Response(401, json=["ERROR_X", "segredo"])
        assert r.headers["Session-Token"] == "s"
        if r.method in ("POST", "PUT"):
            self.escritas += 1
            if self.falhar and self.falhar in json.dumps(corpo):
                return httpx.Response(400, json=["ERROR_GLPI_ADD", "detalhe"])
        if caminho == "/search/Ticket":
            achados = [{"2": n, "12": c["status"]} for n, c in self.chamados.items()
                       if r.url.params["criteria[0][value]"] in c["content"]]
            return httpx.Response(200, json={"totalcount": len(achados), **({"data": achados} if achados else {})})
        if caminho == "/Ticket/":
            n = len(self.chamados) + 1
            self.chamados[n] = {"status": 1, **corpo}
            return httpx.Response(201, json={"id": n})
        if caminho == "/ITILFollowup/":
            self.comentarios.append({"id": len(self.comentarios) + 1, **corpo})
            return httpx.Response(201, json={"id": len(self.comentarios)})
        n = int(re.search(r"\d+", caminho)[0]) if re.search(r"\d+", caminho) else None
        if caminho.endswith("/ITILFollowup"):
            return httpx.Response(200, json=[c for c in self.comentarios if c["items_id"] == n])
        if r.method == "PUT":
            self.chamados[n].update(corpo)
        elif n:
            return httpx.Response(200, json=self.chamados[n])
        return httpx.Response(200, json=[{str(n): True}])


@pytest.fixture
def falso():
    return GlpiFalso()


def abrir(falso, token="certo"):
    return Glpi("https://glpi.exemplo", token, http=httpx.Client(transport=httpx.MockTransport(falso)))


@pytest.fixture
def relatorio(tmp_path):
    cli.main(["demo", "--saida", str(tmp_path), "--config", PADRAO])
    return json.loads((tmp_path / "chamados-demo.json").read_text(encoding="utf-8"))


def com_acao(relatorio, acao, situacao, maquina="SRV-DEMO-98"):
    r = copy.deepcopy(relatorio)
    for c in r["chamados"]:
        c["maquinas"].append({**c["maquinas"][0], "id": maquina, "nome": maquina})
        c["acao"], c["situacao"] = acao, situacao
    return r


def passar(relatorio, falso, **kw):
    with abrir(falso) as g:
        return [(feito, numero) for _, feito, numero, _ in enviar(relatorio, MODELO, g, **kw)]


def test_simulacao_nao_grava(relatorio, falso):
    assert passar(relatorio, falso) == [("criar", None)] * 4
    assert falso.escritas == 0 and falso.chamados == {}


def test_enviar_duas_vezes_nao_duplica(relatorio, falso):
    assert passar(relatorio, falso, gravar=True) == [("criar", n) for n in (1, 2, 3, 4)]
    assert passar(relatorio, falso, gravar=True) == [("ja_existe", n) for n in (1, 2, 3, 4)]
    assert len(falso.chamados) == 4


def test_atualizar_preserva_a_descricao_e_comenta_uma_vez(relatorio, falso):
    passar(relatorio, falso, gravar=True)
    falso.chamados[1]["content"] += " nota da equipe"
    novo = com_acao(relatorio, "atualizar", "alterado")
    assert passar(novo, falso, gravar=True)[0] == ("atualizar", 1)
    assert passar(novo, falso, gravar=True)[0] == ("ja_feito", 1)
    assert falso.chamados[1]["content"].endswith("nota da equipe") and len(falso.comentarios) == 4
    passar(com_acao(relatorio, "atualizar", "alterado", "SRV-DEMO-97"), falso, gravar=True)
    assert len(falso.comentarios) == 8
    # Voltar a um estado que já passou pelo chamado também é novidade.
    assert passar(novo, falso, gravar=True)[0] == ("atualizar", 1)


def test_todos_recupera_atualizacao_que_nao_chegou(relatorio, falso):
    passar(relatorio, falso, gravar=True)
    perdido = com_acao(relatorio, "nenhuma", "sem_mudanca")
    assert passar(perdido, falso, gravar=True) == []
    assert passar(perdido, falso, gravar=True, todos=True) == [("atualizar", n) for n in (1, 2, 3, 4)]
    assert passar(perdido, falso, gravar=True, todos=True) == [("ja_existe", n) for n in (1, 2, 3, 4)]


def test_enviar_confirma_so_o_que_chegou(tmp_path, monkeypatch, falso):
    arquivo = tmp_path / "chamados-demo.json"
    ler = lambda: {c["chave"]: c for c in json.loads(arquivo.read_text(encoding="utf-8"))["chamados"]}
    demo = lambda: cli.main(["demo", "--saida", str(tmp_path), "--config", PADRAO])
    demo()
    monkeypatch.setattr(cli, "do_ambiente", lambda: abrir(falso))
    cli.main(["enviar", str(arquivo)])
    assert not any(c["entregue"] for c in ler().values()), "simular não pode confirmar"
    falso.falhar = falhou = list(ler())[1]
    assert cli.main(["enviar", str(arquivo), "--gravar"]) == 1
    demo()
    assert {k for k, c in ler().items() if c["acao"] == "criar"} == {falhou}
    falso.falhar = None
    assert cli.main(["enviar", str(arquivo), "--gravar"]) == 0 and len(falso.chamados) == 4
    demo()
    assert {c["acao"] for c in ler().values()} == {"nenhuma"}


@pytest.mark.parametrize("acao, situacao", [("encerrar", "resolvido"), ("revisar", "despriorizado")])
def test_encerrar_e_revisar_so_comentam(relatorio, falso, acao, situacao):
    passar(relatorio, falso, gravar=True)
    assert passar(com_acao(relatorio, acao, situacao), falso, gravar=True) == [("comentar", n) for n in (1, 2, 3, 4)]
    assert {c["status"] for c in falso.chamados.values()} == {1}


def test_respeita_chamado_encerrado_por_alguem(relatorio, falso):
    passar(relatorio, falso, gravar=True)
    falso.chamados[1]["status"] = 6
    assert passar(com_acao(relatorio, "atualizar", "alterado"), falso, gravar=True)[0] == ("pulado", None)
    # Se a falha foi resolvida e apareceu de novo, abre outro chamado.
    assert passar(relatorio, falso, gravar=True)[0] == ("criar", 5)


def test_um_erro_nao_impede_os_outros(relatorio, falso):
    falso.falhar = relatorio["chamados"][1]["chave"]
    assert [f for f, _ in passar(relatorio, falso, gravar=True)] == ["criar", "erro", "criar", "criar"]


def test_token_errado_para_antes_de_tudo_sem_vazar(relatorio, falso):
    with pytest.raises(ErroGlpi) as e:
        with abrir(falso, "errado"):
            pytest.fail("entrou")
    assert "401" in str(e.value) and "errado" not in str(e.value) and "segredo" not in str(e.value)


@pytest.mark.parametrize("url, ok", [("https://glpi.exemplo", True), ("http://192.168.0.9/", True), ("http://localhost", True),
                                     ("http://glpi.exemplo", False), ("http://8.8.8.8", False), ("glpi.exemplo", False)])
def test_token_nao_vai_aberto_pela_internet(url, ok):
    if ok:
        assert endereco(url).endswith("/apirest.php")
    else:
        with pytest.raises(ValueError):
            endereco(url)


def test_comando_simula_por_padrao(tmp_path, monkeypatch, capsys, falso):
    cli.main(["demo", "--saida", str(tmp_path), "--config", PADRAO])
    monkeypatch.setattr(cli, "do_ambiente", lambda: abrir(falso))
    arquivo = str(tmp_path / "chamados-demo.json")
    assert cli.main(["enviar", arquivo]) == 0 and falso.escritas == 0
    assert "Simulação" in capsys.readouterr().out
    assert cli.main(["enviar", arquivo, "--gravar"]) == 0 and len(falso.chamados) == 4


# --- Contra um GLPI de verdade. Cria chamados fictícios e NÃO os apaga: use só um GLPI de teste. ---
REAL = os.getenv("GLPI_TESTE_URL"), os.getenv("GLPI_TESTE_TOKEN")


@pytest.mark.skipif(not all(REAL), reason="sem GLPI de teste")
def test_ciclo_em_um_glpi_real(relatorio):
    for c in relatorio["chamados"]:
        nova = f"vuln-{uuid.uuid4().hex[:16]}"
        c["descricao"], c["chave"] = c["descricao"].replace(c["chave"], nova), nova

    def etapa(r, **kw):
        with Glpi(*REAL) as g:
            return [(feito, numero) for _, feito, numero, _ in enviar(r, MODELO, g, **kw)]

    assert etapa(relatorio) == [("criar", None)] * 4
    criados = [n for _, n in etapa(relatorio, gravar=True)]
    assert all(criados) and etapa(relatorio, gravar=True) == [("ja_existe", n) for n in criados]
    mudou = com_acao(relatorio, "atualizar", "alterado")
    mudou["chamados"][0]["prioridade"], mudou["chamados"][0]["titulo"] = "P2", "[P2] Título novo"
    assert etapa(mudou, gravar=True) == [("atualizar", n) for n in criados]
    assert etapa(mudou, gravar=True) == [("ja_feito", n) for n in criados]
    with Glpi(*REAL) as g:
        t = g._pedir("GET", f"/Ticket/{criados[0]}")
        assert (t["name"], t["urgency"], t["status"]) == ("[P2] Título novo", 3, 1)
        g.atualizar(criados[0], {"status": 6})
    fim = etapa(com_acao(relatorio, "encerrar", "resolvido"), gravar=True)
    assert fim == [("pulado", None)] + [("comentar", n) for n in criados[1:]]
    assert [f for f, _ in etapa(relatorio, gravar=True)] == ["criar", "atualizar", "atualizar", "atualizar"]
    assert {f for f, _ in etapa(relatorio, gravar=True)} == {"ja_existe"}
