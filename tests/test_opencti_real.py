"""Testa o conector em um OpenCTI de verdade. GRAVA dados fictícios nele e apaga no fim: use um de teste.

Fica desligado sem OPENCTI_TESTE_URL e OPENCTI_TESTE_TOKEN. Os nomes são diferentes dos usados pela
triagem (OPENCTI_URL e OPENCTI_TOKEN) para nunca gravar por engano no seu OpenCTI de trabalho.
"""
import os
import uuid

import httpx
import pytest

from triagem.enrich import opencti

URL, TOKEN = os.getenv("OPENCTI_TESTE_URL"), os.getenv("OPENCTI_TESTE_TOKEN")
pytestmark = pytest.mark.skipif(not (URL and TOKEN), reason="sem OpenCTI de teste")


@pytest.fixture(scope="module")
def http():
    with httpx.Client(timeout=60) as c:
        yield c


@pytest.fixture(autouse=True)
def ambiente(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", URL or "")
    monkeypatch.setenv("OPENCTI_TOKEN", TOKEN or "")


def graphql(http, consulta, variaveis):
    r = http.post(f"{URL}/graphql", headers={"Authorization": f"Bearer {TOKEN}"},
                  json={"query": consulta, "variables": variaveis}).json()
    assert not r.get("errors"), [e["message"] for e in r["errors"]]
    return r["data"]["r"]


def gravar(http, tipo, entrada, operacao):
    return graphql(http, f"mutation M($i: {tipo}!) {{ r: {operacao}(input: $i) {{ id }} }}", {"i": entrada})["id"]


@pytest.fixture(scope="module")
def dados(http):
    m = uuid.uuid4().hex[:6]
    cve, sozinho = f"CVE-2099-{int(m, 16)}", f"CVE-2099-{int(m, 16) + 1}"
    criados = []

    def criar(tipo, operacao, **entrada):
        criados.append(gravar(http, tipo, entrada, operacao))
        return criados[-1]

    try:
        alvo = criar("VulnerabilityAddInput", "vulnerabilityAdd", name=cve, x_opencti_score=80)
        criar("VulnerabilityAddInput", "vulnerabilityAdd", name=sozinho)
        for tipo, operacao, nome, relacao in (("IntrusionSetAddInput", "intrusionSetAdd", "Grupo", "targets"),
                                              ("CampaignAddInput", "campaignAdd", "Campanha", "targets"),
                                              ("MalwareAddInput", "malwareAdd", "Malware", "exploits")):
            origem = criar(tipo, operacao, name=f"{nome} Exemplo {m}")
            gravar(http, "StixCoreRelationshipAddInput",
                   {"fromId": origem, "toId": alvo, "relationship_type": relacao}, "stixCoreRelationshipAdd")
        yield m, cve, sozinho
    finally:
        # Apaga só o que este teste criou; as relações saem junto.
        for id_ in criados:
            graphql(http, "mutation D($id: ID!) { r: stixDomainObjectEdit(id: $id) { delete } }", {"id": id_})


def test_traz_quem_explora(http, dados):
    m, cve, sozinho = dados
    r = opencti.buscar([cve, sozinho, "CVE-2099-0"], http)
    assert r.situacao == "ok"
    assert r.dados[cve] == {"pontuacao": 80, "relacionados": [
        f"Campaign: Campanha Exemplo {m}", f"Intrusion-Set: Grupo Exemplo {m}", f"Malware: Malware Exemplo {m}"]}
    assert r.dados[sozinho]["relacionados"] == [] and "CVE-2099-0" not in r.dados


def test_token_errado_nao_vira_risco_baixo(http, dados, monkeypatch):
    monkeypatch.setenv("OPENCTI_TOKEN", str(uuid.uuid4()))
    r = opencti.buscar([dados[1]], http)
    assert r.situacao == "indisponivel" and r.dados == {}
