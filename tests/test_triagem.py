import json
import time
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace

import httpx
import jsonschema
import pytest

from triagem import cli, graph as g, openvas, tickets, trivy
from triagem.enrich import Cache, Resultado, epss, kev, opencti, ssvc
from triagem.exportar import carregar_modelo, exportar
from triagem.pipeline import executar
from triagem.priority import classificar, validar_regras

PADRAO = str(Path(__file__).with_name("padrao.yaml"))
CFG = cli.carregar_config(PADRAO)
REGRAS = CFG["prioridades"]["regras"]
AGORA = datetime(2027, 1, 4, 9, tzinfo=timezone.utc)
SCHEMA = json.loads((Path(__file__).parents[1] / "schema/chamados.schema.json").read_text(encoding="utf-8"))
NADA = dict(kev=False, ransomware=False, epss_alto=False, exposto=False, caminho_critico=False,
            exploit_publico=False, severidade_critica=False, severidade_alta=False, severidade_relevante=True)


def linha(cve="CVE-2099-1", maquina="m1", sev="Critical", correcao="FIX-1", exploit=False, produto="app"):
    return {"DeviceId": maquina, "DeviceName": maquina.upper(), "SoftwareVendor": "x", "SoftwareName": produto,
            "SoftwareVersion": "1", "CveId": cve, "VulnerabilitySeverityLevel": sev, "CvssScore": "9.8",
            "RecommendedSecurityUpdate": correcao, "RecommendedSecurityUpdateId": correcao, "IsExploitAvailable": exploit}


def rodar(linhas, anteriores=(), avisos=(), agora=AGORA, exposto=(), ativos=None, **fontes):
    padrao = {"kev": Resultado(), "epss": Resultado({l["CveId"]: 0.01 for l in linhas}), "ssvc": Resultado(),
              "opencti": Resultado(situacao="desligada"), **fontes}
    ativos = ativos or {"exposto": {l["DeviceId"]: l["DeviceId"] in exposto for l in linhas}, "caminhos": {}}
    r = executar(linhas, list(avisos), ativos, [], lambda f, c: padrao[f], CFG, list(anteriores), agora)
    jsonschema.validate(r, SCHEMA)
    return r


@pytest.mark.parametrize("sinais, esperado", [
    (dict(kev=True, exposto=True), "P0"),
    (dict(kev=True, caminho_critico=True), "P0"),
    (dict(kev=True, ransomware=True), "P0"),
    (dict(kev=True, epss_alto=True), "P0"),
    (dict(kev=True), "P1"),
    (dict(epss_alto=True), "P1"),
    (dict(epss_alto=True, severidade_relevante=False), None),
    (dict(kev=True, epss_alto=True, severidade_relevante=False), "P0"),
    (dict(exploit_publico=True, exposto=True), "P1"),
    (dict(exploit_publico=True), None),
    (dict(exposto=True), None),
    (dict(severidade_critica=True), "P2"),
    ({}, None),
])
def test_regras(sinais, esperado):
    assert classificar({**NADA, **sinais}, REGRAS)[0] == esperado


def test_sinal_desconhecido_nao_vira_falso():
    prioridade, _, faltando = classificar({**NADA, "kev": True, "exposto": None}, REGRAS)
    assert (prioridade, faltando) == ("P1", ["exposto"])
    # Se outro sinal já decide a prioridade máxima, nada ficou faltando.
    assert classificar({**NADA, "kev": True, "exposto": None, "ransomware": True}, REGRAS)[2] == []


def test_regra_invalida():
    with pytest.raises(ValueError, match="kevv"):
        validar_regras([{"prioridade": "P0", "todos": ["kevv"]}])


@pytest.mark.parametrize("nota, esperado", [(0.10, "P1"), (0.0999, "P2")])
def test_limite_do_epss(nota, esperado):
    assert rodar([linha()], epss=Resultado({"CVE-2099-1": nota}))["chamados"][0]["prioridade"] == esperado


@pytest.mark.parametrize("sev, cvss, vira", [
    ("Low", "2.1", False), ("Low", None, False), ("Low", "3.9", False), ("Medium", "4.0", True),
    ("Low", "9.8", True), ("Medium", None, True), ("", None, True)])
def test_epss_alto_sozinho_exige_gravidade_media(sev, cvss, vira):
    l = {**linha(sev=sev), "CvssScore": cvss}
    r = rodar([l], epss=Resultado({"CVE-2099-1": 0.32}))
    assert [c["prioridade"] for c in r["chamados"]] == (["P1"] if vira else [])
    assert any("gravidade baixa" in a for a in r["avisos"]) is not vira
    # No KEV, a gravidade baixa não segura.
    assert rodar([l], kev=Resultado({"CVE-2099-1": {"ransomware": False}}))["chamados"][0]["prioridade"] == "P1"


def test_kev_fora_do_ar_marca_incompleto_e_nao_descarta_em_silencio():
    r = rodar([linha(), linha("CVE-2099-2", sev="High")], kev=Resultado(situacao="indisponivel", aviso="x"))
    assert r["chamados"][0]["dados_incompletos"] and "kev" in r["chamados"][0]["sinais_indisponiveis"]
    assert r["avaliacao_pendente"] == ["CVE-2099-2"]


def test_maquina_fora_do_grafo_e_desconhecida():
    r = rodar([linha()], ativos={"exposto": {}, "caminhos": {}}, kev=Resultado({"CVE-2099-1": {"ransomware": False}}))
    assert r["chamados"][0]["prioridade"] == "P1"
    assert r["chamados"][0]["sinais_indisponiveis"] == ["exposto"]


def test_agrupa_por_correcao_com_prioridade_por_maquina():
    r = rodar([linha(maquina="m1"), linha(maquina="m2"), linha("CVE-2099-2", "m2"), linha(correcao="FIX-2")],
              exposto=["m1"], kev=Resultado({"CVE-2099-1": {"ransomware": False}}))
    c = next(c for c in r["chamados"] if len(c["maquinas"]) == 2)
    assert len(r["chamados"]) == 2 and len(c["cves"]) == 2 and c["prioridade"] == "P0"
    assert {m["id"]: m["prioridade"] for m in c["maquinas"]} == {"m1": "P0", "m2": "P1"}


def test_sem_correcao():
    c = rodar([linha(correcao="")])["chamados"][0]
    assert not c["correcao"]["disponivel"] and "mitigação" in c["titulo"] and "sem-correcao" in c["etiquetas"]


def test_execucoes_seguidas_nao_duplicam():
    um = rodar([linha()])
    depois = datetime(2027, 1, 10, tzinfo=timezone.utc)
    dois = rodar([linha()], um["chamados"], agora=depois)
    c = dois["chamados"][0]
    assert len(dois["chamados"]) == 1 and c["situacao"] == "sem_mudanca"
    assert c["prazo"] == um["chamados"][0]["prazo"] == "2027-02-03"
    tres = rodar([linha(), linha(maquina="m2")], dois["chamados"], agora=depois)
    assert tres["chamados"][0]["situacao"] == "alterado"


def test_subida_de_prioridade_reinicia_o_prazo():
    um = rodar([linha()])
    c = rodar([linha()], um["chamados"], agora=datetime(2027, 1, 10, tzinfo=timezone.utc), exposto=["m1"],
              kev=Resultado({"CVE-2099-1": {"ransomware": False}}))["chamados"][0]
    assert (c["prioridade"], c["prazo"], c["detectado_em"]) == ("P0", "2027-01-13", "2027-01-04")


def test_resolvido_so_com_coleta_completa():
    um = rodar([linha()])["chamados"]
    outra = [linha(correcao="FIX-9")]
    sit = lambda r: {c["chave"]: c["situacao"] for c in r["chamados"]}[um[0]["chave"]]
    assert sit(rodar(outra, um)) == "resolvido"
    parcial = rodar(outra, um, avisos=["lote cheio"])
    assert sit(parcial) == "nao_confirmado"
    volta = rodar([linha()], parcial["chamados"])
    assert sit(volta) == "sem_mudanca"
    # Um chamado encerrado que reaparece é novo.
    assert sit(rodar([linha()], rodar(outra, um)["chamados"])) == "novo"


def test_continua_vulneravel_mas_fora_das_regras_nao_e_resolvido():
    alta = [linha(sev="High")]
    um = rodar(alta, epss=Resultado({"CVE-2099-1": 0.5}))["chamados"]
    assert rodar(alta, um)["chamados"][0]["situacao"] == "despriorizado"
    fora = rodar(alta, um, epss=Resultado(situacao="indisponivel"))
    assert fora["chamados"][0]["situacao"] == "nao_confirmado"


# --- Graph ---
CRED = SimpleNamespace(get_token=lambda e: SimpleNamespace(token="t"))


def cliente(responder):
    return httpx.Client(transport=httpx.MockTransport(responder))


def test_429_respeita_a_espera():
    respostas, esperas = [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, json={"results": [1]})], []
    api = g.Graph(CRED, cliente(lambda r: respostas.pop(0)), esperas.append)
    assert api.consultar("x") == [1] and esperas == [7]


def test_erro_de_permissao_nao_tenta_de_novo():
    chamadas = []
    api = g.Graph(CRED, cliente(lambda r: chamadas.append(1) or httpx.Response(403, json={"error": {"message": "negado"}})))
    with pytest.raises(g.ErroGraph, match="403: negado"):
        api.consultar("x")
    assert len(chamadas) == 1


def _api_com_maquinas(quantas):
    import re

    def responder(req):
        total, lote = map(int, re.search(r"hash\(DeviceId, (\d+)\) == (\d+)", json.loads(req.content)["Query"]).groups())
        return httpx.Response(200, json={"results": [{"DeviceId": i} for i in range(quantas) if i % total == lote]})
    return g.Graph(CRED, cliente(responder))


def test_lote_cheio_se_divide_sem_perder_nem_repetir(monkeypatch):
    monkeypatch.setattr(g, "LIMITE_LINHAS", 10)
    linhas, avisos = _api_com_maquinas(100).vulnerabilidades(4)
    assert sorted(l["DeviceId"] for l in linhas) == list(range(100)) and not avisos


def test_lote_que_nao_da_para_dividir_avisa(monkeypatch):
    monkeypatch.setattr(g, "LIMITE_LINHAS", 10)
    monkeypatch.setattr(g, "MAX_LOTES", 4)
    assert _api_com_maquinas(100).vulnerabilidades(4)[1]


def test_sem_licenca_de_exposicao_os_sinais_ficam_desconhecidos():
    api = g.Graph(CRED, cliente(lambda r: httpx.Response(400, json={"error": {"message": "tabela não existe"}})))
    sinais, avisos = api.ativos(['a"b'], 1)
    assert sinais == {"exposto": None, "caminhos": None} and len(avisos) == 2


def test_consultas_sem_marcador_sobrando():
    assert "{{" not in g.kql("vulnerabilidades", LOTE=0, TOTAL=4) + g.kql("exposicao") + g.kql("caminhos", RELACOES='"a"', CRITICIDADE=1)


# --- Conectores ---
def test_epss_respeita_o_tamanho_e_nao_perde_cve(tmp_path):
    cves = [f"CVE-2099-{i:07d}" for i in range(450)]
    vistos = []

    def responder(req):
        texto = req.url.params["cve"]
        assert len(texto) <= 2000
        vistos.extend(texto.split(","))
        return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.5"} for c in texto.split(",")]})
    r = epss.buscar(cves, cliente(responder), Cache(tmp_path, 1))
    assert sorted(vistos) == cves and len(r.dados) == 450 and r.situacao == "ok"


def test_kev_usa_copia_antiga_e_avisa(tmp_path):
    corpo = {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2099-01-01", "knownRansomwareCampaignUse": "Known"}]}
    vencido = Cache(tmp_path, 0)
    assert kev.buscar(["CVE-1"], cliente(lambda r: httpx.Response(200, json=corpo)), vencido).dados["CVE-1"]["ransomware"]
    r = kev.buscar(["CVE-1"], cliente(lambda r: httpx.Response(503)), vencido)
    assert r.situacao == "cache_antigo" and r.dados and r.aviso


def test_fontes_fora_do_ar(tmp_path):
    fora, cache = cliente(lambda r: httpx.Response(500)), Cache(tmp_path, 1)
    assert [m.buscar(["CVE-1"], fora, cache).situacao for m in (kev, epss, ssvc)] == ["indisponivel"] * 3


def test_ssvc_tenta_de_novo(tmp_path):
    opcoes = [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]
    corpo = {"containers": {"adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": opcoes}}}]}]}}
    respostas = [httpx.Response(502), httpx.Response(200, json=corpo)]
    r = ssvc.buscar(["CVE-1"], cliente(lambda _: respostas.pop(0)), Cache(tmp_path, 1))
    assert r.situacao == "ok" and r.dados["CVE-1"]["exploracao"] == "active"


def test_opencti(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "https://cti.exemplo")
    monkeypatch.setenv("OPENCTI_TOKEN", "t")
    no = {"name": "CVE-1", "x_opencti_score": 80, "exploits": {"edges": []}, "targets": {"edges": [
        {"node": {"from": {"entity_type": "Intrusion-Set", "name": "Grupo Exemplo"}}}, {"node": {"from": {}}}]}}
    ok = cliente(lambda r: httpx.Response(200, json={"data": {"vulnerabilities": {"edges": [{"node": no}]}}}))
    assert opencti.buscar(["CVE-1"], ok).dados == {"CVE-1": {"pontuacao": 80, "relacionados": ["Intrusion-Set: Grupo Exemplo"]}}
    erro = cliente(lambda r: httpx.Response(200, json={"errors": [{"message": "x"}]}))
    assert opencti.buscar(["CVE-1"], erro).situacao == "indisponivel"


@pytest.fixture
def cti(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "https://cti.exemplo/")
    monkeypatch.setenv("OPENCTI_TOKEN", "segredo-de-teste")


def pagina(*nomes):
    return httpx.Response(200, json={"data": {"vulnerabilities": {"edges": [
        {"node": {"name": n, "x_opencti_score": 50, "targets": {"edges": []}, "exploits": {"edges": []}}} for n in nomes]}}})


def test_opencti_divide_em_lotes_e_envia_o_token(cti):
    pedidos = []

    def responder(r):
        pedidos.append(r)
        return pagina(*json.loads(r.content)["variables"]["filtros"]["filters"][0]["values"])

    cves = [f"CVE-2099-{n}" for n in range(120)]
    r = opencti.buscar(cves, cliente(responder))
    assert r.situacao == "ok" and sorted(r.dados) == sorted(cves)
    assert [json.loads(p.content)["variables"]["n"] for p in pedidos] == [50, 50, 20]
    assert {str(p.url) for p in pedidos} == {"https://cti.exemplo/graphql"}
    assert pedidos[0].headers["Authorization"] == "Bearer segredo-de-teste"


def test_opencti_que_cai_no_meio_sai_como_parcial(cti):
    respostas = iter([pagina("CVE-2099-0"), httpx.Response(502)])
    r = opencti.buscar([f"CVE-2099-{n}" for n in range(60)], cliente(lambda _: next(respostas)))
    assert r.situacao == "parcial" and list(r.dados) == ["CVE-2099-0"] and r.aviso


@pytest.mark.parametrize("resposta", [
    httpx.Response(401), httpx.Response(200, text="<html>login</html>"),
    httpx.Response(200, json={"errors": [{"message": "AUTH_REQUIRED"}], "data": {"vulnerabilities": None}})])
def test_opencti_sem_acesso_avisa_sem_vazar_o_token(cti, resposta):
    r = opencti.buscar(["CVE-2099-1"], cliente(lambda _: resposta))
    assert r.situacao == "indisponivel" and r.dados == {} and "segredo" not in r.aviso


def test_opencti_sem_configuracao_nem_tenta(monkeypatch):
    monkeypatch.delenv("OPENCTI_URL", raising=False)
    monkeypatch.delenv("OPENCTI_TOKEN", raising=False)
    assert "OPENCTI_TOKEN" in opencti.buscar(["CVE-2099-1"], cliente(lambda _: pytest.fail("consultou"))).aviso


def test_opencti_da_contexto_sem_mudar_a_prioridade():
    contexto = {"CVE-2099-1": {"pontuacao": 90, "relacionados": ["Intrusion-Set: Grupo Exemplo"]}}
    sem, = rodar([linha()])["chamados"]
    com, = rodar([linha()], opencti=Resultado(contexto))["chamados"]
    assert com["prioridade"] == sem["prioridade"] and com["cves"][0]["opencti"]["pontuacao"] == 90
    assert "Grupo Exemplo" in com["descricao"] and "OpenCTI" not in sem["descricao"]


# --- Linha de comando ---
def test_demo_de_ponta_a_ponta(tmp_path, capsys):
    args = ["demo", "--saida", str(tmp_path), "--config", PADRAO]
    assert cli.main(args) == 0 and cli.main(args) == 0
    r = json.loads((tmp_path / "chamados-demo.json").read_text(encoding="utf-8"))
    jsonschema.validate(r, SCHEMA)
    assert min(r["resumo"][p] for p in ("P0", "P1", "P2")) >= 1
    assert {c["situacao"] for c in r["chamados"]} == {"sem_mudanca"}


def test_historico_ilegivel_interrompe(tmp_path):
    (tmp_path / "chamados-demo.json").write_text("{", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["demo", "--saida", str(tmp_path)])


def test_demo_so_tem_dados_ficticios():
    d = json.loads(files("triagem").joinpath("demo", "dados.json").read_text(encoding="utf-8"))
    assert all("DEMO" in l["DeviceName"] and l["CveId"].startswith("CVE-2099-") for l in d["linhas"])


CFG_OV = CFG["openvas"]


def resultado_xml(ip="192.0.2.10", cves=("CVE-2099-1",), nota="9.8", qod="80", cpe="cpe:/a:exemplo:servidor_web:4.2.0",
                  tipo="VendorFix", solucao="Update to version 4.2.7 or later. More text."):
    refs = "".join(f'<ref type="cve" id="{c}"/>' for c in cves) + '<ref type="url" id="https://example.org"/>'
    detalhe = f"<detection><result><details><detail><name>product</name><value>{cpe}</value></detail></details></result></detection>"
    return (f"<result><name>Teste</name><host>{ip}<asset asset_id='a'/><hostname>demo.example</hostname></host>"
            f"<nvt oid='1.3'><name>Exemplo RCE</name><refs>{refs}</refs><solution type='{tipo}'>{solucao}</solution></nvt>"
            f"<severity>{nota}</severity><qod><value>{qod}</value></qod>{detalhe if cpe else ''}</result>")


def relatorio_xml(tmp_path, *resultados, estado="Done", hosts=("192.0.2.10",)):
    fim = "".join(f"<host><ip>{h}</ip><end>2027-01-04T09:00:00Z</end></host>" for h in hosts)
    f = tmp_path / "r.xml"
    f.write_text(f"<report id='1'><report id='1'><scan_run_status>{estado}</scan_run_status>{fim}"
                 f"<results>{''.join(resultados)}</results><errors><count>0</count></errors></report></report>")
    return f


def rodar_openvas(caminho, anteriores=(), kev=(), epss=0.01, **cfg):
    linhas, avisos, ativos, notas, varridas = openvas.ler(caminho, {**CFG_OV, **cfg})
    fontes = {"kev": Resultado({c: {"ransomware": False} for c in kev}), "ssvc": Resultado(),
              "epss": Resultado(situacao="indisponivel") if epss is None else Resultado({l["CveId"]: epss for l in linhas}),
              "opencti": Resultado(situacao="desligada")}
    r = executar(linhas, avisos, ativos, notas, lambda f, c: fontes[f], CFG, list(anteriores), AGORA, "openvas", varridas)
    jsonschema.validate(r, SCHEMA)
    return r


def test_openvas_junta_testes_do_mesmo_produto(tmp_path):
    r = rodar_openvas(relatorio_xml(tmp_path, resultado_xml(), resultado_xml(
        cves=("CVE-2099-2", "CVE-2099-3"), solucao="Update to version 4.2.9 or later.")), expostas=[], criticas=[])
    c, = r["chamados"]
    assert (c["prioridade"], c["produto"], len(c["cves"]), c["dados_incompletos"]) == ("P2", "exemplo servidor web", 3, False)
    assert "4.2.7" in c["descricao"] and "4.2.9" in c["descricao"]
    assert c["maquinas"][0]["versoes"] == ["4.2.0"]


def test_openvas_nao_esconde_o_que_ficou_de_fora(tmp_path):
    r = rodar_openvas(relatorio_xml(tmp_path, resultado_xml(cves=()), resultado_xml(qod="30"), resultado_xml(nota="0.0")))
    assert r["chamados"] == []
    assert any("sem CVE" in a for a in r["avisos"]) and any("baixa confiança" in a for a in r["avisos"])


@pytest.mark.parametrize("sinais", [dict(kev=["CVE-2099-1"]), dict(epss=0.5), dict(epss=None)])
def test_openvas_confianca_baixa_nao_esconde_falha_explorada(tmp_path, sinais):
    c, = rodar_openvas(relatorio_xml(tmp_path, resultado_xml(qod="30")), **sinais)["chamados"]
    assert "confirmar" in c["etiquetas"] and c["passos"][0].startswith("Confirmar a versão")
    assert any("baixa confiança" in m for m in c["motivos"])


def test_openvas_outro_teste_confirma_a_deteccao(tmp_path):
    c, = rodar_openvas(relatorio_xml(tmp_path, resultado_xml(qod="30"), resultado_xml(qod="99")), kev=["CVE-2099-1"])["chamados"]
    assert "confirmar" not in c["etiquetas"]


def test_openvas_avisa_quando_o_gvmd_omite_os_cves(tmp_path):
    f = relatorio_xml(tmp_path, resultado_xml(cves=()))
    f.write_text(f.read_text().replace('type="url"', 'type="dfn-cert"'))
    r = rodar_openvas(f)
    assert not r["coleta_completa"] and any("gvmd" in a for a in r["avisos"])


def test_openvas_sem_informar_exposicao_fica_incompleto(tmp_path):
    c, = rodar_openvas(relatorio_xml(tmp_path, resultado_xml()))["chamados"]
    assert c["dados_incompletos"] and "exposto" in c["sinais_indisponiveis"]


def test_openvas_so_resolve_maquina_varrida_ate_o_fim(tmp_path):
    antes = rodar_openvas(relatorio_xml(tmp_path, resultado_xml()))["chamados"]
    casos = [(dict(), "resolvido"), (dict(hosts=("192.0.2.99",)), "nao_confirmado"), (dict(estado="Stopped"), "nao_confirmado")]
    for args, esperado in casos:
        assert rodar_openvas(relatorio_xml(tmp_path, **args), antes)["chamados"][0]["situacao"] == esperado


def test_openvas_sem_produto_ou_sem_correcao(tmp_path):
    c, = rodar_openvas(relatorio_xml(tmp_path, resultado_xml(cpe="", tipo="WillNotFix")))["chamados"]
    assert c["produto"] == "Exemplo RCE" and not c["correcao"]["disponivel"]


@pytest.mark.parametrize("conteudo", ["{", "<a/>", "<!DOCTYPE x [<!ENTITY a 'b'>]><report/>"])
def test_openvas_recusa_arquivo_errado(tmp_path, conteudo, capsys):
    (tmp_path / "x.xml").write_text(conteudo)
    assert cli.main(["openvas", str(tmp_path / "x.xml"), "--saida", str(tmp_path)]) == 1


def pasta_trivy(tmp_path, vulns, containers=("web-1", "web-2"), sem_relatorio=False):
    ident = "a" * 64
    (tmp_path / "json").mkdir(exist_ok=True)
    (tmp_path / "containers.txt").write_text("".join(f"sha256:{ident} reg.example/app:1.2@sha256:b /{c}\n" for c in containers))
    alvo = tmp_path / "json" / f"{ident[:16]}.json"
    alvo.unlink(missing_ok=True)
    if not sem_relatorio:
        alvo.write_text(json.dumps({"Results": [{"Target": "os", "Vulnerabilities": vulns}, {"Target": "vazio"}]}))
    return tmp_path


def vuln(cve="CVE-2099-1", pacote="libx", corrigido="2", sev="CRITICAL"):
    return {"VulnerabilityID": cve, "PkgName": pacote, "InstalledVersion": "1", "FixedVersion": corrigido,
            "Severity": sev, "CVSS": {"nvd": {"V3Score": 9.8}}}


def rodar_trivy(pasta, anteriores=()):
    linhas, avisos, ativos, notas, varridas = trivy.ler(pasta, {"expostas": ["web-1"], "criticas": []})
    fontes = {"kev": Resultado({"CVE-2099-1": {"ransomware": False}}), "ssvc": Resultado(), "opencti": Resultado(situacao="desligada"),
              "epss": Resultado({l["CveId"]: 0.01 for l in linhas})}
    r = executar(linhas, avisos, ativos, notas, lambda f, c: fontes[f], CFG, list(anteriores), AGORA, "trivy", varridas)
    jsonschema.validate(r, SCHEMA)
    return r


def test_trivy_um_chamado_por_imagem(tmp_path):
    r = rodar_trivy(pasta_trivy(tmp_path, [vuln(), vuln(pacote="liby"), vuln("CVE-2099-2")]))
    c, = r["chamados"]
    assert (c["prioridade"], c["produto"], len(c["cves"])) == ("P0", "reg.example/app", 2)
    assert {m["nome"]: m["prioridade"] for m in c["maquinas"]} == {"web-1": "P0", "web-2": "P1"}
    assert c["cves"][0]["pacotes"] == ["libx 1, corrigido na 2", "liby 1, corrigido na 2"]


def test_trivy_ignora_kernel_e_conta_o_que_nao_tem_cve(tmp_path):
    r = rodar_trivy(pasta_trivy(tmp_path, [vuln(pacote="linux-libc-dev"), vuln("GHSA-x")]))
    assert r["chamados"] == [] and len(r["avisos"]) == 2


def test_trivy_sem_correcao_fica_separado(tmp_path):
    r = rodar_trivy(pasta_trivy(tmp_path, [vuln(), vuln("CVE-2099-2", corrigido="")]))
    assert sorted(c["correcao"]["disponivel"] for c in r["chamados"]) == [False, True]


def test_trivy_relatorio_faltando_nao_resolve_chamado(tmp_path):
    antes = rodar_trivy(pasta_trivy(tmp_path, [vuln()]))["chamados"]
    r = rodar_trivy(pasta_trivy(tmp_path, [], sem_relatorio=True), antes)
    assert not r["coleta_completa"] and r["chamados"][0]["situacao"] == "nao_confirmado"
    assert rodar_trivy(pasta_trivy(tmp_path, []), antes)["chamados"][0]["situacao"] == "resolvido"


def test_trivy_descarta_ruido_mas_avisa(tmp_path):
    v0 = {**vuln(pacote="exemplo/app"), "InstalledVersion": "v0.0.0-20250812085420-abc+dirty"}
    r = rodar_trivy(pasta_trivy(tmp_path, [v0, vuln("CVE-2099-2", corrigido="", sev="LOW")]))
    assert r["chamados"] == [] and "exemplo/app" in " ".join(r["avisos"]) and len(r["avisos"]) == 2


def test_motivos_dizem_qual_cve(tmp_path):
    c, = rodar_trivy(pasta_trivy(tmp_path, [vuln(), vuln("CVE-2099-2")]))["chamados"]
    assert any("KEV" in m and m.endswith("CVE-2099-1") for m in c["motivos"])
    assert any("exposta" in m and m.endswith("web-1") for m in c["motivos"])


def test_trivy_nunca_descarta_o_que_esta_no_kev(tmp_path):
    # CVE-2099-1 está no KEV simulado; o Debian marca como "baixa" falhas que são exploradas de verdade.
    c, = rodar_trivy(pasta_trivy(tmp_path, [vuln(corrigido="", sev="LOW")]))["chamados"]
    assert c["prioridade"] == "P0" and c["cves"][0]["kev"]


def test_ordem_dentro_da_prioridade_kev_depois_epss():
    linhas = [linha("CVE-2099-1", correcao="A"), linha("CVE-2099-2", correcao="B"), linha("CVE-2099-3", correcao="C")]
    r = rodar(linhas, epss=Resultado({"CVE-2099-1": 0.2, "CVE-2099-2": 0.9, "CVE-2099-3": 0.01}),
              kev=Resultado({"CVE-2099-3": {"ransomware": False}}))
    assert [(c["prioridade"], c["correcao"]["id"]) for c in r["chamados"]] == [("P1", "C"), ("P1", "B"), ("P1", "A")]


def test_ordem_usa_o_epss_da_falha_explorada():
    linhas = [linha("CVE-2099-1", correcao="A"), linha("CVE-2099-2", correcao="A"), linha("CVE-2099-3", correcao="B")]
    kev = {c: {"ransomware": True} for c in ("CVE-2099-1", "CVE-2099-3")}
    r = rodar(linhas, kev=Resultado(kev), epss=Resultado({"CVE-2099-1": 0.05, "CVE-2099-2": 0.99, "CVE-2099-3": 0.5}))
    assert [c["correcao"]["id"] for c in r["chamados"]] == ["B", "A"]


def relatorio_trivy(tmp_path):
    return rodar_trivy(pasta_trivy(tmp_path, [vuln(), vuln("CVE-2099-2", pacote="<b>x", corrigido="")]))


def test_chamado_diz_o_que_fazer(tmp_path):
    c = relatorio_trivy(tmp_path)["chamados"][0]
    assert c["titulo"] == "[P0] Atualizar app" and c["acao"] == "criar" and {"kev", "exposto"} <= set(c["etiquetas"])
    assert all(t in c["descricao"] for t in ("web-1", "web-2", "libx 1, corrigido na 2", "Como validar", c["chave"]))


@pytest.mark.parametrize("nome, variaveis", [("glpi", {}), ("jira", {"projeto": "SEC"}), ("servicenow", {})])
def test_modelos_prontos(tmp_path, nome, variaveis):
    itens, _ = exportar(relatorio_trivy(tmp_path), carregar_modelo(nome), variaveis)
    texto = json.dumps(itens, ensure_ascii=False)
    assert len(itens) == 2 and not CAMPO_SOLTO.search(texto) and all(i["chave"] in json.dumps(i["corpo"]) for i in itens)
    if nome == "glpi":
        assert itens[0]["corpo"]["input"]["urgency"] == 5 and "<b>x" not in texto and "&lt;b&gt;x" in texto
    if nome == "jira":
        f = itens[0]["corpo"]["fields"]
        assert f["description"]["type"] == "doc" and f["labels"][0] == itens[0]["chave"] and "kev" in f["labels"]


CAMPO_SOLTO = __import__("re").compile(r"\{\w+\}")


def test_modelo_sem_variavel_avisa(tmp_path):
    with pytest.raises(ValueError, match="--var projeto"):
        exportar(relatorio_trivy(tmp_path), carregar_modelo("jira"), {})


def test_exportar_so_o_que_mudou(tmp_path):
    um = relatorio_trivy(tmp_path)
    dois = rodar_trivy(pasta_trivy(tmp_path, [vuln(), vuln("CVE-2099-2", pacote="<b>x", corrigido="")]), um["chamados"])
    modelo = carregar_modelo("glpi")
    assert len(exportar(dois, modelo, {})[0]) == 2, "sem confirmar, continua pendente"
    dois["chamados"] = entregar(rodar_trivy(tmp_path, entregar(um)))
    assert exportar(dois, modelo, {}) == ([], 2) and len(exportar(dois, modelo, {}, todos=True)[0]) == 2
    fim, _ = exportar(rodar_trivy(pasta_trivy(tmp_path, []), um["chamados"]), modelo, {})
    assert {i["acao"] for i in fim} == {"encerrar"} and not any("corpo" in i for i in fim)


def test_historico_do_formato_antigo_continua_valendo(tmp_path):
    antes = relatorio_trivy(tmp_path)["chamados"]
    for c in antes:
        for campo in ("acao", "origens", "passos", "como_validar", "etiquetas"):
            del c[campo]
    assert {c["acao"] for c in rodar_trivy(pasta_trivy(tmp_path, []), antes)["chamados"]} == {"encerrar"}


def test_texto_do_achado_nao_e_tratado_como_modelo(tmp_path):
    r = rodar_trivy(pasta_trivy(tmp_path, [vuln(pacote="{projeto}")]))
    itens, _ = exportar(r, carregar_modelo("servicenow"), {})
    assert "{projeto}" in itens[0]["corpo"]["description"]


@pytest.mark.parametrize("ref, curto", [("opencti/platform", "opencti/platform"), ("postgres", "postgres"),
                                        ("docker.elastic.co/elasticsearch/elasticsearch", "elasticsearch"),
                                        ("ghcr.io/dono/app", "dono/app"), ("grafana/grafana", "grafana")])
def test_nome_curto_da_imagem(ref, curto):
    assert tickets._nome_imagem(ref) == curto


def test_titulo_do_openvas_mantem_a_barra(tmp_path):
    x = relatorio_xml(tmp_path, resultado_xml(cpe="").replace("Exemplo RCE", "TCP/IP Exemplo"))
    assert rodar_openvas(x)["chamados"][0]["titulo"].endswith("TCP/IP Exemplo")


def acoes(r):
    return [(c["situacao"], c["acao"]) for c in r["chamados"]]


def entregar(r):
    return [{**c, "entregue": True} for c in r["chamados"]]


def test_acao_nao_enviada_continua_pendente():
    um = rodar([linha()])
    dois = rodar([linha()], um["chamados"])
    assert acoes(dois) == [("sem_mudanca", "criar")] and "não foram confirmados" in " ".join(dois["avisos"])
    assert acoes(rodar([linha(), linha(maquina="m2")], dois["chamados"])) == [("alterado", "criar")]
    mudou = rodar([linha(), linha(maquina="m2")], entregar(dois))
    de_novo = rodar([linha(), linha(maquina="m2")], mudou["chamados"])
    assert acoes(de_novo) == [("sem_mudanca", "atualizar")]
    fim = rodar([linha(), linha(maquina="m2")], entregar(de_novo))
    assert acoes(fim) == [("sem_mudanca", "nenhuma")] and fim["avisos"] == []


def test_encerramento_nao_enviado_continua_pendente():
    resolvido = rodar([], entregar(rodar([linha()])))
    repetido = rodar([], resolvido["chamados"], avisos=["coleta parcial"])
    assert acoes(resolvido) == acoes(repetido) == [("resolvido", "encerrar")]
    assert rodar([], entregar(repetido))["chamados"] == []
    volta = rodar([linha()], repetido["chamados"])
    assert acoes(volta) == [("novo", "criar")]


def test_coleta_parcial_nao_perde_a_criacao_pendente():
    parcial = rodar([], rodar([linha()])["chamados"], avisos=["coleta parcial"])
    assert acoes(parcial) == [("nao_confirmado", "criar")]
    assert acoes(rodar([linha()], parcial["chamados"])) == [("sem_mudanca", "criar")]


def test_arquivo_sem_o_campo_entregue_conta_como_enviado():
    antigos = [{k: v for k, v in c.items() if k != "entregue"} for c in rodar([linha()])["chamados"]]
    assert acoes(rodar([linha()], antigos)) == [("sem_mudanca", "nenhuma")]


def test_confirmar(tmp_path, capsys):
    arquivo = tmp_path / "chamados-demo.json"
    cli.main(["demo", "--saida", str(tmp_path), "--config", PADRAO])
    assert cli.main(["confirmar", str(arquivo)]) == 0 and "4 chamado" in capsys.readouterr().out
    velho = json.loads(arquivo.read_text(encoding="utf-8"))
    arquivo.write_text(json.dumps({**velho, "gerado_em": "outro"}), encoding="utf-8")
    with pytest.raises(ValueError, match="mudou durante o envio"):
        cli.confirmar(arquivo, velho, set())


def test_conta_o_que_ficou_fora_das_regras():
    r = rodar([linha("CVE-2099-1", sev="High"), linha("CVE-2099-1", "m2", sev="Medium"), linha("CVE-2099-2", sev="Medium"),
               linha("CVE-2099-3")])
    assert r["resumo"]["fora_das_regras"] == {"alta": 1, "média": 1}
    assert "2 CVE(s) foram avaliados" in r["avisos"][0]


def test_regra_propria_para_severidade_alta():
    regras = [{"prioridade": "P2", "todos": ["severidade_alta", "exposto"]}]
    validar_regras(regras)
    assert classificar({**NADA, "severidade_alta": True, "exposto": True}, regras)[0] == "P2"


def test_nota_antiga_do_epss_vence_mesmo_com_cve_novo(tmp_path):
    cache, hora = Cache(tmp_path, 12), 3600
    salvo = tmp_path / "epss.json"
    salvo.write_text(json.dumps({"em": time.time() - 11 * hora, "dados": {"CVE-1": 0.01}}))
    responder = lambda r: httpx.Response(200, json={"data": [{"cve": c, "epss": "0.9"} for c in r.url.params["cve"].split(",")]})
    assert epss.buscar(["CVE-1", "CVE-2"], cliente(responder), cache).dados == {"CVE-1": 0.01, "CVE-2": 0.9}
    guardado = json.loads(salvo.read_text())
    assert time.time() - guardado["em"] > 10 * hora
    salvo.write_text(json.dumps({**guardado, "em": guardado["em"] - 2 * hora}))
    assert epss.buscar(["CVE-1"], cliente(responder), cache).dados == {"CVE-1": 0.9}


@pytest.mark.parametrize("texto, erro", [("trivy:\n", None), ("", None), ("trivi: {}", "trivi"), ("trivy: 3", "trivy"),
                                         ("- a", "nome: valor"), ("a: [", "Erro")])
def test_configuracao_errada_e_explicada(tmp_path, capsys, texto, erro):
    (tmp_path / "c.yaml").write_text(texto, encoding="utf-8")
    assert cli.main(["demo", "--saida", str(tmp_path), "--config", str(tmp_path / "c.yaml")]) == (1 if erro else 0)
    assert erro is None or erro in capsys.readouterr().err


def test_configuracao_inexistente_avisa(tmp_path, capsys):
    assert cli.main(["demo", "--saida", str(tmp_path), "--config", str(tmp_path / "x.yaml")]) == 1
    assert "não encontrado" in capsys.readouterr().err


@pytest.mark.parametrize("texto, erro", [
    ("", "vazio"), ("campos: {a: b}", "falta 'criar'"), ("campos: 3\ncriar: x\nbuscar: x\nprioridades: {P0: {}}", "'campos'"),
    ("campos: {a: b}\ncriar: x\nbuscar: x\nprioridades: {P0: {u: 1}, P1: {u: 1}}", "falta 'P2'"),
    ("campos: {a: b}\ncriar: x\nbuscar: x\nprioridades: {P0: {u: 1}, P1: {u: 1}, P2: {u: 1}}\nlimites: {z: 1}", "cita 'z'")])
def test_modelo_errado_e_explicado(tmp_path, texto, erro):
    (tmp_path / "m.yaml").write_text(texto, encoding="utf-8")
    with pytest.raises(ValueError, match=erro):
        carregar_modelo(str(tmp_path / "m.yaml"))


@pytest.mark.parametrize("comando", ["enviar", "exportar", "confirmar"])
def test_json_que_nao_e_da_triagem(tmp_path, capsys, comando):
    (tmp_path / "x.json").write_text("{}")
    assert cli.main([comando, str(tmp_path / "x.json"), "--modelo", "glpi"]) == 1
    assert "não é um resultado da triagem" in capsys.readouterr().err


def test_exemplo_do_guia_funciona(tmp_path):
    guia = (Path(__file__).parents[1] / "docs/adaptar-json.md").read_text(encoding="utf-8")
    modelo = tmp_path / "minha-ferramenta.yaml"
    modelo.write_text(guia.split("```yaml\n")[1].split("```")[0], encoding="utf-8")
    cli.main(["demo", "--saida", str(tmp_path), "--config", PADRAO])
    arquivo = str(tmp_path / "chamados-demo.json")
    assert cli.main(["exportar", arquivo, "--modelo", str(modelo), "--saida", str(tmp_path), "--var", "fila=Redes"]) == 0
    itens = json.loads((tmp_path / "chamados-demo-minha-ferramenta.json").read_text(encoding="utf-8"))
    mostrado = json.loads(guia.split("```json\n")[1].split("```")[0])
    assert len(itens) == 4 and itens[0].keys() == mostrado.keys() and itens[0]["corpo"].keys() == mostrado["corpo"].keys()
    assert itens[0]["corpo"]["fila"] == "Redes" and "vulnerabilidade" in itens[0]["corpo"]["marcadores"]


def relatorio_direto(nome="reg.example/app:1.0", tipo="container_image", vulns=None):
    return json.dumps({"ArtifactName": nome, "ArtifactType": tipo, "Results": [{"Vulnerabilities": vulns or [vuln()]}]})


@pytest.mark.parametrize("codificacao", ["utf-8", "utf-16"])
def test_trivy_le_o_arquivo_direto(tmp_path, codificacao):
    (tmp_path / "app.json").write_text(relatorio_direto(), encoding=codificacao)
    (c,) = rodar_trivy(tmp_path / "app.json")["chamados"]
    assert c["titulo"].endswith("Atualizar app") and [(m["id"], m["versoes"]) for m in c["maquinas"]] == [("reg.example/app", ["1.0"])]


def test_trivy_nova_versao_da_imagem_resolve(tmp_path):
    arquivo = tmp_path / "app.json"
    arquivo.write_text(relatorio_direto(), encoding="utf-8")
    um = rodar_trivy(arquivo)["chamados"]
    arquivo.write_text(relatorio_direto("outra:1"), encoding="utf-8")
    assert "nao_confirmado" in {c["situacao"] for c in rodar_trivy(arquivo, um)["chamados"]}
    arquivo.write_text(json.dumps({"ArtifactName": "reg.example/app:2.0", "ArtifactType": "container_image"}), encoding="utf-8")
    assert [c["situacao"] for c in rodar_trivy(arquivo, um)["chamados"]] == ["resolvido"]


def test_trivy_le_pasta_com_varios_e_avisa_do_ilegivel(tmp_path):
    (tmp_path / "a.json").write_text(relatorio_direto("a:1"), encoding="utf-8")
    (tmp_path / "b.json").write_text(relatorio_direto("b:1"), encoding="utf-8")
    (tmp_path / "c.json").write_text("{", encoding="utf-8")
    r = rodar_trivy(tmp_path)
    assert len(r["chamados"]) == 2 and not r["coleta_completa"] and "c.json" in " ".join(r["avisos"])


@pytest.mark.parametrize("conteudo, erro", [("{}", "não é um relatório do Trivy"), ("{", "Expecting"),
                                            (relatorio_direto(tipo="filesystem"), "filesystem")])
def test_trivy_arquivo_errado_e_explicado(tmp_path, capsys, conteudo, erro):
    (tmp_path / "x.json").write_text(conteudo, encoding="utf-8")
    assert cli.main(["trivy", str(tmp_path / "x.json"), "--saida", str(tmp_path), "--config", PADRAO]) == 1
    assert erro in capsys.readouterr().err


@pytest.fixture
def docker_falso(monkeypatch):
    a, b = "a" * 64, "b" * 64
    def rodar(comando, **_):
        saida = ""
        if comando[:2] == ("docker", "ps"):
            saida = "c1\nc2\nc3\n"
        elif comando[:2] == ("docker", "inspect"):
            saida = f"sha256:{a} app:1 /web-1\nsha256:{a} app:1 /web-2\nsha256:{b} sha256:{b} /solto\n"
        elif comando[-1] == b:
            return SimpleNamespace(returncode=1, stdout="", stderr="log\nFATAL sem acesso")
        else:
            Path(comando[comando.index("--output") + 1]).write_text(relatorio_direto("app:1"), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout=saida, stderr="")
    monkeypatch.setattr(trivy.subprocess, "run", rodar)
    monkeypatch.setattr(trivy.shutil, "which", lambda p: p)


def test_varre_os_containers_do_docker(tmp_path, docker_falso):
    (tmp_path / "json").mkdir()
    (tmp_path / "json" / ("b" * 16 + ".json")).write_text(relatorio_direto("velho:1"), encoding="utf-8")
    mensagens = []
    r = rodar_trivy(trivy.varrer(tmp_path, mensagens.append))
    assert [[m["nome"] for m in c["maquinas"]] for c in r["chamados"]] == [["web-1", "web-2"]]
    assert "  trivy falhou: FATAL sem acesso" in mensagens and "solto" in r["avisos"][0] and not r["coleta_completa"]


def test_varrer_sem_trivy_ou_com_uso_errado(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(trivy.shutil, "which", lambda p: None if p == "trivy" else p)
    base = ["--saida", str(tmp_path), "--config", PADRAO]
    assert cli.main(["trivy", "--docker", *base]) == 1 and "Não achei o trivy" in capsys.readouterr().err
    assert cli.main(["trivy", *base]) == 1 and "--docker" in capsys.readouterr().err
    assert cli.main(["openvas", "--docker", *base]) == 1 and "só com o trivy" in capsys.readouterr().err
