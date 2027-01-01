import argparse
import json
import os
import sys
from datetime import datetime
from importlib.resources import files
from pathlib import Path

import yaml

from .enviar import ErroGlpi, do_ambiente, enviar
from .exportar import carregar_modelo, exportar
from .enrich import Cache, Resultado, epss, kev, novo_http, opencti, ssvc
from .graph import ErroGraph, Graph, credencial_do_ambiente
from .openvas import ler as ler_openvas
from .trivy import ler as ler_trivy
from .pipeline import executar


def carregar_config(caminho):
    def juntar(base, novo):
        for k, v in (novo or {}).items():
            base[k] = juntar(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
        return base

    cfg = yaml.safe_load(files("triagem").joinpath("config.yaml").read_text(encoding="utf-8"))
    if Path(caminho).exists():
        juntar(cfg, yaml.safe_load(Path(caminho).read_text(encoding="utf-8")))
    return cfg


def ler_anteriores(caminho):
    if not caminho.exists():
        return []
    try:
        return json.loads(caminho.read_text(encoding="utf-8"))["chamados"]
    except (ValueError, KeyError) as e:
        # Seguir sem o histórico duplicaria todos os chamados.
        raise SystemExit(f"O arquivo anterior {caminho} está ilegível. Mova-o antes de rodar de novo.") from e


def gravar(caminho, dados):
    caminho.parent.mkdir(parents=True, exist_ok=True)
    temporario = caminho.with_suffix(".tmp")
    temporario.write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporario, caminho)


def mostrar(r, caminho):
    s = r["resumo"]
    print(f"\n{s['achados']} achados viraram {s['chamados']} chamados: P0 {s['P0']}, P1 {s['P1']}, P2 {s['P2']}\n")
    for c in r["chamados"]:
        print(f"{c['prioridade']}  {c['situacao']:<14} prazo {c['prazo']}  {len(c['maquinas'])} máquina(s), "
              f"{len(c['cves'])} CVE(s)  {c['titulo'][5:]}")
        for m in c["motivos"]:
            print(f"      - {m}")
    for a in r["avisos"]:
        print(f"Aviso: {a}")
    if r["avaliacao_pendente"]:
        print(f"Aviso: {len(r['avaliacao_pendente'])} CVE(s) sem dados suficientes para avaliar.")
    print(f"\nArquivo: {caminho}")


def comando_demo(args):
    dados = json.loads(files("triagem").joinpath("demo", "dados.json").read_text(encoding="utf-8"))
    caminho = Path(args.saida) / "chamados-demo.json"

    def buscar(fonte, cves):
        if fonte not in dados["fontes"]:
            return Resultado(situacao="desligada")
        return Resultado({c: dados["fontes"][fonte][c] for c in cves if c in dados["fontes"][fonte]})

    r = executar(dados["linhas"], [], dados["ativos"], [], buscar, carregar_config(args.config),
                 ler_anteriores(caminho), datetime.now().astimezone())
    gravar(caminho, r)
    print("Demonstração com dados fictícios.")
    mostrar(r, caminho)


def comando_run(args):
    cfg = carregar_config(args.config)
    caminho = Path(args.saida) / "chamados.json"
    anteriores = ler_anteriores(caminho)
    graph = Graph(credencial_do_ambiente())
    linhas, avisos = graph.vulnerabilidades(cfg["coleta"]["lotes"])
    ativos, avisos_ativos = graph.ativos(cfg["coleta"]["relacoes"], cfg["coleta"]["criticidade_maxima"])
    r = executar(linhas, avisos, ativos, avisos_ativos, buscador(cfg), cfg, anteriores, datetime.now().astimezone())
    gravar(caminho, r)
    mostrar(r, caminho)


def comando_arquivo(args):
    """OpenVAS e Trivy: a coleta já foi feita e está em disco."""
    origem = args.comando
    if not args.arquivo:
        raise ValueError(f"Informe o relatório: triagem {origem} caminho")
    cfg = carregar_config(args.config)
    caminho = Path(args.saida) / f"chamados-{origem}.json"
    linhas, avisos, ativos, notas, varridas = LEITORES[origem](args.arquivo, cfg[origem])
    r = executar(linhas, avisos, ativos, notas, buscador(cfg), cfg, ler_anteriores(caminho),
                 datetime.now().astimezone(), origem=origem, varridas=varridas)
    gravar(caminho, r)
    mostrar(r, caminho)


LEITORES = {"openvas": ler_openvas, "trivy": ler_trivy}


def buscador(cfg):
    http, cache = novo_http(), Cache(".cache", cfg["fontes"]["cache_horas"])
    conectores = {"kev": kev.buscar, "epss": epss.buscar, "opencti": opencti.buscar,
                  "ssvc": lambda c, h, k: ssvc.buscar(c, h, k, cfg["fontes"]["ssvc_limite"])}

    def buscar(fonte, cves):
        return conectores[fonte](cves, http, cache) if cfg["fontes"][fonte] else Resultado(situacao="desligada")

    return buscar


def comando_exportar(args):
    if not args.arquivo or not args.modelo:
        raise ValueError("Use: triagem exportar saida/chamados.json --modelo glpi")
    origem = Path(args.arquivo)
    relatorio = json.loads(origem.read_text(encoding="utf-8"))
    if errados := [v for v in args.var if "=" not in v]:
        raise ValueError(f"Escreva as variáveis como nome=valor: {', '.join(errados)}")
    itens, parados = exportar(relatorio, carregar_modelo(args.modelo), dict(v.split("=", 1) for v in args.var), args.todos)
    caminho = Path(args.saida) / f"{origem.stem}-{Path(args.modelo).stem}.json"
    gravar(caminho, itens)
    print(f"{len(itens)} chamado(s) prontos para {Path(args.modelo).stem}. Nada foi enviado.")
    if parados:
        print(f"{parados} sem mudança ficaram de fora. Na primeira carga, use --todos.")
    print(f"Arquivo: {caminho}")


def comando_enviar(args):
    if not args.arquivo:
        raise ValueError("Use: triagem enviar saida/chamados.json")
    relatorio = json.loads(Path(args.arquivo).read_text(encoding="utf-8"))
    titulos = {c["chave"]: c["titulo"] for c in relatorio["chamados"]}
    with do_ambiente() as glpi:
        resultado = enviar(relatorio, carregar_modelo(args.modelo or "glpi"), glpi, args.gravar, args.todos)
    for chave, feito, numero, detalhe in resultado:
        print(f"{feito:<10} {'#' + str(numero) if numero else '-':<7} {titulos[chave]}" + (f" ({detalhe})" if detalhe else ""))
    if not resultado:
        print("Nada a enviar. Na primeira carga, use --todos.")
    print("Gravado no GLPI." if args.gravar else "Simulação: nada foi gravado. Para gravar, use --gravar.")
    return 1 if any(r[1] == "erro" for r in resultado) else 0


def comando_check(args):
    """Testa acesso, licença e nomes dos campos. Não grava nada."""
    graph, falhou = Graph(credencial_do_ambiente(), tentativas=2), False
    testes = {
        "Vulnerabilidades": "DeviceTvmSoftwareVulnerabilities | summarize Linhas=count(), Maquinas=dcount(DeviceId)",
        "Base de CVEs": "DeviceTvmSoftwareVulnerabilitiesKB | summarize Linhas=count()",
        "Grafo de exposição": "ExposureGraphNodes | summarize Linhas=count()",
        "Propriedades das máquinas": 'ExposureGraphNodes | where set_has_element(Categories, "device") | take 200 '
                                     "| mv-expand p = bag_keys(NodeProperties.rawData) | distinct tostring(p)",
        "Relações do grafo": "ExposureGraphEdges | summarize Linhas=count() by EdgeLabel | top 30 by Linhas",
    }
    for nome, consulta in testes.items():
        try:
            linhas = graph.consultar(consulta)
            print(f"[ok]    {nome}: {json.dumps(linhas, ensure_ascii=False)[:1500]}")
        except ErroGraph as e:
            falhou = True
            print(f"[falha] {nome}: {e}")
    return 1 if falhou else 0


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="triagem", description=__import__("triagem.pipeline", fromlist=["x"]).__doc__)
    p.add_argument("comando", choices=["demo", "check", "run", *LEITORES, "exportar", "enviar"])
    p.add_argument("arquivo", nargs="?", help="relatório XML do openvas, pasta do trivy ou JSON a exportar ou enviar")
    p.add_argument("--config", default="config.yaml")
    p.add_argument("--saida", default="saida")
    p.add_argument("--modelo", help="exportar: glpi, jira, servicenow ou um arquivo .yaml seu")
    p.add_argument("--var", action="append", default=[], help="exportar: variável do modelo, como projeto=SEC")
    p.add_argument("--todos", action="store_true", help="exportar e enviar: inclui os chamados sem mudança")
    p.add_argument("--gravar", action="store_true", help="enviar: grava no GLPI; sem isto, só simula")
    args = p.parse_args(argv)
    try:
        return {"demo": comando_demo, "check": comando_check, "run": comando_run, "exportar": comando_exportar,
                "enviar": comando_enviar,
                **dict.fromkeys(LEITORES, comando_arquivo)}[args.comando](args) or 0
    except (ErroGraph, ErroGlpi, ValueError, OSError) as e:
        print(f"Erro: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
