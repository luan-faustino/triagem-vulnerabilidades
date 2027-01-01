"""Traduz o JSON genérico para o corpo que a API de cada ferramenta espera. Só gera arquivo, não envia nada."""
import html
import re
from importlib.resources import files
from pathlib import Path

import yaml

from .tickets import impressao

CAMPO = re.compile(r"\{(\w+)\}")


def _adf(texto):
    """Formato de documento que a API v3 do Jira exige na descrição."""
    paragrafos = [{"type": "paragraph", "content": [{"type": "text", "text": l}]} for l in texto.split("\n") if l]
    return {"type": "doc", "version": 1, "content": paragrafos}


FORMATOS = {"texto": str, "html": lambda t: html.escape(t, quote=False).replace("\n", "<br>"), "adf": _adf}


def carregar_modelo(nome):
    """Aceita o nome de um modelo pronto (glpi, jira, servicenow) ou o caminho de um arquivo seu."""
    return validar_modelo(_ler_modelo(nome), nome)


def validar_modelo(m, nome):
    """Aponta o que falta no modelo, em vez de quebrar no meio da exportação."""
    if not isinstance(m, dict):
        raise ValueError(f"Modelo {nome}: o arquivo está vazio ou não é uma lista de campos.")
    erros = [f"falta '{c}'" for c in ("criar", "buscar", "prioridades", "campos") if not m.get(c)]
    erros += [f"'{c}' precisa ter itens no formato nome: valor" for c in ("prioridades", "campos", "limites", "variaveis")
              if m.get(c) and not isinstance(m[c], dict)]
    if not erros:
        erros += [f"falta '{p}' em 'prioridades', com pelo menos um campo" for p in ("P0", "P1", "P2")
                  if not isinstance(m["prioridades"].get(p), dict)]
        erros += [f"'limites' cita '{c}', que não está em 'campos'" for c in m.get("limites") or {} if c not in m["campos"]]
    if m.get("descricao", "texto") not in FORMATOS:
        erros.append(f"'descricao' precisa ser {', '.join(FORMATOS)}")
    if erros:
        raise ValueError(f"Modelo {nome}: {'; '.join(erros)}.")
    return m


def _ler_modelo(nome):
    pronto = files("triagem").joinpath("modelos", f"{nome}.yaml")
    if re.fullmatch(r"\w+", nome) and pronto.is_file():
        return yaml.safe_load(pronto.read_text(encoding="utf-8"))
    if not Path(nome).is_file():
        raise ValueError(f"Modelo não encontrado: {nome}. Use glpi, jira, servicenow ou o caminho de um arquivo .yaml.")
    return yaml.safe_load(Path(nome).read_text(encoding="utf-8"))


def _preencher(valor, dados):
    if isinstance(valor, dict):
        return {k: _preencher(v, dados) for k, v in valor.items()}
    if isinstance(valor, list):
        # Uma lista dentro de outra é emendada: [{chave}, {etiquetas}] vira uma lista só.
        saida = []
        for v in (_preencher(v, dados) for v in valor):
            saida += v if isinstance(v, list) else [v]
        return saida
    if not isinstance(valor, str):
        return valor
    for nome in CAMPO.findall(valor):
        if dados.get(nome) is None:
            raise ValueError(f"O modelo usa {{{nome}}}, que não existe ou não foi preenchido. "
                             f"Se for uma variável sua, informe com --var {nome}=valor.")
    if inteiro := CAMPO.fullmatch(valor):
        return dados[inteiro[1]]
    return CAMPO.sub(lambda m: str(dados[m[1]]), valor)


def exportar(relatorio, modelo, variaveis, todos=False):
    """Devolve (itens, quantos ficaram de fora por não terem mudado)."""
    if not isinstance(relatorio, dict) or "chamados" not in relatorio:
        raise ValueError("Este arquivo não é um resultado da triagem. Use o JSON que ela grava na pasta saida.")
    if relatorio.get("formato") != "2.0":
        raise ValueError("Este arquivo está em um formato antigo. Rode a triagem de novo antes de exportar.")
    variaveis = {**(modelo.get("variaveis") or {}), **variaveis}
    itens, parados = [], 0
    for c in relatorio["chamados"]:
        acao = "criar" if todos and c["situacao"] == "sem_mudanca" and c["acao"] == "nenhuma" else c["acao"]
        if acao == "nenhuma":
            parados += c["situacao"] == "sem_mudanca"
            continue
        dados = {**variaveis, **{k: v for k, v in c.items() if isinstance(v, (str, list))},
                 "descricao": FORMATOS[modelo.get("descricao", "texto")](c["descricao"]),
                 **modelo["prioridades"][c["prioridade"]]}
        item = {"chave": c["chave"], "acao": acao, "estado": impressao(c)[:12], "buscar_antes": _preencher(modelo["buscar"], dados)}
        if acao in ("criar", "atualizar"):
            corpo = _preencher(modelo["campos"], dados)
            for campo, limite in (modelo.get("limites") or {}).items():
                corpo[campo] = corpo[campo][:limite]
            item |= {"enviar": modelo["criar"], "corpo": {modelo["envelope"]: corpo} if modelo.get("envelope") else corpo}
        else:
            # Encerrar depende do fluxo de cada empresa (motivos, aprovações); vai só o comentário.
            item["comentario"] = ("A falha não aparece mais na varredura completa." if acao == "encerrar" else
                                  "A falha ainda existe, mas saiu das regras de prioridade. Decidir se o chamado continua.")
        itens.append(item)
    return itens, parados
