"""Leva os chamados para o GLPI pela API. Sem gravar=True, só consulta e mostra o que faria."""
import hashlib
import html
import ipaddress
import os
import re
from urllib.parse import urlsplit

import httpx

from .exportar import exportar

SOLUCIONADO = 5   # no GLPI, 5 = solucionado e 6 = fechado
REGISTRO = re.compile(r"Registro: ([0-9a-f]{12})")
CONTEUDO, NUMERO, STATUS = "21", "2", "12"   # campos da busca de chamados


class ErroGlpi(Exception):
    pass


def endereco(url):
    """Aceita http só em rede local, porque o token iria aberto pela internet."""
    partes = urlsplit(url)
    try:
        local = ipaddress.ip_address(partes.hostname or "").is_private
    except ValueError:
        local = partes.hostname == "localhost"
    if partes.scheme != "https" and not (partes.scheme == "http" and local):
        raise ValueError("GLPI_URL precisa começar com https. Aceito http só com IP de rede local ou localhost.")
    url = url.rstrip("/")
    return url if url.endswith("apirest.php") else url + "/apirest.php"


def _registro(marca):
    return f"<br><br>Registro: {marca}"


class Glpi:
    def __init__(self, url, token, app_token=None, http=None):
        self.base, self.token = endereco(url), token
        self.http = http or httpx.Client(timeout=30)
        self.cabecalhos = {"App-Token": app_token} if app_token else {}

    def __enter__(self):
        r = self._pedir("GET", "/initSession", headers={"Authorization": f"user_token {self.token}"})
        self.cabecalhos["Session-Token"] = r["session_token"]
        return self

    def __exit__(self, *_):
        try:
            self._pedir("GET", "/killSession")
        except ErroGlpi:
            pass

    def _pedir(self, metodo, caminho, headers=None, **kw):
        # Sem repetir em caso de erro: repetir um envio que o GLPI já gravou duplicaria o chamado.
        try:
            r = self.http.request(metodo, self.base + caminho, headers={**self.cabecalhos, **(headers or {})}, **kw)
            dados = r.json() if r.content else None
        except (httpx.HTTPError, ValueError) as e:
            raise ErroGlpi(f"{metodo} {caminho.split('?')[0]}: {type(e).__name__}") from e
        if r.status_code not in (200, 201, 206):
            codigo = dados[0] if isinstance(dados, list) and dados else ""
            raise ErroGlpi(f"{metodo} {caminho.split('?')[0]}: HTTP {r.status_code} {codigo}".strip())
        return dados

    def procurar(self, chave):
        """Devolve (número do chamado aberto ou None, quantos já encerrados)."""
        r = self._pedir("GET", "/search/Ticket", params={
            "criteria[0][field]": CONTEUDO, "criteria[0][searchtype]": "contains", "criteria[0][value]": chave,
            "forcedisplay[0]": NUMERO, "forcedisplay[1]": STATUS, "range": "0-49"})
        achados = r.get("data", [])
        abertos = sorted(int(c[NUMERO]) for c in achados if int(c[STATUS]) < SOLUCIONADO)
        if len(abertos) > 1:
            raise ErroGlpi(f"há mais de um chamado aberto com a mesma chave: {abertos}")
        return (abertos[0] if abertos else None), len(achados) - len(abertos)

    def criar(self, campos):
        return self._pedir("POST", "/Ticket/", json={"input": campos})["id"]

    def atualizar(self, numero, campos):
        self._pedir("PUT", f"/Ticket/{numero}", json={"input": {**campos, "id": numero}})

    def ultimo_registro(self, numero):
        """Marca da última informação que a triagem deixou no chamado, ou None."""
        feitos = self._pedir("GET", f"/Ticket/{numero}/ITILFollowup", params={"range": "0-499"}) or []
        textos = [f.get("content") for f in sorted(feitos, key=lambda f: int(f["id"]), reverse=True)]
        for texto in textos:
            if achou := REGISTRO.findall(texto or ""):
                return achou[-1]
        achou = REGISTRO.findall(self._pedir("GET", f"/Ticket/{numero}").get("content") or "")
        return achou[-1] if achou else None

    def comentar(self, numero, texto, marca):
        self._pedir("POST", "/ITILFollowup/", json={"input": {
            "itemtype": "Ticket", "items_id": numero, "content": f"{texto}{_registro(marca)}"}})


def do_ambiente():
    url, token = os.getenv("GLPI_URL"), os.getenv("GLPI_USER_TOKEN")
    if not (url and token):
        raise ValueError("Defina GLPI_URL e GLPI_USER_TOKEN antes de enviar.")
    return Glpi(url, token, os.getenv("GLPI_APP_TOKEN"))


def enviar(relatorio, modelo, glpi, gravar=False, todos=False):
    """Devolve uma lista de (chave, resultado, número do chamado, detalhe). Um erro não impede os demais."""
    itens, _ = exportar(relatorio, modelo, {}, todos)
    saida = []
    for item in itens:
        try:
            saida.append((item["chave"], *_tratar(item, glpi, gravar)))
        except ErroGlpi as e:
            saida.append((item["chave"], "erro", None, str(e)))
    return saida


def _tratar(item, glpi, gravar):
    acao, (numero, encerrados) = item["acao"], glpi.procurar(item["chave"])
    muda = acao in ("criar", "atualizar")
    marca = hashlib.sha256(f"{item['chave']}{item['estado'] if muda else acao}".encode()).hexdigest()[:12]
    if acao == "criar" and not numero:
        campos = dict(item["corpo"]["input"])
        campos["content"] += _registro(marca)
        detalhe = "a falha voltou; já houve chamado encerrado" if encerrados else ""
        return "criar", glpi.criar(campos) if gravar else None, detalhe
    if not numero:
        # Alguém encerrou ou apagou. Reabrir passaria por cima dessa decisão.
        return "pulado", None, "o chamado foi encerrado no GLPI" if encerrados else "não há chamado no GLPI"
    if glpi.ultimo_registro(numero) == marca:
        return ("ja_existe" if acao == "criar" else "ja_feito"), numero, "o chamado já está com esta informação"
    if muda:
        campos = dict(item["corpo"]["input"])
        # A descrição original pode ter sido editada por alguém; a nova vai como comentário.
        texto = "A triagem mudou. Situação atual:<br><br>" + campos.pop("content")
        if gravar:
            glpi.atualizar(numero, campos)
    else:
        texto = html.escape(item["comentario"], quote=False)
    if gravar:
        glpi.comentar(numero, texto, marca)
    return ("atualizar" if muda else "comentar"), numero, item.get("comentario", "")
