"""Consultas de hunting no Microsoft Graph. Somente leitura."""
import os
import time
from importlib.resources import files

import httpx

URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
LIMITE_LINHAS = 100_000
MAX_LOTES = 1024


class ErroGraph(Exception):
    pass


def kql(nome, **valores):
    texto = files("triagem").joinpath("queries", f"{nome}.kql").read_text(encoding="utf-8")
    for chave, valor in valores.items():
        texto = texto.replace("{{" + chave + "}}", str(valor))
    return texto


def credencial_do_ambiente():
    from azure.identity import CertificateCredential, ClientSecretCredential

    tenant, cliente = os.getenv("AZURE_TENANT_ID"), os.getenv("AZURE_CLIENT_ID")
    if not (tenant and cliente):
        raise ErroGraph("Defina AZURE_TENANT_ID e AZURE_CLIENT_ID.")
    if certificado := os.getenv("AZURE_CLIENT_CERTIFICATE_PATH"):
        return CertificateCredential(tenant, cliente, certificado,
                                     password=os.getenv("AZURE_CLIENT_CERTIFICATE_PASSWORD"))
    if segredo := os.getenv("AZURE_CLIENT_SECRET"):
        return ClientSecretCredential(tenant, cliente, segredo)
    raise ErroGraph("Defina AZURE_CLIENT_CERTIFICATE_PATH (recomendado) ou AZURE_CLIENT_SECRET.")


class Graph:
    def __init__(self, credencial, http=None, esperar=time.sleep, tentativas=5):
        self.credencial, self.esperar, self.tentativas = credencial, esperar, tentativas
        self.http = http or httpx.Client(timeout=200)

    def consultar(self, consulta):
        for tentativa in range(self.tentativas):
            token = self.credencial.get_token("https://graph.microsoft.com/.default").token
            try:
                r = self.http.post(URL, json={"Query": consulta}, headers={"Authorization": f"Bearer {token}"})
            except httpx.HTTPError as e:
                raise ErroGraph(f"Falha de conexão com o Graph: {type(e).__name__}") from e
            if r.status_code == 429 or r.status_code >= 500:
                if tentativa < self.tentativas - 1:
                    cabecalho = r.headers.get("Retry-After", "")
                    self.esperar(int(cabecalho) if cabecalho.isdigit() else min(30 * 2**tentativa, 300))
                continue
            if r.status_code != 200:
                try:
                    detalhe = r.json()["error"]["message"]
                except (ValueError, KeyError, TypeError):
                    detalhe = "sem detalhes"
                raise ErroGraph(f"Graph respondeu {r.status_code}: {detalhe[:400]}")
            return r.json().get("results", [])
        raise ErroGraph(f"Graph indisponível após {self.tentativas} tentativas.")

    def vulnerabilidades(self, lotes=4):
        """Devolve (linhas, avisos). Qualquer aviso significa coleta incompleta."""
        linhas, avisos = [], []
        fila = [(i, lotes) for i in range(lotes)]
        while fila:
            lote, total = fila.pop()
            parte = self.consultar(kql("vulnerabilidades", LOTE=lote, TOTAL=total))
            if len(parte) >= LIMITE_LINHAS:
                if total * 2 <= MAX_LOTES:
                    # hash % (2n) divide exatamente o lote b em b e b+n
                    fila += [(lote, total * 2), (lote + total, total * 2)]
                    continue
                avisos.append(f"Lote {lote}/{total} atingiu o limite de {LIMITE_LINHAS} linhas.")
            linhas += parte
        return linhas, avisos

    def ativos(self, relacoes, criticidade):
        """Exposição e caminhos por DeviceId. Um sinal sem dados fica None, nunca False."""
        sinais, avisos = {"exposto": None, "caminhos": None}, []
        try:
            sinais["exposto"] = {l["DeviceId"]: bool(l["Exposto"]) for l in self.consultar(kql("exposicao"))}
        except ErroGraph as e:
            avisos.append(f"Exposição indisponível: {e}")
        try:
            lista = ", ".join('"' + r.replace("\\", "\\\\").replace('"', '\\"') + '"' for r in relacoes)
            consulta = kql("caminhos", RELACOES=lista, CRITICIDADE=int(criticidade))
            sinais["caminhos"] = {l["DeviceId"]: l["Alvos"] for l in self.consultar(consulta)}
        except ErroGraph as e:
            avisos.append(f"Caminhos indisponíveis: {e}")
        return sinais, avisos
