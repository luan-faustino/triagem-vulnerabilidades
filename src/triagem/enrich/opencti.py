"""Contexto do OpenCTI. Somente leitura. Usa OPENCTI_URL e OPENCTI_TOKEN."""
import os

from . import ERROS, Resultado

CONSULTA = """
query Vulnerabilidades($filtros: FilterGroup, $n: Int) {
  vulnerabilities(filters: $filtros, first: $n) {
    edges { node {
      name x_opencti_score
      # A API aceita um tipo de relação por vez.
      targets: stixCoreRelationships(relationship_type: "targets", first: 100) { ...Origem }
      exploits: stixCoreRelationships(relationship_type: "exploits", first: 100) { ...Origem }
    } }
  }
}
fragment Origem on StixCoreRelationshipConnection {
  edges { node { from {
    ... on IntrusionSet { entity_type name }
    ... on Campaign { entity_type name }
    ... on Malware { entity_type name }
  } } }
}"""


def buscar(cves, http, cache=None):
    url, token = os.getenv("OPENCTI_URL"), os.getenv("OPENCTI_TOKEN")
    if not (url and token):
        return Resultado(situacao="indisponivel", aviso="OpenCTI ligado, mas faltam OPENCTI_URL e OPENCTI_TOKEN.")
    dados = {}
    try:
        for i in range(0, len(cves), 50):
            lote = cves[i:i + 50]
            filtros = {"mode": "and", "filterGroups": [],
                       "filters": [{"key": "name", "values": lote, "operator": "eq", "mode": "or"}]}
            r = http.post(url.rstrip("/") + "/graphql", headers={"Authorization": f"Bearer {token}"},
                          json={"query": CONSULTA, "variables": {"filtros": filtros, "n": len(lote)}})
            r.raise_for_status()
            corpo = r.json()
            if corpo.get("errors"):
                raise ValueError("erro do GraphQL")
            for borda in corpo["data"]["vulnerabilities"]["edges"]:
                no = borda["node"]
                origens = [b["node"].get("from") or {} for tipo in ("targets", "exploits") for b in no[tipo]["edges"]]
                dados[no["name"]] = {
                    "pontuacao": no.get("x_opencti_score"),
                    "relacionados": sorted({f"{o['entity_type']}: {o['name']}" for o in origens if o.get("name")})}
    except ERROS as e:
        aviso = f"OpenCTI falhou ({type(e).__name__})."
        return Resultado(dados, "parcial", aviso) if dados else Resultado(situacao="indisponivel", aviso=aviso)
    return Resultado(dados)
