"""Conectores. Cada um recebe uma lista de CVEs e devolve um Resultado."""
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx


@dataclass
class Resultado:
    dados: dict = field(default_factory=dict)
    situacao: str = "ok"   # ok, parcial, cache_antigo, indisponivel, desligada
    aviso: str | None = None

    @property
    def utilizavel(self):
        return self.situacao in ("ok", "parcial", "cache_antigo")


class Cache:
    def __init__(self, pasta, horas):
        self.pasta, self.segundos = Path(pasta), horas * 3600

    def ler(self, nome, vencido=False):
        try:
            item = json.loads((self.pasta / f"{nome}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return item["dados"] if vencido or time.time() - item["em"] < self.segundos else None

    def gravar(self, nome, dados):
        self.pasta.mkdir(parents=True, exist_ok=True)
        (self.pasta / f"{nome}.json").write_text(json.dumps({"em": time.time(), "dados": dados}), encoding="utf-8")


def novo_http():
    return httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "triagem-vulnerabilidades"})


ERROS = (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError)
