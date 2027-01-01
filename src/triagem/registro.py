"""Lista as versões publicadas de uma imagem e escolhe quais vale a pena analisar. Só consulta, sem login."""
import re
import time
from urllib.parse import urljoin, urlsplit

import httpx

VERSAO = re.compile(r"(v?)(\d+(?:\.\d+){0,3})((?:-[A-Za-z][\w.-]*)?)")
TESTE = re.compile(r"alpha|beta|rc|dev|nightly|snapshot|preview|test|canary", re.I)
PRAZO = 30   # segundos para listar tudo; lista pela metade poderia esconder a versão certa


def endereco(nome):
    """'nginx' vira ('registry-1.docker.io', 'library/nginx'); 'ghcr.io/a/b' vira ('ghcr.io', 'a/b')."""
    primeiro, _, resto = nome.partition("/")
    if resto and ("." in primeiro or ":" in primeiro or primeiro == "localhost"):
        return ("registry-1.docker.io" if primeiro in ("docker.io", "index.docker.io") else primeiro), resto
    return "registry-1.docker.io", nome if resto else f"library/{nome}"


def _token(http, resposta):
    """Token público de leitura que o registro manda buscar na primeira resposta."""
    desafio = resposta.headers.get("www-authenticate", "")
    campos = dict(re.findall(r'(\w+)="([^"]*)"', desafio))
    if not desafio.lower().startswith("bearer") or not campos.get("realm", "").startswith("https://"):
        raise ValueError("o registro exige login")
    r = http.get(campos.pop("realm"), params={k: v for k, v in campos.items() if k in ("service", "scope")})
    r.raise_for_status()
    dados = r.json()
    return dados.get("token") or dados["access_token"]


def versoes(nome, http):
    servidor, repo = endereco(nome)
    url, cabecalhos, todas = f"https://{servidor}/v2/{repo}/tags/list?n=1000", {}, []
    inicio = time.monotonic()
    try:
        while True:
            if time.monotonic() - inicio > PRAZO:
                raise ValueError(f"o registro {servidor} demorou demais para listar as versões")
            r = http.get(url, headers=cabecalhos)
            if r.status_code == 401 and not cabecalhos:
                cabecalhos = {"Authorization": f"Bearer {_token(http, r)}"}
                r = http.get(url, headers=cabecalhos)
            r.raise_for_status()
            todas += r.json().get("tags") or []
            proxima = re.search(r'<([^>]+)>;\s*rel="?next', r.headers.get("link", ""))
            if not proxima:
                return todas
            url = urljoin(url, proxima[1])
            if urlsplit(url)[:2] != ("https", servidor):   # não leva o token para outro endereço
                raise ValueError(f"o registro {servidor} mandou continuar em outro endereço")
    except (httpx.HTTPError, KeyError, AttributeError) as e:
        codigo = getattr(getattr(e, "response", None), "status_code", None)
        raise ValueError(f"não consegui listar as versões em {servidor} ({f'HTTP {codigo}' if codigo else type(e).__name__})") from e


def _ler(tag):
    m = VERSAO.fullmatch(tag)
    return m and (m[1], tuple(int(n) for n in m[2].split(".")), m[3])


def candidatas(tag, todas, mesma_principal=False, limite=6):
    """Versões mais novas do mesmo tipo, da mais próxima para a mais distante. None se a etiqueta não tem número.

    Fica com a última correção de cada linha (12.1, 12.2...), porque é ela que traz as falhas resolvidas.
    """
    if not (atual := _ler(tag)):
        return None
    prefixo, numero, sufixo = atual
    linhas = {}
    for t in todas:
        v = _ler(t)
        if not v or (v[0], v[2], len(v[1])) != (prefixo, sufixo, len(numero)) or v[1] <= numero or TESTE.search(v[2]):
            continue
        # Datas e números de build no meio das versões: 22 não evolui para 20260101.
        if len(str(v[1][0])) > len(str(numero[0])) + 1 or (mesma_principal and v[1][0] != numero[0]):
            continue
        linha = v[1][:2] if v[1][0] == numero[0] else v[1][:1]
        linhas[linha] = max(linhas.get(linha, (v[1], t)), (v[1], t))
    ordem = [t for _, t in sorted(linhas.values())]
    # Muitas linhas: fica com a mais próxima e as mais novas, que têm mais chance de resolver.
    return ordem if len(ordem) <= limite else [ordem[0], *ordem[-(limite - 1):]]
