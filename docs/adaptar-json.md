# Adaptar o JSON à sua ferramenta de chamados

A triagem gera um JSON genérico, igual para qualquer ferramenta. Um arquivo YAML, chamado de modelo, diz qual informação vai em cada campo da sua ferramenta. Não é preciso mexer no código.

Já existem modelos para GLPI, Jira e ServiceNow em `src/triagem/modelos/`. Este guia mostra como criar o seu.

## 1. Gere um JSON para testar

```
uv run triagem demo
```

O arquivo `saida/chamados-demo.json` tem 4 chamados fictícios.

## 2. Escreva o modelo

Procure na documentação da sua ferramenta como criar um chamado pela API: o endereço e o nome dos campos. Salve o exemplo abaixo como `minha-ferramenta.yaml` e troque os nomes à esquerda em `campos`.

```yaml
# Como criar o chamado. Vai junto no arquivo exportado, para orientar quem envia.
criar: {metodo: POST, caminho: /api/chamados}

# Como achar um chamado que já existe, para não duplicar.
buscar: "codigo_externo={chave}"

# texto, html ou adf (formato do Jira)
descricao: texto

# Tamanho máximo de cada campo, se a ferramenta tiver limite.
limites: {assunto: 120}

# Valores seus, usados em campos. Dá para trocar na hora com --var fila=Redes
variaveis: {fila: Infraestrutura}

# O que P0, P1 e P2 significam na sua ferramenta. Os nomes aqui dentro são livres.
prioridades:
  P0: {urgencia: critica}
  P1: {urgencia: alta}
  P2: {urgencia: normal}

# À esquerda, o campo da ferramenta. À direita, o que vai nele.
campos:
  assunto: "{titulo}"
  texto: "{descricao}"
  urgencia: "{urgencia}"
  vencimento: "{prazo}"
  fila: "{fila}"
  codigo_externo: "{chave}"
  marcadores: ["vulnerabilidade", "{etiquetas}"]
```

`criar`, `buscar`, `prioridades` e `campos` são obrigatórios. Se faltar algo, a ferramenta diz o que falta.

Se a API pedir tudo dentro de um campo só, como o `fields` do Jira, acrescente `envelope: fields`.

### O que dá para usar entre chaves

| Campo | Conteúdo |
|---|---|
| `{chave}` | Identificador fixo da correção. Grave em algum campo pesquisável. |
| `{titulo}` | Prioridade e o que atualizar |
| `{descricao}` | Texto completo: motivos, máquinas, falhas, passos e como validar |
| `{prioridade}` | `P0`, `P1` ou `P2` |
| `{prazo}` | Data limite, como `2027-01-31` |
| `{equipe}` | Equipe definida em `equipes`, no `config.yaml` |
| `{produto}` | Produto a corrigir |
| `{detectado_em}`, `{prioridade_desde}` | Datas |
| `{como_validar}` | Como conferir a correção |
| `{motivos}`, `{passos}`, `{etiquetas}`, `{origens}` | Listas. Use sozinhas no campo ou dentro de outra lista. |

Também valem os nomes que você criou em `variaveis` e `prioridades`. A lista de CVEs e de máquinas já vai escrita na descrição; separada por campo, está no JSON original.

## 3. Exporte e confira

```
uv run triagem exportar saida/chamados-demo.json --modelo minha-ferramenta.yaml
```

Nada é enviado. Cada item do arquivo `saida/chamados-demo-minha-ferramenta.json` sai assim:

```json
{
  "chave": "vuln-9d3c02fb65f84842",
  "acao": "criar",
  "estado": "cfb106a2d0e6",
  "buscar_antes": "codigo_externo=vuln-9d3c02fb65f84842",
  "enviar": {
    "metodo": "POST",
    "caminho": "/api/chamados"
  },
  "corpo": {
    "assunto": "[P0] Atualizar exemplo servidor-web",
    "texto": "Produto: exemplo servidor-web\n(continua)",
    "urgencia": "critica",
    "vencimento": "2027-01-04",
    "fila": "Infraestrutura",
    "codigo_externo": "vuln-9d3c02fb65f84842",
    "marcadores": [
      "vulnerabilidade",
      "p0",
      "kev",
      "epss-alto",
      "exposto",
      "critico"
    ]
  }
}
```

## 4. Envie para a ferramenta

Use o que você já tem: um script, n8n, Power Automate ou outro. Para cada item:

1. Procure o chamado como indica `buscar_antes`.
2. Siga a `acao`:

   | `acao` | Se o chamado não existe | Se já existe |
   |---|---|---|
   | `criar` | Crie com o `corpo` | Atualize, se o `estado` for diferente do último enviado |
   | `atualizar` | Alguém encerrou ou apagou: decida com a equipe | Atualize com o `corpo` |
   | `encerrar`, `revisar` | Não faça nada | Acrescente o `comentario` |

3. Depois de enviar tudo, confirme:

   ```
   uv run triagem confirmar saida/chamados-demo.json
   ```

Sem a confirmação, a próxima triagem repete as ações pendentes. Isso evita perder uma atualização quando a triagem roda de novo antes do envio. No GLPI, `triagem enviar --gravar` já confirma sozinho.

## 5. Teste antes de usar com dados reais

Comece por um ambiente de teste e confira se:

- rodar o envio duas vezes não duplica chamados;
- acentos, quebras de linha e datas aparecem certos;
- a prioridade final ficou como esperado, porque algumas ferramentas a recalculam.

O JSON real mostra onde seu ambiente é vulnerável. Trate como confidencial.
