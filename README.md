# Triagem de vulnerabilidades

[![testes](https://github.com/luan-faustino/triagem-vulnerabilidades/actions/workflows/testes.yml/badge.svg)](https://github.com/luan-faustino/triagem-vulnerabilidades/actions/workflows/testes.yml)

Lê vulnerabilidades do Trivy (imagens de contêiner), do OpenVAS (relatório XML) ou do Microsoft Defender (Microsoft Graph), agrupa por correção, classifica em P0, P1 ou P2 e gera um JSON pronto para virar chamado.

<img src="docs/img/resumo.png" width="520" alt="37 achados fictícios viram 4 chamados: servidor web em P0 com prazo de 3 dias, navegador em P1 com 14 dias, biblioteca de criptografia e sistema legado em P2 com 30 dias">

> **Estado atual:** os leitores do Trivy e do OpenVAS já rodaram com varreduras reais. O conector do OpenCTI foi validado pela API em uma instância 7.261215, com dados fictícios. A integração com o Microsoft Defender está em desenvolvimento: rode `triagem check` no seu ambiente antes de usar.

Quer usar com a sua ferramenta de chamados? Veja [como adaptar o JSON](docs/adaptar-json.md).

## Testar com dados fictícios

Requer [uv](https://docs.astral.sh/uv/).

```
git clone https://github.com/luan-faustino/triagem-vulnerabilidades
cd triagem-vulnerabilidades
uv run triagem demo
```

O resultado fica em `saida/chamados-demo.json`. Máquinas, produtos e CVEs da demonstração são inventados.

## Usar no seu ambiente

| Você tem | Rode |
|---|---|
| Contêineres ligados no Docker | `uv run triagem trivy --docker` |
| Um relatório de imagem do Trivy | `uv run triagem trivy relatorio.json` |
| Um relatório do OpenVAS em XML | `uv run triagem openvas relatorio.xml` |
| Chamados do `--docker` para corrigir | `uv run triagem corrigir saida/chamados-trivy.json` |

Nenhum desses comandos altera os contêineres nem abre chamados. O resultado aparece na tela e fica na pasta `saida/`. Para consultar o KEV, o EPSS e o SSVC, a ferramenta envia só os números dos CVEs.

## Como a prioridade é decidida

A conta é feita por CVE e máquina. Depois, cada correção recebe a prioridade mais alta do grupo e lista as máquinas com a prioridade de cada uma.

| Prioridade | Quando | Prazo |
|---|---|---|
| P0 | Está no KEV **e** atende a pelo menos uma condição: EPSS de 10% ou mais, máquina exposta à internet, caminho até um ativo crítico ou uso em ransomware | 3 dias |
| P1 | Está no KEV sem as condições acima, ou tem EPSS de 10% ou mais com gravidade média ou maior, ou tem exploit público em máquina exposta ou com caminho até ativo crítico | 14 dias |
| P2 | Demais críticas | 30 dias |

São valores iniciais, não um padrão oficial. Para mudar, copie `config.example.yaml` para `config.yaml`. As regras completas estão em `src/triagem/config.yaml`.

Falha de gravidade alta sem sinal de exploração não abre chamado. O resultado mostra quantas ficaram de fora, por gravidade. Para incluir, copie as regras para o seu `config.yaml` e acrescente, por exemplo, `{prioridade: P2, todos: [severidade_alta, exposto]}`.

Se uma fonte falhar, o sinal fica como desconhecido e o chamado sai com `dados_incompletos: true`. Falha de consulta não conta como risco baixo.

EPSS alto sozinho não abre chamado para falha de gravidade baixa (CVSS abaixo de 4). Ela aparece na contagem dos avisos. Se a falha estiver no KEV, a gravidade não segura a prioridade.

## Usar com o OpenVAS

1. No painel, abra o relatório da varredura e exporte em **XML**.
2. Em `config.yaml`, informe quais máquinas são expostas à internet ou críticas. O OpenVAS não tem esse dado, e sem ele os chamados saem como incompletos.
3. Rode `uv run triagem openvas relatorio.xml`. O resultado fica em `saida/chamados-openvas.json`.

Varra somente máquinas suas ou com autorização por escrito.

- Resultados sem CVE ficam fora, e a ferramenta avisa quantos foram.
- Detecção com confiança (QoD) abaixo de 70% só fica fora se o CVE não estiver no KEV nem tiver EPSS alto. Se estiver, o chamado sai com a etiqueta `confirmar` e pede para checar a versão antes de corrigir.
- Se o relatório vier sem nenhum CVE logo depois da primeira carga da base, reinicie o `gvmd` e exporte de novo.
- O OpenVAS dá uma nota por teste. Quando um teste cobre vários CVEs, todos recebem essa nota.
- Um chamado só vira `resolvido` se as máquinas dele foram varridas de novo até o fim.

## Usar com o Trivy

Precisa do [Trivy](https://trivy.dev) instalado.

**Todos os contêineres ligados.** Varre a imagem de cada um e diz no chamado em quais contêineres ela roda. A primeira vez demora mais, porque o Trivy baixa a base de vulnerabilidades.

```
uv run triagem trivy --docker
```

**Uma imagem.** Para várias, grave um relatório de cada na mesma pasta e informe a pasta.

```
trivy image --format json --output nginx.json nginx:latest
uv run triagem trivy nginx.json
```

Em `config.yaml`, informe em `trivy.expostas` e `trivy.criticas` os contêineres expostos à internet ou críticos. Ao ler um relatório avulso, use o nome da imagem sem a versão, como `nginx`. Sem isso, os chamados saem como incompletos.

- O `--docker` usa o Docker deste computador e precisa de permissão para acessá-lo. Contêiner desligado fica fora.
- Só varreduras de imagem são aceitas. Relatórios de `trivy fs` e `trivy repo` ainda não.
- Sai um chamado por imagem para o que tem correção, porque o trabalho é atualizar a imagem. Falhas sem correção vão para outro chamado da mesma imagem, para avaliar mitigação. Cada CVE lista os pacotes afetados.
- Haver pacote corrigido não garante que o fabricante já publicou uma imagem com ele.
- Achados em cabeçalhos do kernel são ignorados, porque o contêiner usa o kernel do servidor.

## Corrigir com segurança

Para contêineres do Docker Compose já triados com `trivy --docker`. Por padrão, só avalia e não altera nada:

```
uv run triagem corrigir saida/chamados-trivy.json
```

Para cada contêiner, compara a imagem em uso com a que está escrita no seu compose e mostra quais falhas ela resolve, quais continuam e quais traz de novo. Se a versão que você usa não tiver correção, peça uma sugestão:

```
uv run triagem corrigir saida/chamados-trivy.json --sugerir
```

Ele lista as versões publicadas, analisa as mais novas do mesmo tipo e indica a mais próxima que resolve sem trazer falha P0 ou P1. Também só lê. Você decide, escreve a versão no seu compose e segue para a troca.

- Analisa no máximo 6 versões por imagem. Para bancos de dados, só dentro da mesma versão principal.
- Etiquetas sem número, como `latest` ou `stable`, ficam sem sugestão.
- Cada análise conta no limite de downloads do registro. Se o Docker Hub limitar, espere ou use `docker login`, e avalie um por vez com `--container`.

Para trocar, um serviço por vez:

```
uv run triagem corrigir saida/chamados-trivy.json --container web-1 --aplicar
uv run triagem corrigir --container web-1 --voltar
```

1. Baixa exatamente a imagem que foi analisada, pelo identificador dela.
2. Guarda a imagem anterior e recria só aquele serviço. Ele fica fora do ar por alguns instantes.
3. Espera o healthcheck. Sem healthcheck, confere se o serviço fica 30 segundos ligado sem reiniciar.
4. Se algo falhar, recoloca a imagem anterior.

**A ferramenta se recusa a trocar quando:**

- a imagem nova não resolve nada ou traz uma falha P0 ou P1 que a atual não tem;
- é um banco de dados ou outro serviço conhecido por guardar dados;
- o contêiner grava em disco e você não confirmou o backup com `--backup-feito`;
- o contêiner está em `trivy.criticas`;
- o compose mudou em outros pontos ou aponta para uma imagem de outro nome;
- a imagem é construída por você, ou o serviço tem mais de uma cópia;
- o KEV ou o EPSS não responderam.

Voltar a imagem não desfaz mudanças que a versão nova tenha feito nos dados. Por isso o backup é seu, e a ferramenta não o verifica. Healthcheck aprovado também não prova que tudo funciona: teste o serviço depois. Cada troca fica registrada em `saida/correcoes.jsonl`, e o seu compose nunca é editado.

## Usar com o Defender

Precisa de Defender Vulnerability Management e máquinas registradas. Exposição e caminhos também dependem do Microsoft Security Exposure Management; sem ele, a triagem segue e avisa.

1. Registre um aplicativo no Microsoft Entra com a permissão de aplicativo `ThreatHunting.Read.All` e consentimento do administrador.
2. Defina as variáveis de ambiente:

   | Variável | Uso |
   |---|---|
   | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` | Identificação do aplicativo |
   | `AZURE_CLIENT_CERTIFICATE_PATH` | Certificado (recomendado) |
   | `AZURE_CLIENT_SECRET` | Alternativa ao certificado |
   | `OPENCTI_URL`, `OPENCTI_TOKEN` | Só se ligar o OpenCTI |

3. Rode `uv run triagem check` para conferir acesso, licença e nomes dos campos.
4. Rode `uv run triagem run`.

## Acrescentar contexto do OpenCTI

Opcional e somente leitura. Mostra no chamado quais grupos, campanhas e malwares usam cada CVE. Não muda a prioridade.

1. Em `config.yaml`, ligue `opencti: true` em `fontes`.
2. Defina `OPENCTI_URL` e `OPENCTI_TOKEN`. Prefira o token de um usuário só de leitura.

O OpenCTI precisa ter os CVEs cadastrados e ligados a ameaças. Sem isso, a consulta funciona, mas não acrescenta nada.

## O arquivo de chamados

O formato está em `schema/chamados.schema.json`. Cada chamado tem uma `chave` fixa por correção, que evita duplicar quando a triagem roda de novo. Guarde o arquivo entre as execuções: ele é o histórico.

| `acao` | Quando | Situação |
|---|---|---|
| `criar` | Apareceu agora | `novo` |
| `atualizar` | Mudou a prioridade, a correção, os CVEs ou as máquinas | `alterado` |
| `encerrar` | Não aparece mais e a coleta foi completa | `resolvido` |
| `revisar` | Ainda existe, mas saiu das regras | `despriorizado` |
| `nenhuma` | Igual à última vez, ou faltaram dados para decidir | `sem_mudanca`, `nao_confirmado` |

Se uma ação não foi enviada, ela continua valendo na próxima triagem, com `entregue: false`. O `enviar --gravar` confirma sozinho. Se você usa outra ferramenta, rode `uv run triagem confirmar saida/chamados-trivy.json` depois de importar.

Cada chamado também traz `titulo`, `descricao` completa, `passos`, `como_validar`, `etiquetas`, `prazo` e `origens`.

## Levar para a ferramenta de chamados

```
uv run triagem exportar saida/chamados-trivy.json --modelo glpi --todos
uv run triagem exportar saida/chamados-trivy.json --modelo jira --var projeto=SEC
uv run triagem exportar saida/chamados-trivy.json --modelo servicenow
```

- O arquivo sai com o corpo pronto para a API. **`exportar` não envia nada.**
- Sai só o que ainda não foi confirmado. Use `--todos` para levar também o que não mudou.
- Antes de criar, procure o chamado como indica `buscar_antes`. Se ele já existir, atualize em vez de criar.
- `encerrar` e `revisar` levam só um comentário, porque o fluxo de encerramento muda em cada empresa.
- Para usar outra ferramenta, crie um modelo em YAML. O [guia](docs/adaptar-json.md) tem um exemplo pronto.

| Modelo | O que foi verificado |
|---|---|
| GLPI | Testado pela API em instalações limpas do 12.0.3 e do 10.0.28, com os dados fictícios: cria, atualiza e comenta sem duplicar. A tela foi conferida no 12.0.3. |
| Jira | Campos conferidos na especificação oficial. **Não testado em um Jira real.** |
| ServiceNow | Campos conferidos só em fontes da comunidade. **Não testado em uma instância real.** |

No GLPI, a API antiga (`apirest.php`) vem desligada. Ative em Configurar > Geral > API.

## Abrir os chamados no GLPI pela API

<img src="docs/img/glpi.png" width="520" alt="Lista com os 4 chamados fictícios no GLPI e o texto do chamado P0, com os motivos da prioridade">

1. No GLPI, ative a API e gere o token de API em um usuário com permissão para criar chamados.
2. Defina `GLPI_URL` e `GLPI_USER_TOKEN`. Se o cliente de API exigir, defina também `GLPI_APP_TOKEN`.
3. Simule: `uv run triagem enviar saida/chamados-trivy.json`. Ele consulta o GLPI e mostra o que faria, sem gravar.
4. Grave: repita com `--gravar`.

| `acao` | O que acontece no GLPI |
|---|---|
| `criar` | Abre o chamado. Se já houver um aberto com a mesma chave, só atualiza se a informação mudou. |
| `atualizar` | Muda título, urgência, impacto e prazo. A descrição nova vai como comentário, para não apagar o que alguém escreveu. |
| `encerrar`, `revisar` | Só comenta. Quem encerra é a equipe. |

- Enviar o mesmo arquivo de novo não duplica chamados nem comentários. O chamado guarda um `Registro` com o último estado enviado.
- Para conferir todos os chamados com o GLPI, use `--todos`. Chamados criados por versões anteriores, sem esse `Registro`, recebem um comentário a mais na primeira vez.
- Chamado encerrado por alguém não é reaberto. Se a falha foi resolvida e voltou, abre um novo.
- Um erro em um chamado não impede os demais, e o comando termina com código 1.
- O token só é enviado por `https`, ou por `http` dentro da rede local.
- Não rode dois envios ao mesmo tempo: os dois podem criar o mesmo chamado.

Jira e ServiceNow ainda só têm a exportação em arquivo. A ferramenta não altera nada no Defender.

**O JSON real mostra onde seu ambiente é vulnerável.** Trate como confidencial. A pasta `saida/` está no `.gitignore`.

## Limitações

- O "caminho até ativo crítico" é uma aproximação feita no grafo de exposição, não a lista de attack paths do portal.
- Máquina que saiu do Defender deixa de aparecer na coleta e pode fazer um chamado constar como `resolvido`.

## Fontes

[KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [EPSS](https://www.first.org/epss/) · [SSVC da CISA](https://github.com/cisagov/vulnrichment) · [runHuntingQuery](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery)

## Desenvolvimento

```
uv run pytest
```

O teste contra um OpenCTI real fica desligado por padrão. Ele **grava** dados fictícios pela API e os apaga no fim, então precisa de um token que possa escrever. Use uma instância de teste:

```
OPENCTI_TESTE_URL=http://127.0.0.1:8080 OPENCTI_TESTE_TOKEN=... uv run pytest tests/test_opencti_real.py
```

O teste contra um GLPI real usa `GLPI_TESTE_URL` e `GLPI_TESTE_TOKEN`. Ele **cria chamados fictícios e não os apaga**: use só um GLPI de teste.

## Licença

[MIT](LICENSE). Pode usar, modificar e distribuir, mantendo o aviso de autoria.
