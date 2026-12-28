# Alerta Triagem

Aplicação web full stack com React, Python e SQLite para organizar alertas de monitoramento e reduzir o ruído durante a triagem de incidentes de um NOC. A interface permite gerenciar registros em um banco SQLite, importar exportações CSV e gerar relatórios, sem infraestrutura externa. A CLI também pode ser usada separadamente.

## Problema

Uma indisponibilidade de banco de dados ou falha de conectividade pode disparar alertas repetidos em vários hosts. Em uma passagem de turno ou análise após um incidente, a equipe precisa transformar dezenas de registros em um resumo legível, sem perder os horários ou os ativos afetados.

O [Prometheus Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/) documenta esse problema e emprega agrupamento de alertas em sistemas ativos de monitoramento. Este projeto aborda um recorte diferente: a triagem retrospectiva de exportações CSV, em qualquer ambiente com Python, mesmo sem acesso ao monitoramento original.

## O que a ferramenta faz

- Painel web com indicadores e tabela de incidentes calculados a partir do banco local.
- CRUD completo dos registros de alerta: cadastrar, consultar, editar e excluir, com confirmação explícita da exclusão.
- Importação CSV em uma única transação; se alguma linha falhar, nenhum registro é incluído.
- Frontend React com busca e filtros, API HTTP JSON em Python, banco SQLite persistente e SQL parametrizado.

- Valida os campos obrigatórios e os horários do arquivo.
- Ordena os eventos cronologicamente e normaliza os horários para UTC.
- Agrupa registros pelo par `service` e `alert`, usando uma janela de inatividade configurável.
- Consolida primeiro e último horário, maior severidade, registros e hosts distintos.
- Mostra a distribuição dos grupos por severidade e o impacto observado por serviço e host.
- Gera texto, JSON para integração ou um relatório visual HTML autônomo, com indicadores, linha do tempo, distribuição de severidade e tabelas.
- Permite filtrar por serviço e severidade mínima sem perder eventos anteriores do mesmo grupo.

Confira o [relatório demonstrativo](demo.html) (baixe o arquivo e abra em seu navegador).

## Requisitos

- Python 3.10 ou superior (testado com Python 3.12).
- Node.js 20.19+ da série 20 ou Node.js 22.12+ (testado com Node.js 24) e npm.
- A instalação inicial das dependências gratuitas React e Vite requer internet. O funcionamento depois do build é local e offline. Não há APIs pagas, tokens de terceiros ou pacotes Python externos. A CLI e o modo HTML alternativo precisam apenas de Python.

## Executando a aplicação web

Na pasta do projeto, instale as versões bloqueadas no lockfile e compile o frontend:

```bash
cd frontend
npm ci
npm run build
cd ..
python webapp.py
```

O backend Python serve o bundle React e os endpoints JSON na mesma origem. O Vite é utilizado apenas na compilação; um segundo servidor não precisa permanecer em execução. Em ambiente sem Node.js, `python webapp.py --legacy-html` abre uma interface alternativa em HTML gerado pelo servidor, com os mesmos dados e operações.

Abra [http://127.0.0.1:8080](http://127.0.0.1:8080) em um navegador no mesmo computador. O arquivo `alertas.sqlite3` é criado automaticamente. Pressione Ctrl+C no terminal para encerrar.

No painel inicial, clique em **Carregar exemplo** para cadastrar os sete registros fictícios e explorar o fluxo completo. A carga demonstrativa só funciona com a base vazia. Use **Novo alerta**, **Ver**, **Editar** e **Excluir** para gerenciar os registros. A exclusão exige confirmar o registro individualmente. A aba **Importar CSV** permite colar uma exportação própria. Use a pesquisa e o filtro React de severidade para localizar registros na tabela; os indicadores consolidados continuam considerando a base inteira.

A tabela de incidentes é recalculada conforme os registros são alterados; grupos derivados não são editados diretamente. O botão **Relatório** abre o relatório visual com métricas e linha do tempo.

Para escolher uma porta, arquivo de banco ou janela:

```bash
python webapp.py --port 8090 --database minha-base.sqlite3 --window-minutes 15
```

O servidor escuta exclusivamente em `127.0.0.1`. A aplicação inclui validação do cabeçalho Host, token CSRF, validação da origem, escape de dados HTML e consultas SQL parametrizadas. É uma ferramenta de uso local, demonstrativa, sem autenticação multiusuário ou TLS: não deve ser exposta à internet nem a uma rede compartilhada como aplicação de produção.

### Arquitetura

```text
Navegador · React 19 + CSS
   │ HTTP local · JSON e CSRF
   ▼
webapp.py ───────> storage.py ───────> SQLite
   │
   └──────────────> triagem.py ─────> Agrupamento e relatórios
```

O servidor utiliza `http.server` com uma conexão SQLite por operação. O React consome a API JSON de mesma origem; não depende de CDN, APIs externas ou credenciais de provedores. O núcleo de triagem não depende do servidor web, e pode ser executado offline pela interface de linha de comando. Veja [arquitetura e decisões técnicas](ARQUITETURA.md) para as rotas, modelo de dados e limites.

## Executando a CLI

Na pasta do projeto:

```bash
python triagem.py exemplo_alertas.csv
```

Para alterar a janela de agrupamento e exportar em JSON:

```bash
python triagem.py exemplo_alertas.csv --window-minutes 15 --format json --output resumo.json
```


Gerar o painel HTML com todos os grupos:

```bash
python triagem.py exemplo_alertas.csv --format html --output relatorio.html
```

Ou filtrar ocorrências com severidade de erro ou superior para um serviço específico:

```bash
python triagem.py exemplo_alertas.csv --service api-pedidos --min-severity error --format html --output api-pedidos.html
```

Abra o arquivo HTML gerado diretamente no navegador. A página não usa JavaScript, bibliotecas remotas, fontes web ou serviços externos. Sem `--output`, a saída é exibida no terminal. Com `--output`, o programa cria um arquivo novo e não sobrescreve arquivos existentes.

### Opções

| Opção | Padrão | Finalidade |
|---|---|---|
| `--window-minutes N` | 10 | Intervalo máximo em minutos entre alertas de um mesmo grupo |
| `--service NOME` | Todos | Filtra os grupos de um serviço |
| `--min-severity NÍVEL` | info | Exibe grupos cuja maior severidade atinge o nível escolhido |
| `--format text/json/html` | text | Define o formato de saída |
| `--output ARQUIVO` | Terminal | Grava a saída em arquivo novo |

Os filtros são aplicados após o agrupamento. Um incidente crítico mantém no relatório os alertas informativos ou de atenção anteriores que pertencem a ele. O número de registros de entrada e o total de grupos são preservados no resumo mesmo quando um filtro é aplicado.

Em JSON, `host_impact` contabiliza quantos grupos incluem cada host (não quantos alertas ele gerou), e `severity_groups` classifica cada grupo pela maior severidade observada. A lista `services` informa grupos e registros exibidos por serviço.

O retorno da CLI é 0 quando executa com sucesso, 1 em caso de falha de leitura, validação ou gravação, e 2 se os argumentos forem inválidos.

A janela padrão é de 10 minutos. Um registro permanece no grupo se chegou até esse intervalo, inclusive, após o registro anterior do mesmo par de serviço e alerta. Uma lacuna maior inicia um novo grupo. Por isso, uma sequência contínua pode resultar em um grupo cuja duração total seja maior que a janela.

### Formato de entrada

| Campo | O que representa |
|---|---|
| `timestamp` | Data e hora ISO 8601, com fuso obrigatório (ex.: `2026-12-27T10:00:00-03:00`) |
| `service` | Nome do serviço |
| `alert` | Identificador do alerta |
| `severity` | `info`, `warning`, `error` ou `critical` |
| `host` | Identificador do host afetado |

CSV separado por vírgula, com cabeçalho em UTF-8. Colunas extras são ignoradas, mas cada linha precisa ter o mesmo número de campos do cabeçalho. Os campos de serviço, alerta e host diferenciam maiúsculas de minúsculas. Um arquivo contendo apenas um cabeçalho é aceito e produz um resumo vazio.

O arquivo `exemplo_alertas.csv` contém exclusivamente dados fictícios.

### Resultado do exemplo

```text
Alert records: 7
Incident groups: 3 of 3
Included records: 7
Inactivity window: 10 min
Affected hosts: 5 | Services: 2
Severity groups: info=0 | warning=1 | error=1 | critical=1

[CRITICAL] api-pedidos / DatabaseUnreachable
  First: 2026-12-27T13:00:00Z | Last: 2026-12-27T13:17:00Z
  Records: 4 | Span: 1020 s
  Hosts: api-01, api-02, api-03

[ERROR] pagamentos / HighLatency
  First: 2026-12-27T13:04:00Z | Last: 2026-12-27T13:10:00Z
  Records: 2 | Span: 360 s
  Hosts: pay-01, pay-02

[WARNING] api-pedidos / DatabaseUnreachable
  First: 2026-12-27T13:35:00Z | Last: 2026-12-27T13:35:00Z
  Records: 1 | Span: 0 s
  Hosts: api-02

By service:
  api-pedidos: 2 groups, 5 records
  pagamentos: 1 groups, 2 records

By host (groups):
  api-02: 2
  api-01: 1
  api-03: 1
  pay-01: 1
  pay-02: 1
```

## Testes

```bash
cd frontend
npm ci
npm test
npm run test:render
npm run build
cd ..
python -m unittest discover -v
```

O teste de entrega dos arquivos compilados do React é executado após o build. Caso o frontend não esteja compilado, esse teste é marcado como ignorado, mas os testes da API continuam disponíveis. O comando `npm run test:render` compila os componentes para renderização de teste e verifica o HTML produzido pelo React.

Os 28 testes Python e 9 testes JavaScript cobrem o CRUD pelo servidor HTTP e API, persistência SQLite, restrição de Host, proteção CSRF, escape HTML, importação atômica, SQL parametrizado, renderização React, transporte HTTP no frontend, filtros de registros e também a janela de agrupamento, registros fora de ordem, fusos horários, severidade, hosts distintos, campos inválidos, arquivo vazio, filtros, escape de conteúdo no HTML, recusa de sobrescrita de arquivos e a execução completa da CLI.

## Limites e cuidados

- A ferramenta não monitora serviços, não identifica automaticamente a causa raiz e não decide se incidentes distintos compartilham uma mesma causa.
- A duração apresentada é o intervalo entre registros observados, não o tempo comprovado de indisponibilidade.
- Registros duplicados são contabilizados: agrupar não significa remover evidências.
- O arquivo é carregado em memória e ordenado (custo de tempo aproximado O(n log n)); exportações muito grandes podem exigir uma implementação por lotes.
- O aplicativo web é local e de usuário único, sem autenticação de múltiplos operadores, auditoria de modificações ou escalonamento para ambientes corporativos.
- Nenhum dado é enviado a serviços externos. Antes de publicar exemplos ou compartilhar relatórios, substitua nomes de servidores e informações sensíveis.

## Estrutura

```text
webapp.py               Servidor HTTP, API JSON e entrega do bundle
storage.py              Persistência SQLite
triagem.py              Núcleo de agrupamento e interface de CLI
test_webapp.py          Testes de integração HTTP e persistência
test_react_api.py       Testes da API JSON e entrega de assets
test_triagem.py         Testes unitários e de integração da CLI
exemplo_alertas.csv     Arquivo de demonstração sintético
demo.html               Relatório visual com dados sintéticos
ARQUITETURA.md          Modelo de dados, rotas e decisões técnicas
README.md               Documentação e exemplos
.gitignore              Exclusão de artefatos e bancos locais
frontend/
├── package.json        Dependências e scripts gratuitos
├── package-lock.json   Versões bloqueadas
├── index.html          Entrada Vite
└── src/
    ├── App.jsx         Telas e componentes React
    ├── main.jsx        Montagem da interface
    ├── styles.css      Layout responsivo
    ├── api.js          Cliente JSON e filtros
    ├── api.test.js     Testes de transporte e funções puras
    └── render.test.js  Testes de renderização dos componentes
```
