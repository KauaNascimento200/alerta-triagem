# Arquitetura e decisões técnicas

## Modelo de dados

A aplicação usa uma única entidade persistente. Os incidentes são projeções derivadas, recalculadas a partir dos registros de alerta.

```text
alerts
├── id          INTEGER · chave primária (autoincremento)
├── timestamp   TEXT · ISO 8601 em UTC
├── service     TEXT
├── alert       TEXT
├── severity    TEXT · info | warning | error | critical
└── host        TEXT
```

O SQLite atribui uma chave estável a cada registro. O agrupamento não modifica a tabela, não deduplica o histórico por padrão e não mantém um segundo conjunto de dados que possa ficar dessincronizado.

## Frontend React e API local

O frontend React é compilado com Vite. O bundle e os arquivos CSS são servidos pelo backend Python a partir de `frontend/dist`. A origem única evita a necessidade de CORS para a comunicação entre interface e API. O front possui telas de painel, detalhe, cadastro, edição, exclusão confirmada e importação. O estado do painel é atualizado a partir da API após alterações.

| Método | Rota | Resposta |
|---|---|---|
| GET | `/` | Documento do React compilado |
| GET | `/assets/{arquivo}` | JavaScript ou CSS local |
| GET | `/api/state` | Token CSRF, registros e métricas derivadas |
| GET | `/api/alerts/{id}` | Consulta de registro |
| POST | `/api/alerts` | Cadastra registro válido; 201 |
| PUT | `/api/alerts/{id}` | Atualiza registro existente; 200 |
| DELETE | `/api/alerts/{id}` | Exclui após confirmação explícita; 200 |
| POST | `/api/import` | Importa CSV integralmente validado; 201 |
| POST | `/api/sample` | Inclui exemplo sintético apenas em base vazia; 201 |
| GET | `/report` | Relatório visual HTML sobre a base |

Todas as mutações da API exigem cabeçalho `X-CSRF-Token`, conteúdo JSON e a mesma origem quando o navegador envia `Origin`. A exclusão exige o campo JSON `confirm: true`. A API não habilita CORS e retorna 422 em casos de validação inválida, 403 em violações de origem ou token, e 404 em registros ausentes. O servidor restringe os arquivos estáticos aos bundles JS/CSS produzidos pelo Vite, sem permitir navegação arbitrária no sistema de arquivos.

## Interface HTML alternativa

O modo `--legacy-html` é mantido para instalações que precisam apenas de Python. As rotas HTML são:
 
| Método | Rota | Resultado esperado |
|---|---|---|
| GET | `/` | Visão consolidada e lista de registros |
| GET | `/new` | Formulário para criação |
| POST | `/alerts` | Validação, inserção e redirecionamento para o detalhe |
| GET | `/alerts/{id}` | Consulta de um registro |
| GET | `/alerts/{id}/edit` | Formulário preenchido com os dados existentes |
| POST | `/alerts/{id}` | Validação e atualização do registro |
| GET | `/alerts/{id}/delete` | Confirmação explícita de exclusão |
| POST | `/alerts/{id}/delete` | Exclusão do registro confirmado |
| GET | `/import` | Formulário para colar CSV |
| POST | `/import` | Validar e inserir todos os registros em uma transação |
| POST | `/sample` | Inserir exemplo sintético apenas se a base estiver vazia |
| GET | `/report` | Relatório visual HTML calculado sobre o estado da base |

O servidor usa redirecionamentos HTTP 303 depois dos POSTs bem-sucedidos. Recarregar a página de resultado não repete a operação. Formulários incompletos ou inválidos recebem HTTP 422; operações sobre registros inexistentes retornam 404. O uso de SQL parametrizado evita interpretar valores de entrada como comandos SQL.

## Formação dos grupos

1. Normalizar os horários e ordenar registros cronologicamente.
2. Usar serviço e identificador do alerta como chave.
3. Consultar o grupo mais recente dessa chave.
4. Abrir um grupo se ainda não existe ou se o intervalo desde o último alerta daquele grupo ultrapassou a janela.
5. Acumular quantidade de registros, hosts distintos e maior severidade.
6. Gerar a projeção consolidada, sem alterar os registros.

Em um lote com n registros, a ordenação custa O(n log n) e o agrupamento percorre a lista ordenada. A duração registrada é o intervalo observado entre eventos, não um cálculo automático de indisponibilidade.

## Controles e limites

- Uso restrito ao loopback `127.0.0.1`; não há escuta em interfaces externas.
- Formulários e mutações JSON precisam de token CSRF; origens e cabeçalho Host são validados.
- Dados inseridos em HTML são escapados, e a política de conteúdo limita o carregamento externo.
- As operações recebem dados limitados e validados, não caminhos de arquivo controlados pelo usuário.
- Uma conexão SQLite por operação, com transações de escrita e inserção atômica de lotes.
- Não inclui autenticação de usuários, trilha de auditoria imutável, retenção automática, TLS ou integração com sistemas de monitoramento. Não deve ser exposta para outras máquinas como ferramenta de produção.

## Evolução proposta

Para um próximo ciclo: paginação da lista, filtros interativos dos grupos e métricas, exportação de grupos como CSV, migração de esquema versionada, histórico de alteração e modo multiusuário com autenticação, autorização e auditoria.

Para integração com grandes ambientes, adicionar agregação incremental que não carregue o arquivo inteiro em memória e testar limites de concorrência e volume. A arquitetura atual mantém o núcleo de agrupamento separado de HTTP e SQLite para facilitar essa evolução.
