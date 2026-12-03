# Banco de Dados — PostgreSQL, Flyway, JPA (Escrita) e `JdbcClient` (Leitura)

## Princípios

- **PostgreSQL** é a fonte de verdade transacional (ACID) para clientes IAM, auditoria, regras e checagens de elegibilidade.
- **Flyway** gerencia 100% do schema (`src/main/resources/db/migration/V{N}__{descricao}.sql`).
- `spring.jpa.hibernate.ddl-auto=validate` em produção/testes (nunca `update` ou `create-drop`).
- `spring.jpa.open-in-view=false` sempre desabilitado para impedir queries acidentais na camada web.

## Escrita (Spring Data JPA)

- Entidades JPA (`*JpaEntity`) e repositórios (`*JpaRepository`) ficam em `adapter/outbound/persistence/` e são **package-private** (nunca expostos fora do adapter).
- Nunca expor `*JpaEntity` em controllers, DTOs ou domínio.
- Usar `@Version` (optimistic locking) em agregados mutáveis (ex.: `ApiClientJpaEntity`, `EligibilityRuleJpaEntity`) para evitar *lost updates* em rotações/atualizações concorrentes.
- Preferir `Instant` (`TIMESTAMPTZ` no PostgreSQL) para datas/horas; proibido `java.util.Date` e `Calendar`.

## Leitura (`JdbcClient` — CQRS)

- Queries de leitura, listagens paginadas e consultas de auditoria usam `JdbcClient` com SQL explícito.
- **Nunca usar `SELECT *`** — listar explicitamente as colunas projetadas.
- **Nunca concatenar entrada de usuário em SQL** — usar somente parâmetros nomeados (`:param`).
- Toda listagem exige ordenação determinística (`ORDER BY created_at DESC, id DESC`) e limite máximo de página.

## Padrões PostgreSQL

- **Idempotência:** tabela com constraint `UNIQUE (client_id, idempotency_key)` garante que retries de parceiros não criem registros duplicados.
- **Auditoria:** coluna `metadata JSONB` para contexto estruturado do evento (sem segredos ou tokens).
- **Outbox (Fase 3):** tabela `security_outbox_events` gravada na **mesma transação** da operação de domínio para entrega garantida ao SQS.
