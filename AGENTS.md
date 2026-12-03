# AGENTS.md — Secure Route (Java 21 + Spring Boot 4.2.0)

**Documentation router.** Este arquivo é curto de propósito: ele indica **qual guia ler para cada tarefa**. Não carregue todos os guias de uma vez — leia apenas o guia relevante em [`guides/`](guides/) e os ADRs em [`docs/adr/`](docs/adr/). Aplica-se a humanos e agentes de IA que mantêm este projeto.

## Regras de Ouro

- **Java 21 Puro (sem Lombok):** Use `record`, `sealed interface`, pattern matching, `java.time` (`Clock` injetado) e construtores explícitos.
- **Monólito Modular + Hexagonal Pragmático:** Módulos de negócio (`iam`, `eligibility`, `shared`). Dentro de cada módulo, `domain` é 100% Java puro (zero Spring, zero JPA, zero HTTP). `application` só conhece `domain` e *ports*. Fronteiras são verificadas automaticamente por **ArchUnit**.
- **CQRS Pragmático:**
  - **Escrita:** Spring Data JPA em adapters de saída (`*JpaEntity`, `*JpaRepository`), sempre convertendo na borda para modelos de domínio.
  - **Leitura:** `JdbcClient` projetando diretamente em `record` de leitura (`*QueryAdapter`), sem carregar entidades JPA desnecessárias e sem `SELECT *`.
- **Segurança Nativa & Zero Dependências Desnecessárias:**
  - JWT M2M assinado/verificado com **Ed25519 (`EdDSA`) nativo do JDK** (`java.security`) — zero libs JWT de terceiros.
  - **Spring Security** protege o Control Plane (Admin/Frontend + headers OWASP/CORS).
  - **`@SecureRoute` (AOP)** protege o Data Plane B2B M2M (`/api/v1/eligibility/**`), com fail-closed, `401` vs `403` rigorosos e isolamento por tenant.
  - Segredos (`client_secret`) são exibidos **uma única vez** na resposta HTTPS (`Cache-Control: no-store`), armazenados apenas como hash forte, e **nunca** gravados em logs ou enviados por mensageria.
- **Qualidade Determinística (`ub-mode` + `ponytail`):**
  - Menor mudança completa que resolve o problema (YAGNI, zero abstração especulativa).
  - **Cobertura 100% obrigatória (`LINE` = 100% e `BRANCH` = 100% no JaCoCo)** com testes exaustivos de todos os *edge cases* possíveis (nulls, limites exatos, entradas malformadas, ataques OWASP, concorrência).
  - TDD para toda lógica não trivial; `CRAP < 10` (`crapper`), duplicação `< 0.8` (`dryer`), **0 mutantes sobreviventes** (`mutator`).

## Qual guia ler para cada tarefa

- Arquitetura modular, Hexagonal Pragmático, CQRS e regras ArchUnit → [`guides/ARCH.md`](guides/ARCH.md)
- Segurança, Ed25519 JWT nativo, `@SecureRoute`, Spring Security e OWASP → [`guides/SECURITY.md`](guides/SECURITY.md)
- PostgreSQL, Flyway, JPA (escrita) vs `JdbcClient` (leitura) e `JSONB` → [`guides/DATABASE.md`](guides/DATABASE.md)
- Erros padronizados RFC 7807 (`ProblemDetail`), exceções e HTTP status → [`guides/ERRORS.md`](guides/ERRORS.md)
- Estratégia de testes (`*Test` vs `*IT`), Testcontainers, `crapper`, `dryer` e `mutator` → [`guides/TESTS.md`](guides/TESTS.md)
- Convenções de nomenclatura, visibilidade e estilo Java 21 → [`guides/NAMING.md`](guides/NAMING.md)
- Observabilidade (Actuator, Micrometer, Prometheus, OpenTelemetry OTLP) → [`guides/OBSERVABILITY.md`](guides/OBSERVABILITY.md)
- CI/CD, fluxo de branches (`develop`/`homolog`/`main`) e Rulesets do GitHub → [`guides/CICD.md`](guides/CICD.md)
- Porquê de cada decisão arquitetural → [`docs/adr/`](docs/adr/)

## Stack (Resumo)

Java 21 · Spring Boot 4.2.0 · Maven (JAR, `.properties`) · PostgreSQL · Flyway · Spring Data JPA + `JdbcClient` · Spring Security + Spring AOP (`@SecureRoute`) · Ed25519 nativo do JDK · Redis (Fase 3) · AWS SQS + Outbox (Fase 3) · SpringDoc OpenAPI 3 · Actuator / Micrometer / Prometheus / OTLP · ArchUnit · Testcontainers · JaCoCo (100% line & branch) · Spotless.

## Comandos Essenciais

```bash
# Testes rápidos (unitários + ArchUnit — sem Docker)
mvn test

# Verificação completa (formatação + unitários + integração Testcontainers + JaCoCo 100%)
mvn verify

# Formatar código (Palantir Java Format via Spotless)
mvn spotless:apply

# Quality gates determinísticos (ub-mode)
crapper --use-existing-coverage --threshold 10
dryer
mutator --changed
```

## Regras para Agentes

1. **Antes de codificar uma tarefa**, leia o guia correspondente em `guides/`.
2. **Nunca viole o isolamento hexagonal:** `..domain..` não pode importar `org.springframework..` nem `jakarta.persistence..` (verificado por `ArchitectureTest`).
3. **Nunca use Lombok** nem injeção em campo (`@Autowired` em atributo). Use injeção por construtor.
4. **Nunca vaze segredos ou tokens** em logs, exceções, métricas ou mensagens SQS.
5. **Nunca entregue código com cobertura abaixo de 100% (`LINE` e `BRANCH`)** nem deixe *edge cases* sem teste; elimine código morto em vez de burlar cobertura.
6. **Mantenha testes rápidos verdes** (`mvn test`) a cada pequena unidade entregue e valide com `mvn verify`, `crapper`, `dryer` e `mutator` (0 mutantes sobreviventes).
