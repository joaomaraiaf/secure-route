# Secure Route

Módulo de **IAM B2B (Machine-to-Machine)** e **API de Elegibilidade** em **Java 21 + Spring Boot 4.2.0**, projetado com foco em segurança nativa (mínimo de dependências externas), arquitetura hexagonal pragmática, observabilidade e entrega ponta a ponta na AWS.

> **Origem do projeto:** Evolução arquitetural de uma camada real de proteção de rotas criada para permitir que clientes externos consumam APIs internas sem depender de plataformas IAM pesadas (como Keycloak) ou bibliotecas JWT de terceiros — extraindo o máximo que o próprio JDK 21 e o ecossistema Spring oferecem nativamente.

---

## Arquitetura em Alto Nível

```mermaid
flowchart LR
    Admin["Admin Console (Frontend)"] -->|Spring Security| AdminAPI["IAM Admin API (/api/v1/iam/clients)"]
    Partner["Cliente Externo (B2B)"] -->|client_credentials| TokenAPI["Token API (/api/v1/iam/tokens)"]
    Partner -->|Bearer Ed25519 JWT| AOP["@SecureRoute (Spring AOP)"]
    AOP --> EligibilityAPI["Eligibility API (/api/v1/eligibility/**)"]

    subgraph Core["Hexagonal Core (Java 21 Puro)"]
        IAMDomain["iam.domain + application"]
        EligDomain["eligibility.domain + application"]
    end

    AdminAPI --> IAMDomain
    TokenAPI --> IAMDomain
    AOP --> IAMDomain
    EligibilityAPI --> EligDomain

    IAMDomain --> PG[("PostgreSQL (JPA Write + JdbcClient Read)")]
    IAMDomain --> Crypto["JDK Ed25519 + PBKDF2"]
    IAMDomain -. "Fase 3" .-> Redis[("Redis (Rate Limit + Revocation Cache)")]
    IAMDomain -. "Fase 3 (Outbox)" .-> SQS["AWS SQS + DLQ (Security Events)"]
    EligDomain --> PG
```

---

## Pilares de Engenharia

- **Java 21 Puro (sem Lombok):** `record`, `sealed interface`, pattern matching, `Clock` injetado e zero mágica de geração de bytecode.
- **Criptografia 100% Nativa do JDK:** JWT assinado/verificado com **Ed25519 (`EdDSA`)** via `java.security` (suporte a `kid` para rotação e JWKS) e secrets com hash forte + comparação em tempo constante.
- **Monólito Modular + Hexagonal Pragmático + CQRS:** Domínio livre de framework garantido automaticamente por **ArchUnit**; escrita via Spring Data JPA e leitura via `JdbcClient`.
- **Fronteira Clara de Segurança:** **Spring Security** no Control Plane (Admin/Frontend + headers OWASP/CORS) e **`@SecureRoute` (AOP)** no Data Plane B2B M2M, com testes explícitos contra falhas do **OWASP API Top 10** (BOLA/IDOR, token tampering, revogação, brute force).
- **Qualidade Verificada por Máquina:** Spotless (Palantir Java Format), ArchUnit, Testcontainers (PostgreSQL / Redis / LocalStack), JaCoCo (`100%` line & branch), `crapper` (`CRAP < 10`), `dryer` (duplicação `< 0.8`), `mutator` (mutation testing com zero sobreviventes) e pipelines de segurança (**CodeQL, Trivy, Gitleaks**).

---

## Documentação & Decisões

- [`AGENTS.md`](AGENTS.md) — Mapa rápido da arquitetura e comandos para humanos e agentes.
- [`guides/`](guides/) — Guias técnicos focados (Arquitetura, Segurança, Banco de Dados, Erros RFC 7807, Testes, Nomenclatura e Observabilidade).
- [`docs/adr/`](docs/adr/) — *Architecture Decision Records* explicando o **porquê** de cada escolha técnica.

---

## Como Rodar

### Pré-requisitos
- **Java 21** (OpenJDK 21)
- **Maven 3.9+**
- **Docker** (para `compose.yaml` e testes de integração `*IT` com Testcontainers)

### Comandos

```bash
# 1. Testes rápidos (unitários + ArchUnit — não requer Docker)
mvn test

# 2. Subir infraestrutura local (PostgreSQL, Redis, LocalStack SQS)
docker compose up -d

# 3. Subir infraestrutura + stack de observabilidade (Grafana LGTM: Prometheus/Tempo/Loki)
docker compose --profile observability up -d

# 4. Rodar verificação completa (Spotless + unitários + integração + JaCoCo)
mvn verify
```

---

## Roadmap de Entregas

- [x] **Fase 0 — Fundação:** Estrutura modular, `AGENTS.md`, `guides/`, `docs/adr/`, Maven + Spring Boot 4.2.0, ArchUnit, `compose.yaml`, pipelines CI & Segurança.
- [ ] **Fase 1 — Core IAM & `@SecureRoute`:** JWT Ed25519 nativo, gestão/rotação/revogação de clientes, `@SecureRoute` AOP, Spring Security (Admin), Flyway + PostgreSQL, `ProblemDetail` RFC 7807, Testcontainers + `crapper`/`dryer`/`mutator`.
- [ ] **Fase 2 — API de Elegibilidade:** Regras puras de domínio, idempotência, isolamento por tenant (anti-IDOR), trilha de auditoria (`JSONB`) e OpenAPI 3.
- [ ] **Fase 3 — Escala & Assincronismo:** Redis (rate limiting distribuído + cache de revogação) + AWS SQS com Transactional Outbox e DLQ.
- [ ] **Fase 4 — Observabilidade & AWS:** Métricas customizadas Prometheus/OTLP, logs JSON estruturados, Docker hardened, Terraform e deploy na AWS via GitHub OIDC.
