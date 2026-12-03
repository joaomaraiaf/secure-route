# Arquitetura — Monólito Modular + Hexagonal Pragmático + CQRS

## Módulos (Bounded Contexts)

O projeto é organizado por **módulo de negócio** sob `dev.joaofranco.secureroute`:

```text
dev.joaofranco.secureroute/
├── SecureRouteApplication.java
├── shared/                    # Contratos transversais (Clock, ProblemDetail, exceções base, contexto autenticado)
├── iam/                       # Control Plane + Autenticação/Autorização M2M + Auditoria
│   ├── domain/                # Java puro (ZERO Spring, ZERO JPA, ZERO Servlet)
│   ├── application/           # Casos de uso (serviços) + Outbound Ports (interfaces)
│   │   └── port/              # Interfaces de persistência, criptografia, auditoria, eventos
│   └── adapter/
│       ├── inbound/
│       │   ├── web/           # Controllers REST, Request/Response DTOs
│       │   └── aop/           # @SecureRoute e SecureRouteAspect
│       └── outbound/
│           ├── persistence/   # JPA (escrita) + JdbcClient (leitura/CQRS)
│           └── crypto/        # Ed25519 JWT nativo e hash de secrets (JDK)
└── eligibility/               # API interna protegida pelo IAM
    ├── domain/                # Motor puro de regras de elegibilidade
    ├── application/           # Casos de uso + Outbound Ports
    │   └── port/
    └── adapter/
        ├── inbound/web/       # Endpoints protegidos com @SecureRoute
        └── outbound/persistence/ # JPA (escrita) + JdbcClient (leitura/CQRS)
```

## Regras de Dependência (Garantidas por ArchUnit)

1. **`..domain..` é 100% puro:** não importa `org.springframework..`, `jakarta.persistence..`, `jakarta.servlet..`, nem `..application..` ou `..adapter..`.
2. **`..application..` só conhece `..domain..` e `shared`:** nunca importa `..adapter..`, `jakarta.persistence..` nem `jakarta.servlet..`.
3. **Sem *InputPort* burocrático:** o próprio Use Case/Service em `application` é o contrato de entrada (Hexagonal Pragmático — evitamos interfaces com implementação única que só repassam chamadas).
4. **Fronteira entre módulos:** `eligibility` **nunca** acessa `iam.adapter..`, `iam.domain..` ou `iam.application..` diretamente — consome apenas contratos públicos explícitos (`@SecureRoute` e o contexto autenticado em `shared` ou facade pública).
5. **Zero ciclos:** nenhuma dependência circular entre pacotes.

## CQRS Pragmático

- **Escrita (Commands):** passam pelo modelo de domínio puro, validam invariantes e persistem via Outbound Port implementada com **Spring Data JPA** (`*JpaEntity` + `*JpaRepository`, ambos *package-private*).
- **Leitura (Queries):** usam Outbound Port dedicada implementada com **`JdbcClient`**, projetando diretamente em `record` imutável sem instanciar entidades JPA nem acionar lazy loading.

## Fronteira de Transação

- `@Transactional` fica apenas nos adaptadores/casos de uso na borda de aplicação — nunca em controllers e nunca em chamadas internas (*self-invocation*).
- Operações de escrita críticas (ex.: checagem de elegibilidade) são **idempotentes** via chave explícita + constraint única no banco.
