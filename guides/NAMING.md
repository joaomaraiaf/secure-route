# Nomenclatura e Estilo Java 21

## Java 21 Puro (Sem Lombok)

- Use `record` para Value Objects, Commands, Queries, DTOs HTTP e Eventos.
- Use `sealed interface` para resultados/estados fechados do domínio (ex.: `AuthorizationDecision` = `Allowed | Denied`).
- Valide invariantes no construtor compacto do `record` para tornar **estados ilegais irrepresentáveis**.
- Injeção de dependência exclusivamente via construtor (proibido `@Autowired` em campo).
- Classes de infraestrutura (controllers, entidades JPA, repositórios, mappers, testes JUnit) devem ser **package-private** sempre que possível.

## Convenções de Sufixos

| Camada / Papel | Convenção | Exemplo |
| --- | --- | --- |
| Value Object / Modelo de Domínio | Nome do domínio (`record` ou classe) | `ClientId`, `ApiClient`, `Role`, `TokenClaims` |
| Exceção de Domínio | `*Exception` | `InvalidCredentialsException`, `ClientRevokedException` |
| Caso de Uso (Application Service) | `*Service` ou verbo+substantivo `*UseCase` | `IssueTokenService`, `AuthorizeRequestService` |
| Outbound Port (escrita/serviço) | Papel sem prefixo `I` | `ApiClientRepository`, `TokenCodec`, `SecretHasher` |
| Outbound Port (leitura CQRS) | `*QueryPort` | `ApiClientQueryPort`, `AuditEventQueryPort` |
| Adapter Web (Controller) | `*Controller` | `TokenController`, `EligibilityCheckController` |
| DTO HTTP | `*Request` / `*Response` | `IssueTokenRequest`, `IssueTokenResponse` |
| Entidade JPA | `*JpaEntity` | `ApiClientJpaEntity` |
| Repositório Spring Data JPA | `*JpaRepository` | `ApiClientJpaRepository` |
| Adapter Persistência Escrita | `*PersistenceAdapter` | `ApiClientPersistenceAdapter` |
| Adapter Persistência Leitura | `*JdbcQueryAdapter` | `AuditEventJdbcQueryAdapter` |
| Configuração Spring | `*Config` | `SecurityConfig`, `IamConfig` |
| Teste Unitário / ArchUnit | `*Test` | `NativeEd25519JwtCodecTest`, `ArchitectureTest` |
| Teste de Integração | `*IT` | `TokenFlowIT`, `EligibilityIsolationIT` |

## Formatação

- Formatador automático: **Spotless + Palantir Java Format** (`mvn spotless:apply`).
- Sem imports não utilizados, sem `wildcard imports` (`*`) em código de produção.
- Comentários apenas para explicar o **porquê** que o código não consegue expressar.
