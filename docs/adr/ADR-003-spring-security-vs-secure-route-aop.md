# ADR-003: Fronteira entre Spring Security (Control Plane) e `@SecureRoute` AOP (Data Plane M2M)

- **Status:** Aceito
- **Data:** 2026-12-02

## Contexto

O sistema precisa atender dois públicos distintos:
1. **Operadores humanos / Admin Console (Frontend):** gerenciam clientes externos, rotacionam/revogam segredos, configuram regras e consultam auditoria.
2. **Sistemas parceiros externos (B2B / M2M):** trocam `client_credentials` por um JWT Ed25519 curto e consomem a API de elegibilidade (`/api/v1/eligibility/**`).

Usar dois mecanismos sobrepostos sem fronteira clara geraria ambiguidade de segurança e falhas de autorização.

## Decisão

Definir fronteiras explícitas e complementares:

- **Spring Security** governa:
  - Hardening HTTP global para **toda** a aplicação (headers OWASP: `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CORS estrito e sessão stateless).
  - Autenticação e autorização do **Control Plane** (`/api/v1/iam/clients/**`, `/api/v1/iam/audit-events/**`).
- **`@SecureRoute` + Spring AOP (`@Aspect`)** governa:
  - Autorização declarativa M2M no **Data Plane** (`/api/v1/eligibility/**`), validando o token `Bearer` Ed25519, status/revogação do cliente e roles exigidas pela rota, populando o contexto imutável `AuthenticatedClient` (limpo no `finally`) e garantindo separação estrita `401 Unauthorized` vs. `403 Forbidden`.

## Consequências

- **Positivas:** reaproveita o hardening HTTP maduro do Spring Security sem reinventar filtros básicos, enquanto mantém a camada `@SecureRoute` limpa, declarativa, testável e fiel à proposta original do projeto.
- **Trade-offs:** desenvolvedores devem respeitar a convenção de que toda rota em `/api/v1/eligibility/**` exige `@SecureRoute` — regra reforçada automaticamente por teste **ArchUnit** (fail-closed em tempo de build!).
