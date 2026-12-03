# Segurança — IAM Nativo, `@SecureRoute`, Spring Security e OWASP

## Separação de Fronteiras (Control Plane vs. Data Plane)

| Camada | Escopo | Mecanismo |
| --- | --- | --- |
| **Control Plane** | Painel Admin (`/api/v1/iam/clients/**`, `/api/v1/iam/audit-events/**`) | **Spring Security** (`SecurityFilterChain`, CORS estrito, headers OWASP) |
| **Token Issuance** | Emissão de JWT M2M (`POST /api/v1/iam/tokens`) | Autenticação por `client_id` + `client_secret` + Rate Limit (Fase 3) |
| **Data Plane B2B** | API protegida (`/api/v1/eligibility/**`) | **`@SecureRoute` + Spring AOP** validando JWT Ed25519 nativo |
| **Discovery Pública** | `/.well-known/jwks.json`, `/actuator/health` | Pública somente para leitura de chave pública / health |

## Criptografia 100% Nativa do JDK (Sem Libs JWT de Terceiros)

- **Assinatura JWT:** **Ed25519 (`EdDSA`, RFC 8037)** via `java.security.Signature.getInstance("Ed25519")` e `KeyFactory.getInstance("Ed25519")`.
- **Header obrigatório:** `{"alg":"EdDSA","typ":"JWT","kid":"<key-id>"}`. Rejeitar qualquer token com `alg != "EdDSA"` (proteção contra `alg: none` e *algorithm confusion*).
- **Claims obrigatórias verificadas:** `iss`, `aud`, `sub` (`client_id`), `iat`, `nbf`, `exp`, `jti`, `roles`, `ver` (`token_version`). Clock skew máximo tolerado: `30s`.
- **Rotação de chaves (`kid`):** suportar conjunto de chaves públicas ativas por `kid` para permitir rotação sem downtime.
- **Hash de `client_secret`:** geração com `SecureRandom` (>= 32 bytes de entropia), armazenamento apenas como hash forte (`PBKDF2WithHmacSHA512` nativo do JDK ou `PasswordEncoder` Argon2id/BCrypt) e verificação em **tempo constante** (`MessageDigest.isEqual`).

## Política de Segredos

1. `client_secret` é retornado **uma única vez** na resposta HTTPS de criação/rotação com header `Cache-Control: no-store`.
2. Entrega ao parceiro é feita **manualmente** pelo operador via canal seguro da organização.
3. **Nunca** gravar `client_secret`, chave privada Ed25519 ou JWT completo em logs, exceções, banco de auditoria ou mensagens SQS.

## Regras OWASP API Top 10 Obrigatórias

- **API1 (BOLA / IDOR):** toda consulta/escrita em `eligibility` filtra pelo `clientId` extraído do token autenticado — nunca confiar em `clientId` enviado no body ou query string.
- **API2 (Broken Authentication):** `401 Unauthorized` para token ausente, malformado, assinatura inválida, expirado ou cliente revogado; mensagens de erro genéricas (não revelar se o `client_id` existe).
- **API4 (Resource Consumption):** paginação com limite máximo rígido e rate limiting distribuído no Redis (Fase 3).
- **API5 (Broken Function Level Authorization):** **fail-closed** — `403 Forbidden` quando o cliente está autenticado mas não possui a role exigida pela `@SecureRoute`.
- **Headers HTTP:** `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
