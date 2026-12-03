# Tratamento de Erros — RFC 7807 (`ProblemDetail`)

## Formato Padrão

Todas as respostas de erro da API seguem **RFC 7807 (`application/problem+json`)** usando o `ProblemDetail` nativo do Spring Framework, centralizado em um `@RestControllerAdvice`:

```json
{
  "type": "https://secureroute.joaofranco.dev/problems/access-denied",
  "title": "Forbidden",
  "status": 403,
  "detail": "Authenticated client does not have permission for this route.",
  "instance": "/api/v1/eligibility/rules",
  "timestamp": "2026-12-02T21:00:00Z",
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

## Mapeamento de Status HTTP

| Situação | HTTP Status | Regra |
| --- | --- | --- |
| Validação de entrada (`@Valid`, formato inválido) | `400 Bad Request` | Retornar lista enxuta `errors` (`field`, `message`) |
| Credenciais inválidas, token ausente, malformado, expirado, assinatura inválida ou cliente revogado | `401 Unauthorized` | Mensagem genérica (não vazar motivo interno sensível nem existência de `client_id`) |
| Cliente autenticado sem a role exigida pela `@SecureRoute` | `403 Forbidden` | Diferenciar explicitamente de `401` |
| Recurso inexistente **ou pertencente a outro tenant** | `404 Not Found` | Anti-IDOR: não confirmar existência de recurso de outro parceiro |
| Violação de unicidade ou conflito de idempotência/versão (`@Version`) | `409 Conflict` | Indicar conflito sem expor nome de constraint SQL |
| Regra de negócio violada | `422 Unprocessable Content` | Código estável de erro de domínio |
| Rate limit excedido (Fase 3) | `429 Too Many Requests` | Incluir header `Retry-After` |
| Erro inesperado | `500 Internal Server Error` | Logar stacktrace com `traceId`, **nunca** devolver stacktrace ao cliente |

## Hierarquia de Exceções

- Exceções de domínio ficam no pacote `domain` (Java puro, sem importar `HttpStatus`!).
- A tradução `DomainException -> HTTP Status + ProblemDetail` acontece exclusivamente na camada web (`GlobalExceptionHandler`).
