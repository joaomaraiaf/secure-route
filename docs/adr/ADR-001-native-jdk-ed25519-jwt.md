# ADR-001: JWT Nativo do JDK com Ed25519 (`EdDSA`) sem Bibliotecas JWT Externas

- **Status:** Aceito
- **Data:** 2026-12-02

## Contexto

O módulo de IAM precisa emitir e verificar tokens JWT para clientes externos (M2M) consumirem APIs internas. Bibliotecas de terceiros para JWT e soluções externas completas (como Keycloak) aumentam a superfície de ataque de *supply chain*, adicionam custo operacional de infraestrutura e frequentemente trazem complexidade desnecessária para um módulo M2M focado.

## Decisão

Implementar a emissão e verificação de JWT **100% com a API criptográfica nativa do JDK 21** (`java.security.Signature.getInstance("Ed25519")`, `KeyPairGenerator`, `KeyFactory`, `Base64.getUrlEncoder()/getUrlDecoder()`) usando **Ed25519 (`EdDSA`, RFC 8037)**, com:

- Header estrito contendo `alg=EdDSA`, `typ=JWT` e `kid` (para rotação de chaves).
- Rejeição explícita de qualquer algoritmo diferente de `EdDSA` (elimina `alg: none` e ataques de confusão de algoritmo).
- Validação rigorosa de `iss`, `aud`, `sub`, `iat`, `nbf`, `exp` (via `Clock` injetado) e `ver` (`token_version`).
- Exposição de chave pública via `/.well-known/jwks.json`.

## Alternativas Consideradas

1. **Keycloak / IdP externo:** ótimo para SSO corporativo completo, mas pesado em RAM/infraestrutura e fora do objetivo de controle total com zero dependência externa.
2. **JJWT / Auth0 java-jwt:** convenientes, mas introduzem dependência externa exatamente no componente mais crítico de segurança.
3. **HMAC-SHA256 (`HS256`):** mais simples, porém simétrico — exige compartilhar o mesmo segredo com qualquer serviço verificador. Com **Ed25519**, somente o emissor detém a chave privada; verificadores usam apenas a chave pública.

## Consequências

- **Positivas:** zero dependência externa de JWT; assinatura rápida, determinística e resistente a vazamento de chave verificadora; domínio total sobre cada validação criptográfica; compatível com JWKS.
- **Trade-offs:** somos responsáveis por implementar e testar rigorosamente parsing, validação de claims e rotação de `kid` — mitigado por TDD estrito, testes de ataque OWASP e mutation testing (`mutator`).
