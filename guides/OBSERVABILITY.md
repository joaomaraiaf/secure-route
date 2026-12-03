# Observabilidade — Actuator, Micrometer, Prometheus e OpenTelemetry

## Pilares

1. **Health & Readiness:** Spring Boot Actuator expondo `/actuator/health` (com `liveness` e `readiness` probes para container/AWS) e `/actuator/info` (build info).
2. **Métricas (Micrometer + Prometheus + OTLP):**
   - Endpoint `/actuator/prometheus` (restrito à rede interna/admin em produção).
   - Métricas customizadas de negócio/IAM com baixa cardinalidade (nunca usar `client_id` ilimitado ou `traceId` como tag!):
     - `secureroute.iam.tokens.issued.total` (`outcome=success|invalid_credentials|revoked`)
     - `secureroute.iam.route.authorizations.total` (`outcome=allowed|unauthorized|forbidden`, `route_role=...`)
     - `secureroute.eligibility.checks.total` (`decision=eligible|ineligible`)
3. **Tracing Distribuído (OpenTelemetry):**
   - `spring-boot-starter-opentelemetry` exportando traces/métricas via OTLP (desabilitado em testes unitários, ativo via `compose.yaml --profile observability` com Grafana LGTM).
4. **Logs Estruturados:**
   - Em produção: JSON estruturado (suporte nativo do Spring Boot `logging.structured.format.console=ecs` ou `logstash`) com `traceId` e `spanId` correlacionados.
   - **Regra absoluta:** nunca logar `Authorization` header, JWT, `client_secret`, senhas ou chaves privadas.

## Stack Local

```bash
# Sobe Postgres + Redis + LocalStack + Grafana LGTM (Prometheus, Tempo, Loki, Grafana na porta 3000)
docker compose --profile observability up -d
```
