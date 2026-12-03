# ADR-004: Entrega Manual de Segredos (`one-time reveal`) e Eventos de Segurança via AWS SQS + Outbox

- **Status:** Aceito
- **Data:** 2026-12-02

## Contexto

Ao provisionar ou rotacionar um cliente externo, surge a dúvida sobre como entregar o `client_secret` ao parceiro e como notificar eventos de segurança de forma assíncrona e resiliente, mantendo custo compatível com o Free Tier da AWS.

## Decisão

1. **Entrega de `client_secret` (nunca via mensageria):** o segredo é gerado via `SecureRandom`, persistido apenas como hash forte e retornado **uma única vez** na resposta HTTPS de criação/rotação com `Cache-Control: no-store`. O operador humano entrega o segredo pelo canal seguro da organização (padrão AWS IAM / Stripe / GitHub).
2. **Mensageria exclusivamente para eventos de segurança/auditoria (sem segredos):** eventos como `ClientCreated`, `ClientSecretRotated`, `ClientRevoked` e `AuthFailureSpike` são gravados em tabela de **Transactional Outbox** na mesma transação do PostgreSQL e publicados no **AWS SQS** (com **DLQ** para falhas persistentes).
3. **Escolha do AWS SQS:** oferece 1 milhão de requisições/mês no Free Tier permanente da AWS, zero consumo de RAM na instância EC2, integração nativa com IAM Roles (menor privilégio) e execução local via **LocalStack** (Docker Compose / Testcontainers).

## Alternativas Consideradas

- **Enviar segredo por fila/e-mail:** rejeitado por ampliar a superfície de exposição (segredos retidos em brokers, logs e DLQs).
- **Apache Kafka:** excelente para event streaming de alto volume com replay, porém sem opção gerenciada (MSK) no Free Tier da AWS e pesado em memória para uma EC2 micro. Como a publicação fica atrás de uma *Outbound Port* hexagonal (`SecurityEventPublisher`), trocar ou adicionar Kafka no futuro exige apenas um novo adapter.

## Consequências

- **Positivas:** postura de segurança alinhada a OWASP e boas práticas de mercado; entrega confiável de eventos sem perda em caso de indisponibilidade temporária do broker (Outbox); custo zero na AWS Free Tier.
- **Trade-offs:** entrega do segredo exige ação manual inicial do operador (compensada pela rotação/revogação instantânea no painel).
