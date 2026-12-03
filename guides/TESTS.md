# Estratégia de Testes e Quality Gates

## Separação Surefire vs. Failsafe

| Sufixo | Plugin | Escopo | Requer Docker? | Comando |
| --- | --- | --- | --- | --- |
| `*Test.java` | Maven Surefire | Testes unitários puros (domínio, crypto, política) + **ArchUnit** | Não | `mvn test` |
| `*IT.java` | Maven Failsafe | Testes de integração ponta a ponta com **Testcontainers** (PostgreSQL, Redis, LocalStack) + `RestTestClient` | Sim | `mvn verify` |

Todos os `*IT.java` devem ser anotados com `@Tag("integration")` e `@Tag("no-mutate")` para que o `mutator` rode apenas a suíte rápida de unidade (`mvn -q test -DexcludeTags=no-mutate`).

## Regras de Teste (`ub-mode` + `testing-strategy`)

1. **Testar comportamento, não implementação:** chamar o código como seu consumidor chama e verificar o resultado observável.
2. **TDD na lógica de domínio e segurança:** escrever o teste falhando antes da implementação, ver falhar pelo motivo certo e implementar o mínimo para passar.
3. **Sem H2:** testes de persistência e integração rodam contra **PostgreSQL real via Testcontainers**, garantindo fidelidade de Flyway, constraints e `JSONB`.
4. **Testes explícitos de segurança (OWASP):**
   - Token ausente, prefixo inválido, assinatura adulterada, `alg: none`, token expirado, `nbf` futuro, `iss`/`aud` errados, cliente revogado → `401`.
   - Cliente válido sem role suficiente → `403`.
   - Parceiro A tentando ler/alterar recurso do Parceiro B → `404` (isolamento de tenant).
5. **Relógio determinístico:** injetar `java.time.Clock` em tudo que depende de tempo (expiração de JWT, janela de rotação, timestamps) — zero `Thread.sleep` em testes.
6. **Cobertura 100% (LINE + BRANCH) e Edge Cases exaustivos:**
   - O gate do JaCoCo exige **100% de cobertura de linhas e 100% de branches** (excluindo apenas `*Application.class`).
   - Sempre cobrir casos extremos: `null`, strings vazias/em branco, caracteres de controle/Unicode, limites exatos de fronteira (`exp == now`, `nbf == now`, `skew` exato de 30s vs 31s), coleções vazias/duplicadas/imutáveis, concorrência (`@Version`), payload truncado/malformado/Base64 inválido, chaves trocadas, `kid` desconhecido, revogação e rotação.
   - Se um branch não pode ser alcançado, ele é código morto e deve ser removido (nunca silenciado com exclusões arbitrárias).

## Quality Gates Determinísticos

```bash
# 1. Formatação (Palantir Java Format)
mvn spotless:check

# 2. Testes unitários + ArchUnit
mvn test

# 3. Verificação completa + JaCoCo (100% LINE + 100% BRANCH)
mvn verify

# 4. Complexidade x Cobertura (CRAP < 10 por método)
crapper --use-existing-coverage --threshold 10

# 5. Duplicação estrutural (< 0.8)
dryer

# 6. Mutation testing (matar sobreviventes nos arquivos alterados)
mutator --changed
```
