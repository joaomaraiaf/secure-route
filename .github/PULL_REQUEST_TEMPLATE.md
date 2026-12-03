## Resumo & Motivação
<!-- O que mudou e por que essa mudança é necessária? -->

## Tipo de Mudança
- [ ] `feat` — Nova funcionalidade
- [ ] `fix` — Correção de bug
- [ ] `refactor` — Refatoração sem mudança de comportamento
- [ ] `docs` — Documentação / ADRs / Guides
- [ ] `ci` / `chore` — Pipeline, dependências ou manutenção
- [ ] `hotfix` — Correção urgente em produção

## Fluxo de Promoção
- [ ] `feature/*` ou `fase-*` → `develop` *(usar **Squash and merge**)*
- [ ] `develop` → `homolog` *(usar **Create a merge commit**)*
- [ ] `homolog` ou `hotfix/*` → `main` *(usar **Create a merge commit**)*

## Checklist de Qualidade & Segurança
- [ ] `mvn verify` verde localmente (Spotless, ArchUnit, `*Test`, `*IT`)
- [ ] Cobertura **100% `LINE` + 100% `BRANCH`** no JaCoCo (incluindo *edge cases*)
- [ ] `crapper` (`CRAP < 10`), `dryer` (`0` duplicações) e `mutator` (`0` mutantes sobreviventes)
- [ ] Nenhum segredo, token ou chave privada exposto em código, logs ou testes
- [ ] Regras OWASP aplicáveis verificadas (isolamento de tenant, `401` vs `403`, validação na fronteira)
- [ ] ADR / `guides/` atualizado se houve decisão arquitetural nova
