# CI/CD, Branches e Governança no GitHub

## Fluxo de Branches (Promoção por Ambiente)

```text
feat/* | fix/* | fase-* ──(Squash PR)──► develop ──(Merge PR)──► homolog ──(Merge PR)──► main
                                           ▲                       ▲                       ▲
hotfix/* ──────────────────────────────────┴───────────────────────┴───────────────────────┘
```

- **Branches permanentes protegidas:** `main`, `homolog`, `develop` (não podem ser deletadas nem receber force-push ou push direto).
- **Regras de promoção (validadas pelo job obrigatório `Branch Policy`):**
  - `→ develop`: `feat/*`, `fix/*`, `chore/*`, `docs/*`, `refactor/*`, `test/*`, `ci/*`, `fase-*`, `hotfix/*`, `dependabot/*`.
  - `→ homolog`: somente `develop` ou `hotfix/*`.
  - `→ main`: somente `homolog` ou `hotfix/*`.
- **Estratégia de merge:**
  - `feature → develop`: **Squash and merge** (histórico limpo).
  - `develop → homolog` e `homolog → main`: **Create a merge commit** (evita divergência de SHAs e conflitos artificiais entre ambientes).

## Workflows em `.github/workflows/`

1. **`pr-governance.yml`:** `Branch Policy`, `Conventional PR Title` e `Dependency Review` (CVE `HIGH`/`CRITICAL`).
2. **`ci.yml`:** `mvn -B verify` (Spotless + ArchUnit + `*Test` + `*IT` + JaCoCo 100% LINE/BRANCH), resumo JaCoCo no PR, `crapper` (`CRAP < 10`), `dryer` (`< 0.8`), e `mutator` nos arquivos Java alterados no PR (`0` sobreviventes).
3. **`security.yml`:** CodeQL SAST (`security-extended`), Trivy (`vuln,misconfig,secret`) e Gitleaks.
4. **`cd.yml`:** empacotamento imutável do JAR + checksum SHA-256 + promoção nos GitHub Environments (`development`, `homolog`, `production` — deploy AWS conectado na Fase 4 via GitHub OIDC).

## Configuração de Rulesets no GitHub

Os arquivos prontos para importação em 1 clique ficam em `docs/github/rulesets/` (`main.json`, `homolog.json`, `develop.json`). Veja o passo a passo completo em [`docs/github-rulesets.md`](../docs/github-rulesets.md).
