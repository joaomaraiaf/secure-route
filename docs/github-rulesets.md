# Passo a Passo — Configuração no GitHub (`joaomaraiaf/secure-route`)

## 1. Criar o repositório no GitHub
1. Acesse **https://github.com/new**.
2. Nome do repositório: **`secure-route`** (público — habilita GitHub Actions gratuito ilimitado, CodeQL e Dependency Review!).
3. **Não** marque "Add a README", ".gitignore" nem "license" (já temos o histórico local pronto).

## 2. Conectar o remoto e fazer o push inicial das 3 branches

```bash
git remote add origin https://github.com/joaomaraiaf/secure-route.git
git push -u origin main develop homolog
```

> **Dica:** faça o push inicial **antes** de ativar os Rulesets, porque depois dos Rulesets ativos nenhum push direto para `main`, `homolog` ou `develop` será permitido (apenas via Pull Request).

## 3. Ativar Segurança Nativa do GitHub
Em **Settings → Code security** (ou *Security & analysis*):
- Ative **Dependency graph**
- Ative **Dependabot alerts** e **Dependabot security updates**
- Ative **Secret scanning** e **Push protection**

## 4. Importar os 3 Repository Rulesets (1 clique cada!)
Em **Settings → Rules → Rulesets → New ruleset → Import a ruleset**, importe os 3 arquivos versionados neste repositório:
1. [`docs/github/rulesets/main.json`](github/rulesets/main.json)
2. [`docs/github/rulesets/homolog.json`](github/rulesets/homolog.json)
3. [`docs/github/rulesets/develop.json`](github/rulesets/develop.json)

Cada Ruleset bloqueia deleção, bloqueia force-push, exige Pull Request com conversas resolvidas, impõe o método de merge correto (`merge` em `main`/`homolog`, `squash`/`merge` em `develop`) e exige os 7 status checks obrigatórios verdes:
- `Branch Policy`
- `Conventional PR Title`
- `Dependency Review`
- `Build, Test, ArchUnit & Quality Gates`
- `CodeQL SAST (Java)`
- `Trivy Dependency & Misconfig Scan`
- `Gitleaks Secret Scan`

> **Nota sobre `required_approving_review_count: 0`:** como você desenvolve sozinho no portfólio, o GitHub não permite aprovar o próprio PR. Deixar `0` com todos os 7 checks obrigatórios + `bypass_actors: []` garante que você nunca precise burlar as regras para mergear seu próprio PR. Quando trabalhar em time, basta subir para `1` e habilitar `require_code_owner_review: true`.

## 5. Criar os GitHub Environments (CD)
Em **Settings → Environments**, crie 3 ambientes:
1. **`development`** — deployment branch: somente `develop`
2. **`homolog`** — deployment branch: somente `homolog`
3. **`production`** — deployment branch: somente `main` + marque **Required reviewers** e adicione **`joaomaraiaf`** (aprovação manual obrigatória antes de subir para produção!)

## 6. Testar tudo na prática (Smoke Test da Esteira!)
1. Crie uma branch de trabalho a partir da `develop`:
   ```bash
   git checkout develop
   git checkout -b fase-01-unidade-1-3
   ```
2. Se quiser testar a trava da `Branch Policy`, abra um PR de teste de `fase-01-unidade-1-3` para `main` — o check **`Branch Policy`** vai falhar em ~5s bloqueando o merge!
3. Mude o base do PR para `develop` (com título Conventional Commits, ex.: `feat(iam): add client persistence and use cases`) e veja os 7 checks ficarem verdes!
