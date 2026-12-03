# ADR-002: Monólito Modular, Hexagonal Pragmático, CQRS de Leitura e Java 21 Puro (sem Lombok)

- **Status:** Aceito
- **Data:** 2026-12-02

## Contexto

Projetos Spring frequentemente misturam entidades JPA diretamente em controllers, acoplam regras de negócio a anotações de framework e sofrem com consultas N+1 e testes lentos que exigem subir o contexto inteiro do Spring. Por outro lado, implementações burocráticas de Arquitetura Hexagonal criam dezenas de interfaces com implementação única que adicionam cerimônia sem benefício real.

## Decisão

1. **Monólito Modular:** separar por bounded context (`iam`, `eligibility`, `shared`), impedindo acesso interno cruzado entre módulos via **ArchUnit**.
2. **Hexagonal Pragmático:** manter `..domain..` 100% livre de Spring/JPA/Servlet e `..application..` livre de `..adapter..`. Usar *Outbound Ports* onde há fronteira real (persistência, criptografia, relógio, auditoria, mensageria), sem criar *InputPorts* redundantes quando o próprio serviço de aplicação já define o contrato.
3. **CQRS Pragmático:** usar **Spring Data JPA** na escrita (aproveitando tracking, `@Version` e persistência de agregados) e **`JdbcClient`** na leitura (SQL explícito projetando direto em `record`, sem N+1 nem overhead de Hibernate).
4. **Java 21 Puro sem Lombok:** usar `record`, `sealed interface`, pattern matching e construtores explícitos, evitando geração implícita de bytecode, armadilhas de `@Data` em JPA e ruído em JaCoCo/`crapper`/`mutator`.

## Consequências

- **Positivas:** núcleo de domínio testável em milissegundos (ideal para TDD e `mutator`); fronteiras verificadas automaticamente em build via ArchUnit; código 100% explícito e fácil de ler em code review.
- **Trade-offs:** exige mapeamento explícito entre modelos de domínio e entidades JPA na borda de persistência — custo pequeno para um número controlado de agregados e amplamente compensado pelo desacoplamento.
