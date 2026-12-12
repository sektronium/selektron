> **Archival Note (Language & Publication Status):** This directory preserves the unpublished Phase 7.5/7.6 public-proof dossiers in their original Portuguese as authored. The primary English product, technical, scientific, and business documentation lives in `README.md`, `docs/EXECUTIVE_BRIEF.md`, `docs/LIMITS.md`, `docs/SCOREBOARD.md`, `docs/PHILOSOPHY.md`, and `docs/INTEGRATIONS.md`. The executable Rust suite (`cargo test -p selektron-core --test diferenciais`) runs offline in all environments.

# Prova pública — preparada, NÃO publicada (Fase 7.5/7.6)

Material preparado em sandbox local em 2026-12-11, por ordem do João,
**sem publicação, sem submissão e sem contato externo**. Publicar a
suíte (7.5) e submeter a proposta de extensão (7.6) são a decisão (c)
do adendo de integração — ordem nomeada, item a item.

| Arquivo | O que é |
|---|---|
| `DIFERENCIAIS.md` | Suíte de diferenciais: 34 casos executados (D-01..D-34) + casos só documentados, fora do placar |
| `OWASP-MCP-TOP10.md` | Mapeamento item a item com tabela de rastreio alegação → caso executável ou limite |
| `COMPARACAO.md` | Alternativas só de documentação pública conhecida, declarada como tal |
| `EXTENSAO-PIN-POR-FERRAMENTA.md` | Desenho da extensão Experimental de pin por ferramenta (7.6) |
| `PROPOSTA-EXTENSAO.md` | Texto da proposta pronto para submissão — **não submetido** |

Regras aplicadas a todo o material: denominadores ao lado dos números;
o que não foi executado localmente está marcado "documentado, não
executado" e nunca entra no placar executado; nenhuma capacidade de
terceiro é afirmada além de documentação conhecida citada com data ou
com incerteza declarada; ausência numa linha de comparação não prova
ausência de capacidade.

Comando único da suíte executável (offline, da raiz do workspace):

```
cargo test -p selektron-core --test diferenciais
```
