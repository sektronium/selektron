# Comparação com alternativas — só documentação pública conhecida

**Estado: preparada, NÃO publicada** (publicação = decisão (c) do dono).
Preparada em 2026-12-11 em sandbox local.

## Regras desta comparação (ler antes da tabela)

- **Nenhuma alternativa foi executada, instalada ou testada** para este
  documento (0/3 executadas). Tudo abaixo é documentação pública
  conhecida pelo autor desta preparação, declarada como tal, com data
  quando conhecida e incerteza quando não.
- **Ausência numa linha não prova ausência de capacidade.** Célula vazia
  ou "não confirmado" significa que esta preparação não confirmou na
  documentação conhecida — não que a ferramenta não faça.
- Capacidade de terceiro nunca é afirmada além da documentação citada;
  antes de publicar, cada célula deve ser conferida na fonte primária
  atual da ferramenta, com data da conferência.
- O selektron entra na tabela só com o que a suíte de diferenciais
  executou (34/34 casos, `DIFERENCIAIS.md`) ou com limite declarado —
  o mesmo padrão exigido dos outros, aplicado a si.

## As alternativas, como conhecidas

### agentgateway

Gateway em Rust hospedado pela AAIF/Linux Foundation, com processador
de guardrail remoto via gRPC (ExtMCP: `CheckRequest`/`CheckResponse`,
inspirado no `ext_authz` do Envoy). Fonte desta preparação: o documento
de estratégia de 2026-12-11 e o roteiro da Fase 7 dele derivado
(`ext_mcp.proto` de 2026-12-10, conforme o roteiro) — **não executado**
nesta frente; comportamento do gateway (remoção em `tools/list`, ordem
de processadores, `failureMode: FailClosed` como padrão, timeout padrão
de ~10 s) é conforme essa documentação citada, a validar por execução.
Papel na arquitetura: é o **tráfego**, não o motor de decisão — o
selektron se propõe a rodar atrás dele como servidor ExtMCP, não a
substituí-lo. Comparar os dois como concorrentes diretos seria erro de
categoria, declarado aqui.

### mcp-scan

Ferramenta open source da Invariant Labs para escanear servidores MCP
(conhecimento do autor, documentação pública conhecida até 2026-12;
versão e data exatas não confirmadas nesta preparação). Conforme essa
documentação conhecida: analisa descrições de ferramentas em busca de
tool poisoning/prompt injection, detecta mudanças de definição (rug
pull) por comparação de hash entre escaneamentos e analisa fluxos
tóxicos entre ferramentas (dado privado + conteúdo não confiável +
canal de saída) com análise de fluxo. **Não executado** aqui; nenhuma
dessas capacidades foi medida por nós. Diferença de desenho alegada
pelo selektron (e só isso): decisão determinística sobre os bytes crus
com parser estrito e negação de ambiguidade (D-01..D-04) e regras de
reticulado declaradas para fluxo, em vez de nota/classificador — a
comparação de eficácia exigiria execução dos dois sobre o mesmo corpus,
que não foi feita (0 casos comparativos executados).

### Agent Governance Toolkit

Nome citado no roteiro da Fase 7 como alternativa a comparar. **Nesta
preparação, as capacidades dele não foram confirmadas em fonte primária
conhecida com data** — o autor não tem certeza suficiente de autor,
escopo e versão para preencher células sem inventar. Portanto ele entra
na tabela só como "não confirmado", e a comparação honesta com ele está
**aberta**: exige leitura da documentação primária atual antes de
qualquer alegação. Preencher de memória seria exatamente o que as
regras desta prova proíbem.

## Tabela (documentação conhecida; 0/3 executadas)

| Dimensão | selektron (executado/limite) | agentgateway (doc. citada 2026-12-11) | mcp-scan (doc. conhecida, data não confirmada) | Agent Governance Toolkit |
|---|---|---|---|---|
| Papel | Motor de decisão determinístico (CI + gateway via ExtMCP proposto) | Gateway/tráfego MCP com hook de guardrail gRPC | Scanner/análise de servidores MCP | Não confirmado |
| Parser estrito + negação de ambiguidade de bytes | Executado D-01..D-04 | Não confirmado como função do gateway (é o hook que decide) | Não confirmado | Não confirmado |
| Digest canônico RFC 8785 / pin de definição | Executado D-07..D-12, D-33/D-34 (desvio W5-B declarado em D-11) | Não confirmado | Hash de definição p/ rug pull, conforme doc. conhecida | Não confirmado |
| Detecção de tool poisoning | Executado D-29..D-32 (limite: linguagem natural) | Via processador de guardrail acoplado, conforme doc. | Conforme doc. conhecida | Não confirmado |
| Fluxo tóxico entre ferramentas | Desenho com reticulado (7.3, outra frente; **não alegado como executado aqui**) | Não confirmado | Análise de fluxo, conforme doc. conhecida | Não confirmado |
| SSRF em argumentos (nome DNS/grafias) | Executado D-13..D-22 (limite: sem resolução DNS) | Não confirmado | Não confirmado | Não confirmado |
| Evidência reexecutável/replay | Outro item do roteiro (7.4); **não alegado aqui** | Não confirmado | Não confirmado | Não confirmado |
| Autenticação/autorização de chamador | **Não cobre** (declarado) | Conforme doc. do gateway (não detalhado aqui) | Não confirmado | Não confirmado |

Leitura correta da tabela: ela compara **o que foi demonstrado ou
documentado**, não o que cada ferramenta é capaz de fazer. Onde o
selektron aparece "executado", há caso D-01..D-34 reproduzível por um
comando; onde os outros aparecem "documentado", há uma alegação de
terceiro a conferir; onde aparece "não confirmado", não há alegação
nenhuma — nem a favor, nem contra.

## Aberto antes de publicar

1. Conferir cada célula de terceiro na fonte primária atual, com data.
2. Preencher o Agent Governance Toolkit a partir da documentação dele
   ou removê-lo da comparação publicada.
3. Se for alegar superioridade em qualquer dimensão: executar os dois
   lados sobre o mesmo corpus, com denominador — hoje são 0 casos
   comparativos executados.
