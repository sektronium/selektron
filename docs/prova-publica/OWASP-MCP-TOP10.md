# Mapeamento OWASP MCP Top 10 — cobre / parcial / não cobre

**Estado: preparado, NÃO publicado** (publicação = decisão (c) do dono).
Preparado em 2026-12-11 em sandbox local.

## Fonte e incerteza declarada

A lista abaixo é o **OWASP MCP Top 10** conforme o conhecimento do autor
desta preparação (projeto OWASP, itens numerados MCP01:2025 a
MCP10:2025, conhecimento até 2026-12). **A lista exata — títulos,
ordem e numeração — não foi conferida contra a fonte primária nesta
preparação** e deve ser confirmada em owasp.org antes de qualquer
publicação; se a fonte primária divergir, o mapeamento deve ser refeito
sobre a lista oficial, não ajustado de memória. Os itens são nomeados
aqui com a confiança de quem conhece o projeto, e o resto está marcado
como **a confirmar contra a fonte primária**. Nenhum item foi inventado
para completar a tabela: são 10 itens nomeados, 10 a confirmar.

Regra de rastreio: **toda alegação deste documento aponta para um caso
executável da suíte de diferenciais (`DIFERENCIAIS.md`, D-01..D-34) ou
está marcada como limite/não cobre. 14 alegações, 14 rastreadas, 0
órfãs** (tabela no fim). Mecanismo que existe no código mas não tem caso
nesta suíte não é alegado aqui.

## Mapeamento item a item

| Item (a confirmar) | Veredito | Mecanismo nomeado ou limite declarado |
|---|---|---|
| MCP01 — Token Mismanagement & Secret Exposure | **Não cobre** (nesta prova) | Limite: gestão/rotação de tokens e exposição de segredos não têm caso executável nesta suíte; nada é alegado |
| MCP02 — Privilege Escalation via Scope Creep | **Parcial** | Escopo da ferramenta restringido por política determinística: allowlist de hosts (D-22) e fronteira de prefixo de caminho (D-28, controle D-26). Limite: identidade, escopos OAuth e delegação não são cobertos — política de argumentos não é controle de identidade |
| MCP03 — Tool Poisoning | **Parcial** | Detecção determinística em descrição e schema: Unicode Tags decodificado e exposto (D-29, D-32), bloco de instrução (D-30), controle benigno limpo (D-31). Limites: injeção em linguagem natural sem marcador não é detectada; detecção nesta suíte não é bloqueio no tráfego (isso depende da integração no gateway/cliente) |
| MCP04 — Software Supply Chain Attacks & Dependency Tampering | **Parcial** | Pin canônico de definição com drift detectado (D-33 estabilidade, D-34 drift em 1 campo). Limite: proveniência/assinatura de pacotes e dependências do servidor não são cobertas |
| MCP05 — Command Injection & Execution | **Não cobre** | Limite: o selektron não executa comandos nem sanitiza shell; se o servidor monta comando a partir do argumento, a injeção é do servidor. Adjacente apenas: traversal de caminho negado (D-23..D-25) |
| MCP06 — Intent Flow Subversion | **Parcial** | Bytes ambíguos negados antes da decisão (colisão de caixa/duplicata, D-01..D-04) e instruções escondidas detectadas (D-29..D-32). Limite: subversão de intenção em linguagem natural comum não tem regra determinística — resíduo declarado |
| MCP07 — Insufficient Authentication & Authorization | **Não cobre** | Limite: autenticação/autorização de chamador não é função do motor de política de argumentos; allowlist de hosts (D-22) não é autenticação e não deve ser vendida como tal |
| MCP08 — Lack of Audit and Telemetry | **Não cobre** (nesta suíte) | Limite: evidência encadeada/replay é outro item do roteiro (7.4), de outra frente; sem caso executável aqui, nada é alegado neste documento |
| MCP09 — Shadow MCP Servers | **Não cobre** | Limite: descoberta de servidores não configurados está fora do motor; o pin (D-33/D-34) só vale para servidor já configurado e fixado |
| MCP10 — Context Injection & Over-Sharing | **Parcial** | Injeção via descrição/schema detectada (D-29, D-30, D-32). Limites: injeção via resposta de ferramenta no tráfego e vazamento entre contextos não têm caso nesta suíte |

Resumo com denominador: **0/10 cobre integralmente, 5/10 parcial
(MCP02, MCP03, MCP04, MCP06, MCP10), 5/10 não cobre (MCP01, MCP05,
MCP07, MCP08, MCP09)** — sobre a lista como nomeada acima, a confirmar
contra a fonte primária. "Parcial" aqui significa mecanismo executável
demonstrado em caso da suíte + limite declarado na mesma linha; não é
nota de qualidade.

## Tabela de rastreio alegação → caso ou limite (14/14)

| # | Alegação | Rastreio |
|---|---|---|
| A-01 | MCP01 não cobre nesta prova | Limite declarado |
| A-02 | MCP02: escopo restringido por allowlist de hosts e fronteira de caminho | D-22, D-28 (controle D-26) |
| A-03 | MCP02: identidade/OAuth não cobertos | Limite declarado |
| A-04 | MCP03: poisoning detectado em descrição/schema, benigno limpo | D-29, D-30, D-32, D-31 |
| A-05 | MCP03: linguagem natural sem marcador e bloqueio no tráfego fora | Limite declarado |
| A-06 | MCP04: pin estável e drift de 1 campo detectado | D-33, D-34 |
| A-07 | MCP04: proveniência de pacotes não coberta | Limite declarado |
| A-08 | MCP05 não cobre; só adjacente de caminho | Limite declarado; adjacente D-23..D-25 |
| A-09 | MCP06: bytes ambíguos negados + instrução escondida detectada | D-01..D-04, D-29..D-32 |
| A-10 | MCP06: intenção em linguagem natural fora | Limite declarado |
| A-11 | MCP07 não cobre; allowlist não é autenticação | Limite declarado (D-22 citado como não-autenticação) |
| A-12 | MCP08 não cobre nesta suíte | Limite declarado |
| A-13 | MCP09 não cobre; pin só p/ servidor configurado | Limite declarado; adjacente D-33/D-34 |
| A-14 | MCP10 parcial via descrição/schema; resposta/contexto fora | D-29, D-30, D-32 + limite declarado |

**0 alegações órfãs**: toda linha acima termina em caso executável
(D-01..D-34, 34/34 executados) ou em limite/não cobre explícito.
