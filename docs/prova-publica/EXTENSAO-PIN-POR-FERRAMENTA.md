# Extensão Experimental — pin por ferramenta (desenho, Fase 7.6)

**Estado: desenho + implementação de referência local. Nada submetido,
nada publicado.** Submissão/contato externo exige ordem nomeada do João
(decisão (c) do adendo). Preparado em 2026-12-11 em sandbox local.

## Problema

Hoje, quem quer garantir que a definição de uma ferramenta não mudou
entre a aprovação e o uso (rug pull) mantém um pin **local e privado**:
um manifest com digests calculados por uma ferramenta específica, num
formato específico, que só aquela ferramenta verifica. O servidor não
anuncia o digest da própria definição; o cliente/gateway não tem um
jeito padrão de dizer "aprovei **esta** definição". Consequências:

- cada cliente reinventa pinning, com canonizações incompatíveis;
- aprovar a **lista** inteira quebra quando o servidor serve variantes
  legítimas por usuário/sessão — uma variante nova invalida o pin de
  todas as outras;
- não há lugar padrão para o publicador assinar a definição.

## Desenho

Cada definição em `tools/list` carrega, em `_meta`, o próprio digest
canônico e, opcionalmente, a assinatura do publicador:

```json
{
  "name": "read_file",
  "description": "Reads a file.",
  "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } },
  "_meta": {
    "selektron/pin": {
      "digest": "sha256:<hex>",
      "signature": "<opaca, opcional>"
    }
  }
}
```

- **Digest**: SHA-256 (prefixo `sha256:` para agilidade de algoritmo)
  sobre a forma canônica RFC 8785 (JCS) do objeto completo da
  ferramenta **sem** a entrada de pin em `_meta`; outras chaves de
  `_meta` permanecem dentro do digest (sem canal lateral fora do pin).
- **Aprovação de definições, não de listas**: gateway/cliente mantém um
  conjunto de digests aprovados por nome de ferramenta. Variantes por
  usuário/sessão são digests distintos aprovados para o mesmo nome;
  uma variante alterada é negada sem quebrar o pin das outras.
  Definição alterada exige **nova aprovação explícita** — digest
  recalculado corretamente, mas não reaprovado, nega.
- **Assinatura opcional do publicador** sobre os bytes ASCII do digest.
  Acrescenta autenticidade de origem; não substitui a aprovação local
  do digest.
- **Chave `_meta`**: `selektron/pin` é o nome de trabalho da referência
  local. O prefixo/formato exato de chave `_meta` exigido pela
  especificação MCP vigente é **a confirmar contra a fonte primária**
  antes de submeter — a proposta não deve inventar convenção.

### Comportamentos declarados (um só por caso, testados)

| Caso | Comportamento único declarado |
|---|---|
| Digest correto + aprovado (+ assinatura válida, se presente) | Definição aprovada/entregue |
| 1 campo alterado com digest antigo | **Negada, 0 entregas** (digest não confere) |
| Digest recalculado, sem reaprevação | **Negada** até aprovação explícita; reaprovada, volta a passar |
| Variantes de 2 usuários, ambas aprovadas | Ambas passam; uma alterada → só ela negada |
| Assinatura presente e inválida | **Negada** (mesmo com digest aprovado) |
| Assinatura presente, sem verificador configurado | **Negada** (fail-closed; presença não verificável é pior que ausência) |
| **Assinatura ausente** | **Não nega por si só**: a aprovação do digest é o portão; ausência nunca aprova nada sozinha |
| **Sem `_meta` de pin** | **Pin local continua valendo** (manifest v2 do cliente/gateway); ausência de digest **nunca** vira aprovação automática |

### Contexto e trilha

Conforme o roteiro da Fase 7 (documento de estratégia de 2026-12-11;
**não conferido contra a fonte primária nesta preparação**): o
SEP-2127 retira primitivas dos Server Cards de propósito e prevê um SEP
posterior para anunciar primitivas — a porta de entrada natural é
contribuir para esse SEP, não abrir uma frente paralela. A trilha de
extensões oficiais citada no roteiro é **Experimental → Beta → Stable**,
ou núcleo da especificação. Este desenho mira o degrau Experimental:
semântica mínima, compatível para trás (quem ignora `_meta` não quebra;
quem não emite `_meta` cai no pin local de hoje).

## Implementação de referência local

`crates/selektron-extmcp/src/meta_pin.rs` + `tests/meta_pin.rs`
(8 casos de aceitação, M-01..M-08, cobrindo cada linha da tabela
acima). Funções puras: `emit_meta`/`emit_meta_signed` (lado servidor),
`attach_meta`/`extract_meta`/`strip_pin_meta`, `ApprovedPins`
(digests aprovados por nome, variantes incluídas) e
`verify_definition` (lado gateway/cliente, com verificador de
assinatura injetado como closure).

Escolhas declaradas da referência:

- Reusa `tool_digest` do `selektron-core` (manifest v2 / SLK-06) em vez
  de reimplementar canonização/SHA-256 — a crate já depende do core por
  path; nenhum acoplamento novo.
- **Desvio W5-B herdado**: o digest do core preserva inteiros além de
  2^53 verbatim, divergindo da RFC 8785 estrita (caso D-11 da suíte).
  Para uma extensão interoperável, a forma canônica precisa ser **uma
  só e especificada** — decisão aberta abaixo. A referência local prova
  a semântica de aprovação, não a interoperabilidade do digest.
- Assinatura é opaca e a verificação é injetada: nenhum esquema
  criptográfico é alegado. Esquema, descoberta de chave do publicador e
  revogação são decisões abertas da proposta, não da referência.
- Estado de execução: os 8/8 testes executaram localmente via harness
  standalone (`rustc --test` contra o rlib do `selektron-core`); a
  execução via cargo dentro da crate depende de `src/lib.rs` (outra
  frente) declarar `pub mod meta_pin;` — uma linha, não editada aqui
  por fronteira de frente. Declarado, não forçado.

## Decisões abertas (antes de submeter)

1. Forma canônica normativa do digest: RFC 8785 estrita (recomendado
   para interoperar) vs desvio W5-B do selektron — e o que fazer com
   inteiros além de 2^53 em schemas/defaults.
2. Nome/formato da chave `_meta` conforme a especificação vigente.
3. Esquema de assinatura, descoberta e revogação de chave do publicador;
   assinatura sobre o digest vs sobre os bytes canônicos.
4. Semântica de aprovação: quem aprova, onde o conjunto aprovado vive,
   expiração/revogação de aprovação, UX de reaprevação.
5. Relação com o SEP posterior ao SEP-2127 (anúncio de primitivas):
   contribuir lá vs SEP próprio.
6. Quais primitivas além de ferramentas (prompts, resources) entram na
   v1 da extensão — o manifest v2 local já cobre as três, mas a
   extensão mínima pode começar só por ferramentas.

## Limite declarado

**Aceitação local ≠ adoção.** Os 8/8 testes provam a implementação de
referência neste sandbox; não provam interesse da comunidade, encaixe
no processo de SEPs, nem interoperabilidade com nenhum outro cliente,
servidor ou gateway (0 implementações de terceiro executadas). O
diferencial máximo do placar de estratégia continua condicional à
comunidade — e a submissão, à ordem nomeada do João.
