# selektron v0.1.0 — Relatório de construção (coordenador)

- **Data:** 2026-12-07
- **Local:** `~/workspace/tools/selektron/` (repositório git local, branch `main`,
  sem remote — **nada foi criado no GitHub, nada sofreu push, tag, release ou
  publicação**)
- **Fonte de verdade:** `Documento_Norteador_do_Repositório_selektron__v0.1.0__0_45xe.pdf`
  (14 páginas, lido integralmente via `pdftotext -layout`) + `CONTRACT.md`
  (contrato de coordenação: schemas de policy/manifest v1, rule ids SARIF,
  interface exata da CLI, exit codes 0–4, tetos)
- **Baseline de comparação:** sektron v0.1.6, commit
  `57c5570c3a6af84bd9b8c0b445c2eb43d1e2f3a0` (tag `v0.1.6`), em
  `~/workspace/tools/analise-4-repos/clones/sektron` — somente leitura;
  verificado limpo (`git status --porcelain` vazio) ao final. Nenhum código,
  taxonomia ou texto de governança de pier/pearl/sektron foi copiado.
- **Toolchain:** cargo/rustc 1.100.1 (`PATH="$HOME/.cargo/bin:$PATH"`),
  Python 3.12.3 (somente para o driver do benchmark da baseline).
- **Método:** 4 subagentes (M1 fundação/core, M4 GitHub/docs em paralelo;
  M2 CLI/transportes após M1; M3 benchmark/paridade após M2) + verificação
  independente do coordenador em cada portão, incluindo 3 defeitos reais
  encontrados e corrigidos pelo coordenador (ver §5).

## Resultado geral

| Marco | Estado | Portão |
|---|---|---|
| M1 Fundação & Core | **Completo** | fmt, clippy `-D warnings`, `cargo test` 56/56 na entrega (84/84 ao final), zero unsafe |
| M2 CLI & Transportes | **Completo** | E2E offline 17/17 incl. controle negativo; same-origin, redirect, teto 4 MiB provados |
| M3 Benchmark & Paridade | **Parcial — portão de paridade NÃO atingido** | **58/62** (não 100%); latência/RSS medidos e reproduzíveis |
| M4 GitHub & Release | **Completo no que é verificável localmente** | YAML + pins verificados; nenhum workflow jamais rodou (precisa de repo no GitHub) |

**Total (commit inicial 41a146f):** 17.282 linhas via `wc -l` nos 59 arquivos
rastreados (16.053 excluindo `Cargo.lock` com 1.229 linhas; ver achado A-14). Binário release: 4.448.424 bytes,
sha256 `2efa8ff78f73cc4471c26c6420b0e7089f50111ee03fa3c0edced48b7aff7492`.

## M1 — Fundação & Core (completo)

**Construído:**
- Scaffold do workspace: `Cargo.toml` (3 membros, `resolver = "2"`,
  versão 0.1.0, `publish = false`), `[profile.release] lto = true,
  strip = true, panic = "abort"`, `Cargo.lock` commitado (138 pacotes via `grep -c '^\[\[package\]\]' Cargo.lock`; A-14),
  `.cargo/config.toml` (ver desvio §4.1), placeholder de `selektron-cli`
  (substituído no M2).
- `selektron-ssrf` (1.124 linhas): `#![no_std]`, `#![forbid(unsafe_code)]`,
  **0 dependências** (`cargo tree -p selektron-ssrf` mostra só ele).
  Classificação IANA determinística via `core::net` + máscaras `u32`/`u128`,
  sem heap: RFC 1918, loopback, link-local, `169.254.169.254` (Metadata,
  checado antes de link-local), CGNAT `100.64.0.0/10`, multicast,
  documentação, benchmarking, discard, ULA, `0.0.0.0/8`, `192.0.0.0/24`,
  `240.0.0.0/4`, Teredo/ORCHID/6to4, IPv4-mapped `::ffff:0:0/96` e NAT64
  `64:ff9b::/96` (IPv4 embutido extraído e reavaliado). API: `IpClass`
  (12 variantes), `classify`/`classify_v4`/`classify_v6`, `is_public`,
  `parse_ip`, `parse_ip_lenient` (pega `0x7f.0.0.1`, `2130706433`,
  `0177.0.0.1`), `Cidr`, `parse_cidr`, `classify_cidr`, `is_cidr_public`,
  `classify_ip_or_cidr`. CIDR é fail-closed por sobreposição de intervalos
  (`172.0.0.0/8` → Private, não por amostragem de endpoints).
- `selektron-core` (5.438 linhas): `#![forbid(unsafe_code)]`, deps
  `selektron-ssrf, serde, serde_json, regex, sha2` (+ `proptest` dev-only).
  Parser JSON estrito escrito à mão (chaves duplicadas, não-finitos,
  surrogates solitários, caracteres de controle e conteúdo residual
  rejeitados; `-0.0` → `0.0`; teto de profundidade 64 — 64 níveis passam,
  65 rejeitado); canonicalização RFC 8785 (ordem de chaves por UTF-16
  code units, 17 vetores de `Number::toString` verificados incl.
  `1e21` → `"1e+21"`, `5e-324`); `digest_json` (SHA-256, invariante à ordem
  das chaves); motor em 5 estágios (`CompiledPolicy::evaluate` /
  `evaluate_json`); `Policy::compose` em reticulado (allow ∩, deny ∪,
  prefixos normalizados para antichain, intervalos ∩, flags OR,
  reserved ∪; regex conflitantes → `[^\s\S]` que nunca casa; bounds
  disjuntos → intervalo vazio); seletores profundos
  (`config.targets[0].path`); confinamento de path com fronteira
  (`/public` ≠ `/public-evil/x`); bloqueio lexical de travessia (`..`,
  NUL, separadores mistos, UNC, drive letters); checagem SSRF em campos
  `url`/`host`/`hostname`/`endpoint`/`uri` (literais IP incl. formas
  hex/octal/decimal, `[::1]`, userinfo, `localhost`); sanitização
  anti-smuggling (chaves reservadas + prefixo `_selektron_*` removidas
  recursivamente); `Decision::Allow { sanitized_args, digest }` /
  `Deny { reason, stage, digest }` (enum fechado, `DenyKind` com 15
  variantes); `manifest.rs` (schema v1, `tool_digest`, `verify_pin`,
  `check_drift`); `audit.rs` (5 rule ids, marcadores de instrução embutida
  — 15 frases, CWE-94 — e chaves com formato de segredo — 19 fragmentos,
  CWE-798 — `sanitize_markdown`, `decision_to_finding`); `sarif.rs`
  (SARIF 2.1.0, `driver.version` = versão do crate, as 5 regras sempre
  presentes, todo resultado com exatamente um `locations` por construção);
  `API.md` (771 linhas: API pública completa com assinaturas literais,
  schemas, forma do SARIF, tabela de CWE, desvios).
- Testes M1: unitários/regressão + proptest (`properties.rs`).

**Verificação (coordenador, na árvore final — ver §6 para o consolidado):**
- `cargo fmt --check` — limpo.
- `cargo clippy --workspace --all-targets -- -D warnings` — limpo, 0 erros.
- `cargo test --workspace` — **56/56 verdes na entrega do M1** (ssrf 14,
  core lib 27, integração 4, proptest 10, CLI placeholder 1), 9,4 s.
- `PROPTEST_CASES=256 cargo test -p selektron-core --test properties` —
  **10/10 propriedades × 256 casos = 2.560 casos**, 1,08 s
  (comutatividade/associatividade/idempotência/monotonicidade de `compose`
  via 13 chamadas de sonda; invariância de digest à ordem das chaves;
  totalidade fail-closed sobre bytes/strings arbitrários, zero panics).
- `grep -rn "unsafe" crates/` — 5 ocorrências: 4×
  `#![forbid(unsafe_code)]` (ssrf, core, cli, mock_stdio_server) + 1 comentário (A-14).
- `cargo tree -p selektron-ssrf` — só ele mesmo; compila com `#![no_std]`.

**Bugs que os testes pegaram (corrigidos no código, nunca na expectativa):**
1. Contagem de profundidade: o parser aceitava 65 arrays aninhados;
   corrigido para `MAX_JSON_DEPTH = 64` = no máximo 64 níveis.
2. Classe de bloqueio de CIDR: `classify_cidr` escolhia o intervalo com
   menor início, então `169.254.169.254/32` voltava LinkLocal; agora
   classifica o menor endereço não-público (Metadata).
3. `json_to_serde` emitia todos os números como float, então
   `policy_version: 1` falhava no `u32` do serde — integrais com |n| < 2⁵³
   agora são emitidos como inteiros.

## M2 — CLI & Transportes (completo)

**Construído** (`crates/selektron-cli`, 4.286 linhas, binário `selektron`,
`#![forbid(unsafe_code)]`, sem tokio/async; deps `selektron-core`,
`selektron-ssrf`, `clap 4.6.10`, `ureq 2.12.1` com rustls
(`rustls 0.23.48`, feature `tls` — backend rustls verificado compilando,
sem fallback para native-tls), `serde`, `serde_json`):
- `main.rs` — subcomandos `intake`/`audit`/`ssrf`/`hygiene`; erros de uso
  do clap saem com **4** (não o padrão 2 do clap, para que 2 signifique
  só drift); `--help`/`--version` saem 0.
- `transport.rs` (1.145 linhas) — trait síncrona `McpTransport`; stdio
  (`Command`, `BufReader::take(4 MiB + 1)`, linhas acima do limite drenadas
  em buffer fixo de 8 KiB até o próximo `\n`/EOF com erro estruturado de
  oversize e canal em sincronia, notificações descartadas só por mismatch
  exato de `id`, máximo 100 consecutivas, stderr drenado em thread com teto
  de 64 KiB, `Drop` RAII kill+wait); Streamable HTTP (POST,
  `Accept: application/json, text/event-stream`, propagação de
  `Mcp-Session-Id`, JSON direto ou SSE, DELETE de encerramento best-effort);
  Legacy HTTP+SSE (stream GET, `event: endpoint` com validação estrita de
  same-origin — scheme, host, port — POST de despacho, fallback 404→GET);
  parser SSE incremental (`event:`/`data:`/`id:`/comentário `:`,
  múltiplas `data:` unidas com `\n`, teto 4 MiB por evento, 100 heartbeats
  fail-closed); ureq com `redirects(0)` **e** rejeição explícita de 3xx
  (ureq retorna 3xx como `Ok` com redirects desligados — verificado no
  fonte); timeouts de conexão 10 s / leitura 30 s; hostnames DNS resolvidos
  e **todos** os endereços resolvidos re-checados via `selektron-ssrf`.
- `client.rs` — envelopes JSON-RPC, `initialize` (oferece `2025-06-18`,
  impõe a allowlist `2024-11-05`/`2025-03-26`/`2025-06-18` → saída 3),
  `tools/list`/`resources/list` paginados (nomes/URIs duplicados e cursor
  repetido → saída 3, teto de 100 páginas; `-32601` em `resources/list` =
  sem recursos).
- `intake.rs` — inventário paginado, escrita/comparação de `manifest.json`,
  saída 2 em drift só com `--fail-on-change` (senão reescreve, saída 0).
- `audit.rs` (792 linhas) — re-pinning antes **e** depois de cada chamada;
  por ferramenta: sonda benigna, sondas violadoras (travessia, escape de
  prefixo, SSRF-para-metadata, numérica/regex — construídas a partir do
  schema), sonda de smuggling de chave reservada por último (cada
  ferramenta recebe 2 chamadas enviadas — é o que torna o rug pull
  visível); sondas negadas nunca são enviadas; findings deduplicados;
  escreve `decisions.jsonl`, `findings.json`, `report.md` (via
  `sanitize_markdown` do core), `results.sarif`; precedência de saída:
  drift (2) > achado ≥ `--fail-on` (1, default `high`) > 0; falha de
  transporte no meio do audit escreve saídas parciais + finding
  `intake-error`, mantendo saída 3.
- `headers.rs` — `RedactedHeader` (`Debug`/`Display` emitem só
  `[REDACTED]`); lido só de variáveis de ambiente (`--header-env NAME`,
  NAME é também o nome do header); verificado que nenhum valor chega a
  nenhum arquivo de saída.
- `hygiene.rs` (550 linhas) — coerência de versão (`[package]` /
  `[workspace.package]`, tudo `0.1.0`), varredura de paths locais
  concretos / PII / segredos (lista documentada e pequena: `AKIA…`,
  `github_pat_`, header de chave privada PEM, tokens de 32+ caracteres,
  emails; paths concretos `/home/<nome>/`, `/Users/<nome>/`,
  `C:\<nome>` — placeholders e marcadores nus não casam), pinning SHA de
  40 hex em todo `uses:` de workflows + `action.yml` (local `./` isento),
  marcadores do texto completo da Apache-2.0. Funciona sem `.git`.
  Passa no próprio repo, saída 0.
- `src/bin/mock_stdio_server.rs` (210 linhas) — binário
  `selektron-mock-server`: modos `fixed` / `vulnerable` (rug pull:
  `read_file` muda na **2ª chamada àquela ferramenta**) / `oversize` /
  `notify`; default `vulnerable`.
- `demo/policy.json` (política estrita para `read_file`+`fetch_url`) e
  `demo/README.md`. O manifesto não é commitado de propósito — o intake
  o gera, como o workflow faz.
- E2E (`crates/selektron-cli/tests/e2e.rs`, 875 linhas): **17 testes** —
  stdio vulnerável (saída 2 + `tool-drift` em findings.json e SARIF) /
  fixo com política mínima sem regras (saída 0, tudo ALLOW; com `demo/policy.json` sai 1 com 5 findings, ver §M3) / **controle negativo obrigatório**
  (política permissiva: sonda de travessia ALLOW + enviada, zero
  findings; política estrita: mesma sonda DENY + finding — o teste falha
  se a permissiva algum dia negar) / stdio oversize → 3 / intake
  `--fail-on-change` (digest adulterado → 2, reescrita → 0) / erros de
  config → 4 / `--header-env` ausente → 4 / spot checks de ssrf / hygiene
  no repo (0) + segredo plantado (1) / mock HTTP em `127.0.0.1:0`
  (`std::net::TcpListener` puro): Streamable JSON + SSE, Legacy SSE,
  endpoint cross-origin → 3, redirect 302 → 3, resposta >4 MiB → 3,
  `localhost` DNS → 3, `--header-env` enviado ao servidor mas ausente dos
  4 arquivos de saída, propagação de `Mcp-Session-Id` verificada.
  Testes unitários em `transport.rs` provam drenagem stdio >4 MiB +
  resync e descarte de notificação com id alheio.

**Verificação (coordenador, árvore final):** `cargo test --workspace`
**84/84** (CLI unit 10, E2E 17, core lib 28, `policy_integration` 4,
`properties` 10, ssrf 15); fmt + clippy limpos; `cargo build --release
--locked --offline --bin selektron` OK; `strings` no binário release:
**0** ocorrências do checkout path; `selektron hygiene` (release) saída
**0**; `selektron ssrf`: `127.0.0.1`→blocked/1, `8.8.8.8`→public/0,
`169.254.169.254`→blocked/1, `100.64.0.1`→blocked/1.

**Bugs reais no core do M1 encontrados pelo M2 (corrigidos, sem mudança
de API pública):**
1. O proptest `compose_is_monotone` falhava na árvore do M1:
   `Policy::compose` de bounds disjuntos gera intervalo vazio ("nega tudo"),
   mas `Policy::validate()` rejeitava `min > max`, então a política
   composta não compilava. Correção em `policy.rs`: `validate()` aceita
   intervalos vazios (só surgem via `compose`); `Policy::from_json`
   continua rejeitando via checagem explícita, então arquivos de política
   com `min > max` seguem sendo erro de carga. Teste de regressão
   `compose_disjoint_bounds_stays_compilable_and_denies` adicionado;
   proptest 10/10.
2. `API.md` prometia re-exports de raiz que `lib.rs` não tinha
   (`path_has_prefix`, `json_to_serde`, `pin_from_definition`,
   `MANIFEST_VERSION`, `POLICY_VERSION`, as 5 constantes `RULE_*`,
   `ALL_RULE_IDS`, `cwe_for_deny_kind`, `sanitize_args`, `extract_host`,
   `path_traversal_reason`, `sha256_hex`). Adicionados como re-exports
   puros em `core/src/lib.rs`. Ambos documentados no adendo §7 de `API.md`.

## M3 — Benchmark & Paridade (parcial: portão 58/62, NÃO atingido)

**Construído:** `benches/vs_python.sh` (reproduzível, `set -euo pipefail`,
`RUNS` default 5, `$SEKTRON_BASELINE`), `benches/probes.json`,
`benches/ssrf_corpus.txt`, `benches/sektron_driver.py`,
`benches/measure.py`, harnesses destacados em `benches/harness/` (crates
separados, compilados em /tmp, nunca membros do workspace),
`benches/results/vs_python_2026-12-07.json`, `docs/SCOREBOARD.md`,
`docs/LIMITS.md`.

**Desenho da comparação (justo, pelos docs do próprio sektron):**
sektron-gate é uma **biblioteca** Python, não um runner de auditoria —
é dirigido como o README dele dirige: `GateEngine(policy).evaluate(tool,
args)`; drift via `verify_tools_list(pinned, live)`; SSRF via o crate
companheiro sektron-ssrf ("use the two together"). A política sektron
espelha `demo/policy.json`; `fetch_url` não tem restrição no gate porque
ele não expressa "só hosts públicos" (o próprio `docs/LIMITS.md` do
sektron, SUR-003). A sonda de chave reservada usa a chave de cada motor
(`_selektron_approval` vs `_sektron_approval`). Baseline rodada a partir
de uma **cópia**; o clone foi verificado limpo depois.

**Matriz de paridade (denominadores em `docs/SCOREBOARD.md`):**
- Audit twins **9/9** concordam. Mock fixo: selektron saída 1, 5 findings
  (4× `arg-policy-violation` + 1× `ssrf-blocked-ip`); mock vulnerável:
  saída 2, 6 findings (+1× `tool-drift`). Drift sektron: fixo não
  detectado (`ALLOWED`), vulnerável detectado
  (`TOOL_SHADOWING_DETECTED`, `modified=['read_file']`).
- Probe verdicts diretos **10/11** concordam.
- Corpus SSRF **46/49** concordam em público/não-público (49 IPs únicos;
  nomes de classe diferem — a comparação é sobre `is_public`).

**Os 4 mismatches restantes (portão 58/62 — FAIL):**
1. **Duplicate-key JSON** — selektron nega no estágio 1; o `evaluate()`
   do sektron só vê um mapping já parseado, então a duplicata é invisível
   ao gate (medido: `json.loads` puro mantém o último valor,
   `{"path":"/etc/passwd"}`). Só `Policy.from_json` rejeita — a defesa
   existe noutra fronteira, não no caminho de avaliação.
2. **`::ffff:8.8.8.8`** — selektron public (extrai o IPv4 embutido, como o
   contrato ordena) vs sektron `Ipv4Mapped` não-público.
3. **`64:ff9b::808:808`** — selektron public (mesma regra NAT64) vs
   sektron `Nat64WellKnown` não-público.
4. **`fec0::1`** — selektron public *deliberadamente* (teste próprio do M1
   afirma) vs sektron não-público. Questão aberta registrada: a leitura
   fail-closed é não-público (a faixa não é globalmente roteável), mas
   inverter seria derrubar uma escolha deliberada do M1 — fica como
   decisão pendente, não mudança silenciosa.

**Corrigidos pelo coordenador após a primeira rodada (56/62 → 58/62):**
- `::ffff:0:7f00:1` (forma IPv4-translated `::ffff:0:0:0/96`, RFC 2765
  SIIT, com loopback embutido) voltava `public` — **bypass real de SSRF**,
  pois o endereço embute `127.0.0.1`. Corrigido: a forma translated agora
  extrai o IPv4 embutido e o reavalia como mapped/NAT64
  (`::ffff:0:7f00:1` → loopback), com testes de regressão incl. expansão
  CIDR. O contrato só nomeava mapped e NAT64 — a correção segue a mesma
  filosofia de extração do §3.4 do documento.
- `3fff::1` (`3fff::/20` documentação, RFC 9637) voltava `public` (sem
  regra). Corrigido: faixa adicionada como `Documentation`, com testes.

**Latência / RSS (n=5, p50/p95; `benches/measure.py`, wall +
`ru_maxrss` do filho direto via `os.wait4`):**

| Medida | selektron p50 | selektron p95 | sektron p50 | sektron p95 | Razão (p50) |
|---|---|---|---|---|---|
| Cold start (wall) | 0,0016 s | 0,0028 s | 0,0772 s | 0,0867 s | ~48× mais rápido |
| Cold start (peak RSS) | 13.760 KiB | 13.760 KiB | 18.144 KiB | 18.348 KiB | ~1,3× menos |
| Intake + audit, fixo (wall) | 0,0152 s | 0,0192 s | 0,1211 s | 0,1349 s | ~8,0× mais rápido |
| Intake + audit, fixo (peak RSS) | 13.620 KiB | 13.620 KiB | 19.940 KiB | 20.124 KiB | ~1,5× menos |

Wall brutos (s): selektron cold `[0.0013, 0.0016, 0.0016, 0.0017, 0.0028]`;
sektron cold `[0.0758, 0.0766, 0.0772, 0.0829, 0.0867]`; selektron full
`[0.0139, 0.0152, 0.0152, 0.0153, 0.0192]`; sektron full
`[0.1096, 0.1149, 0.1211, 0.1253, 0.1349]`.
**RSS sob payload de borda 4 MiB (n=1):** selektron (drena linha >4 MiB,
saída 3) **13.700 KiB**, 0,0109 s; sektron `evaluate()` em payload 4 MiB+1
**33.800 KiB**, 0,421 s.
**Setup em CI (pernas medidas):** selektron copiar binário + `sha256sum -c`
p50 **0,0256 s** (p95 0,0523 s) vs import Python do sektron p50 **0,0845 s**
(p95 0,1077 s). **Perna de download não medida** — não existe release
publicada para baixar.

**Não comparável (registrado, nunca forçado):** classificação CIDR (9
linhas, só selektron — sektron-ssrf não tem API de CIDR); fluxo
intake/manifest do selektron (sektron não tem); audit Legacy HTTP+SSE
(sektron-mcp não testa esses transportes); comparação SARIF (sektron-gate
não emite SARIF); perna de download em CI (acima).

**Desvio registrado:** `/usr/bin/time -v` não está instalado nesta VM —
RSS medido por `benches/measure.py` via `os.wait4()` `ru_maxrss` (só o
filho direto; o mock-server neto é excluído simetricamente).

## M4 — GitHub & Release (completo no verificável localmente)

**Construído** (13 arquivos, 63.616 bytes / 1.416 linhas): `LICENSE`
(Apache-2.0 completo, via curl de apache.org, SHA-256
`cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`),
`SECURITY.md` (disclosure privado via Security Advisories, sem SLA
prometido, regras de lab loopback-estrito), `CONTRIBUTING.md`,
`CHANGELOG.md` (v0.1.0 em `[Unreleased]` + seção `[0.1.0]` sem data
inventada), `README.md` (quickstart honesto, todas as flags conferidas
contra `CONTRACT.md` — nenhuma inventada), `action.yml` (194 linhas,
zero Python, inputs só via `env:`, nenhuma interpolação `${{ inputs.… }}`
em blocos `run:`), `.github/workflows/ci.yml` (fmt, clippy, test,
proptest, hygiene), `release.yml` (build musl estático, SHA256SUMS.txt,
`actions/attest-build-provenance`, releases imutáveis),
`audit-demo.yml` (roda `./action.yml` + SARIF para Code Scanning com
`security-events: write` e categoria dedicada + tabela em
`$GITHUB_STEP_SUMMARY`), `.github/dependabot.yml` (cargo +
github-actions, semanal), `ISSUE_TEMPLATE/bug_report.yml` e
`feature_request.yml`, `.github/ruleset-notes.md` (Ruleset na main,
Secret Scanning/Push Protection — configurações de plataforma, não
aplicáveis por arquivo).

**Verificação:** YAML parse — **7/7 arquivos OK**; todo `uses:` é SHA de
40 hex (19 referências) exceto as 2 referências locais `./action.yml` —
6 pins distintos verificados ao vivo contra a API do GitHub em 2026-12-07
(`actions/checkout` v4, `dtolnay/rust-toolchain` v1,
`actions/attest-build-provenance` v2.4.0, `github/codeql-action` v3.39.5,
`actions/upload-artifact` v4, `actions/dependency-review-action` v4.9.0);
`action.yml` sem invocação Python (a palavra aparece 1×, num comentário);
LICENSE contém as 9 seções + `END OF TERMS AND CONDITIONS` +
`APPENDIX`; nenhum path local absoluto e nenhum valor de credencial nos arquivos.

**Simulação local do audit-demo (coordenador, após as correções §5):**
build dos dois binários → intake saída **0** (2 tools pinadas) → audit
saída **2** (drift, esperado contra o mock vulnerável), 6 findings
(4× `arg-policy-violation`, 1× `ssrf-blocked-ip`, 1× `tool-drift`),
os 4 artefatos escritos; SARIF 2.1.0 válido (`driver` selektron 0.1.0,
5 regras, 6 resultados, **0 sem `locations`**).

## 4. Desvios do documento (todos deliberados e registrados)

1. **`.cargo/config.toml` sem `--remap-path-prefix` literal** (M1).
   `trim-paths` é configuração de *profile*, ainda instável no cargo
   1.100.1 (estabiliza em 1.101; adicionar agora **quebra o build**);
   `--remap-path-prefix` precisa do path absoluto, não-commitável
   portavelmente. Remédio: `release.yml` passa via `RUSTFLAGS`.
2. **`Policy::compose` com regex conflitantes → `[^\s\S]`**
   (nunca casa, fail-closed — conjunção de regex não é exprimível num
   só padrão); bounds disjuntos → intervalo vazio (nega tudo; não pode
   ser recarregado de JSON, por desenho).
3. **Confinamento de path** aplica-se a campos chamados `path`;
   checagem SSRF a `url`/`host`/`hostname`/`endpoint`/`uri` (último
   segmento do seletor, qualquer profundidade).
4. **Hostnames DNS não são negados pelo core** (sem resolução offline) —
   só literais IP e `localhost`. A camada de transporte (M2) resolve e
   re-checa. Symlinks fora do escopo do gate lexical.
5. **Números são `f64`** (semântica JCS); integrais com |n| < 2⁵³ são
   emitidos como inteiros na interop com serde.
6. **SARIF `informationUri`** aponta para o planejado
   `sektronium/selektron`; o repositório ainda não existe.
7. **PDF §6.1 vs `CONTRACT.md` — vence o contrato.** O PDF descreve a
   Action aceitando `server-command` + `server-url` juntos para subir um
   servidor local. O contrato define o seletor como exclusivo; a Action
   exige exatamente um (senão fail-closed, saída 4); nenhum servidor em
   background é spawnado na v0.1.0. Registrado em comentário no topo de
   `action.yml`.
8. **Três inputs extras na Action** (`mode` audit/intake,
   `fail-on-change`, `binary-path` — o último torna o audit-demo
   executável antes de existir release). Nenhum é invenção de flag CLI;
   cada um mapeia um comportamento existente.
9. **Pins em majors estabelecidas** (checkout v4, codeql v3, attest v2,
   upload-artifact v4, dependency-review v4, rust-toolchain v1) em vez
   das majors mais novas — bump é PR de Dependabot depois, não palpite.
10. **`ci.yml` com `paths-ignore` para docs:** um PR só de docs produz
    zero check runs, o que um ruleset de checks obrigatórios reporta como
    "expected" e pode bloquear o merge. Documentado em `ci.yml` e
    `ruleset-notes.md` (correção: remover o filtro, não afrouxar o ruleset).
11. **Ordem de sonda Legacy HTTP:** o cliente tenta Streamable POST
    primeiro e só cai para Legacy em 404/405 (o contrato não especifica a
    ordem; não gasta round trip extra).
12. **Precedência de saída do audit:** drift (2) vence findings (1);
    sondas continuam após drift detectado (o motor passa a negar no
    estágio 3); findings de drift deduplicados por ferramenta.
13. **Rug pull do mock é por ferramenta** (2ª chamada `tools/call` *a
    `read_file`*), não a 2ª chamada global — senão as sondas de
    `fetch_url` disparariam a mutação antes das sondas de `read_file` e
    mascarariam os findings de arg-violation. O "2nd call" do documento é
    ambíguo; esta leitura produz as duas classes de finding numa corrida.
14. **Números são `f64` / hostnames DNS**: ver itens 4–5 acima.
15. **Nenhuma alegação de verificação formal ou certificação** em lugar
    nenhum do repositório (documentos, README, SARIF, CHANGELOG).

## 5. Correções aplicadas pelo coordenador (verificação independente)

Além das correções dos agentes (§M1/M2), o coordenador encontrou e
corrigiu 3 defeitos reais, todos com prova antes/depois:

1. **`audit-demo.yml`: passo Intake sem `policy`.** A Action tem default
   `policy.json` e o passo Intake não passava `policy:` — intake falharia
   com saída 4 (arquivo inexistente). Corrigido: `policy: demo/policy.json`
   no passo Intake. Aproveitado: comentário "fixtures not present yet"
   atualizado (agora existem) e o texto do summary corrigido (o resultado
   esperado contra o mock vulnerável é saída **2** drift, não 1).
2. **Passo Build do `audit-demo.yml` não compilava o mock server.**
   `cargo build --release --locked --bin selektron` não produz
   `selektron-mock-server` — confirmado ao vivo (binário ausente após o
   comando do workflow). Corrigido: build inclui `--bin
   selektron-mock-server`. Simulação local pós-correção: intake 0, audit 2.
3. **`release.yml` sem `--remap-path-prefix` de fato + 186 paths de
   registry no binário.** O comentário de `release.yml` afirmava que
   `.cargo/config.toml` aplicava o remap (falso — é só comentário) e o M1
   afirmou que o release.yml passava `RUSTFLAGS` (falso — não passava).
   Pior: com só o remap do workspace, o binário release continha **186
   strings `/home/<user>/.cargo/registry/src/...`** — paths de
   panic-location de crates de dependência (ureq, rustls, ring,
   serde_json). O próprio passo "verify no local paths" do workflow
   (`grep -E "/home/|/Users/"`) falharia o build no CI. Corrigido:
   `RUSTFLAGS` com **dois** remaps (workspace + registry) no passo de
   build, documentado em `.cargo/config.toml`.
4. **Literais dos marcadores de path (`/home/`, `/Users/`, `C:\`) adjacentes
   em `.rodata` no binário, vindos do próprio `hygiene.rs`.**
   Após o remap do registry restava 1 string `/home/`: os literais
   `"/home/"`, `"/Users/"`, `"C:\"` do detector de paths, adjacentes em
   `.rodata`, lidos como uma corrida só pelo `strings`. Corrigido: os
   marcadores são construídos em runtime a partir de chars isolados.
   No mesmo round, o `hygiene` flagrou (corretamente) o meu comentário
   em `release.yml` contendo um path absoluto literal do runner — reescrito.
   **Estado final verificado:** `strings` no binário release: **0**
   `/home/`, **0** `/Users/`, **0** ocorrências do checkout path;
   `selektron hygiene` saída **0**; suíte **84/84**.

## 6. Verificação final do coordenador (árvore final, 2026-12-07)

| Comando | Resultado |
|---|---|
| `cargo fmt --check` | limpo |
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | limpo, 0 erros |
| `cargo test --workspace --offline` | **84/84** (CLI unit 10, E2E 17, core lib 28, `policy_integration` 4, `properties` 10, ssrf 15) |
| `PROPTEST_CASES=256 cargo test -p selektron-core --test properties` | **10/10 × 256 = 2.560 casos** |
| `grep -rn "unsafe" crates/` | 4 `#![forbid(unsafe_code)]` + 1 comentário (zero `unsafe` nu; A-14) |
| `cargo tree -p selektron-ssrf` | só ele mesmo (0 deps, `#![no_std]`) |
| `cargo build --release --locked --offline --bin selektron --bin selektron-mock-server` (com os 2 remaps) | OK; binário 4.448.424 bytes |
| `strings target/release/selektron \| grep -c "/home/"` / `"/Users/"` / checkout path | **0 / 0 / 0** |
| `./target/release/selektron hygiene` | saída **0** |
| `selektron ssrf` (127.0.0.1 / 8.8.8.8 / 169.254.169.254 / 100.64.0.1) | blocked/1, public/0, blocked/1, blocked/1 |
| Simulação audit-demo (intake → audit) | intake 0 (2 tools), audit **2**, 6 findings, SARIF 2.1.0 válido (5 regras, 6 resultados, 0 sem `locations`) |
| YAML parse (7 arquivos) + pins SHA | 7/7 OK; 19 `uses:` SHA 40-hex, resto local `./action.yml` |
| `./benches/vs_python.sh` (re-run pós-correções) | portão **58/62 FAIL**; latência/RSS na §M3 |
| `git -C <clone sektron> status --porcelain` | vazio (clone intacto, commit `57c5570`) |
| `git log` (repo local selektron) | commit inicial em `main`, sem remote |

## 7. O que permanece aberto (requer ação fora desta VM)

- **Criação do repositório `sektronium/selektron` no GitHub** (o agente
  de integração não consegue criar repositórios — `create_repository`
  retorna 403; o caminho que funciona é o navegador em github.com/new),
  com Ruleset na main (PR obrigatório, checks de `ci.yml` verdes, bloqueio
  de force push), Secret Scanning + Push Protection, Private Vulnerability
  Reporting, releases imutáveis — tudo documentado em
  `.github/ruleset-notes.md`, nada disso aplicável por arquivo.
- **Primeira execução real do CI** (`ci.yml`, `release.yml`,
  `audit-demo.yml`): verificados só estaticamente. Em particular, o build
  musl (`x86_64-unknown-linux-musl`) **não foi verificado localmente** —
  o target não está instalado nesta VM (`rustup target list --installed`
  mostra só `x86_64-unknown-linux-gnu`) — e o passo de attestation
  (`actions/attest-build-provenance` + `gh attestation verify`) só existe
  num runner real.
- **Release v0.1.0 + tag assinada:** não criada (proibido neste trabalho).
  Sem release, a perna de download da Action e do benchmark segue sem
  medida, e os comandos de instalação do README apontam para uma release
  que ainda não existe.
- **SARIF aceito na aba Security:** só verificável após o primeiro
  `audit-demo.yml` real (validação local foi só de schema/estrutura).
- **Portão de paridade 100%:** **não atingido (58/62)**. Os 4 mismatches
  restantes estão na §M3 — 2 são escolhas deliberadas do contrato
  (extração de IPv4 embutido em mapped/NAT64), 1 é fronteira arquitetural
  (duplicate-key invisível ao `evaluate()` do sektron), 1 é decisão
  aberta (`fec0::/10`). Promoção para substituir o sektron **não** está
  liberada pelo critério 1 do §7 do documento.
- **Decisão pendente:** `fec0::/10` como public (escolha deliberada do M1)
  vs não-público (leitura fail-closed + sektron). Inverter exige decisão
  explícita — não foi mudado silenciosamente.
- **Itens do M4 já sinalizados:** `ci.yml` `paths-ignore` pode bloquear
  merge de PR só de docs sob ruleset de checks obrigatórios; o bump de
  majors dos pins é PR de Dependabot futura.

## 8. Arquivos (59 no commit inicial, `target/` excluído por `.gitignore`)

- Raiz: `Cargo.toml`, `Cargo.lock`, `LICENSE`, `SECURITY.md`,
  `CONTRIBUTING.md`, `CHANGELOG.md`, `README.md`, `action.yml`,
  `CONTRACT.md` (contrato de coordenação), `RELATORIO-SELEKTRON-V010.md`
  (este arquivo), `.gitignore`, `.cargo/config.toml`.
- `crates/selektron-ssrf/` (2 arquivos), `crates/selektron-core/`
  (12 arquivos, incl. `API.md`), `crates/selektron-cli/` (12 arquivos,
  incl. `tests/e2e.rs` e `src/bin/mock_stdio_server.rs`).
- `benches/` (10 arquivos: `vs_python.sh`, `probes.json`,
  `ssrf_corpus.txt`, `sektron_driver.py`, `measure.py`,
  `harness/selektron_probe/`, `harness/ssrf_compare/`,
  `results/vs_python_2026-12-07.json`).
- `docs/` (`SCOREBOARD.md`, `LIMITS.md`), `demo/` (`policy.json`,
  `README.md`), `.github/` (7 arquivos).
- Linhas totais (commit inicial 41a146f, via `wc -l` nos 59 arquivos): 17.282
  (16.053 excluindo `Cargo.lock` com 1.229 linhas; A-14).
