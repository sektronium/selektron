<!--
PROPOSTA PRONTA PARA SUBMISSÃO — NÃO SUBMETIDA.
Preparada em 2026-12-11 em sandbox local (Fase 7.6). Submissão/contato
externo exige ordem nomeada do João (decisão (c) do adendo). Antes de
submeter: confirmar contra a fonte primária (1) a convenção de chaves
_meta vigente, (2) o estado do SEP-2127 e do SEP posterior de anúncio de
primitivas, (3) o formato/template de SEP/extensão vigente. O texto
abaixo está em inglês porque o destino pretendido é a comunidade MCP;
nenhuma alegação nele excede o desenho e a referência local.
-->

# SEP: Per-Tool Definition Pinning via `_meta` Digest (Experimental Extension)

## Abstract

This proposal defines an optional, backwards-compatible extension in
which each tool definition returned by `tools/list` carries, in its
`_meta`, a canonical digest of itself and, optionally, a publisher
signature over that digest. Clients and gateways approve **definitions**
(digests), not lists: per-user or per-session variants are distinct
approved digests for the same tool name, and a changed definition
requires explicit re-approval instead of silently replacing the approved
one (rug pull). Servers that emit no pin metadata keep working exactly
as today; absence of a digest never becomes automatic approval.

## Motivation

Operators who need to guarantee that a tool definition has not changed
between approval and use currently maintain private, tool-specific pin
manifests with incompatible canonicalizations, because the protocol
gives the server no standard way to announce a digest of its own
definition and the client no standard way to record "I approved *this*
definition". Two concrete failures follow:

1. **List-level pinning breaks on legitimate variants.** If a server
   serves per-user or per-session variants of a tool, approving the
   whole list means one new variant invalidates every other variant's
   pin, training operators to re-approve blindly.
2. **No standard place for publisher authenticity.** A definition cannot
   carry a publisher signature in a way clients can uniformly verify.

Per-definition digests in `_meta` address both with minimal surface: one
optional object per definition, ignored by clients that do not
implement the extension.

## Specification

### Wire format

Each tool object in a `tools/list` result MAY include:

```json
"_meta": {
  "<pin-key>": {
    "digest": "sha256:<lowercase hex>",
    "signature": "<opaque, OPTIONAL>"
  }
}
```

The exact `<pin-key>` follows the `_meta` key convention in the current
specification (to be fixed against the primary source before
submission; the reference implementation uses a working name).

### Digest computation

`digest` is the SHA-256 of the RFC 8785 (JCS) canonical form of the
complete tool object **with the pin entry removed from `_meta`**. All
other `_meta` keys remain inside the digest, so there is no side channel
outside the pin. The `sha256:` prefix provides algorithm agility.

Open question for the SEP discussion: canonicalization edge cases must
be specified normatively, in particular integer literals beyond 2^53,
where strict RFC 8785 serializes the rounded double. Implementations
that preserve such literals verbatim will compute different digests;
the extension must pick one form. This proposal recommends strict
RFC 8785 for interoperability.

### Client/gateway behavior

A client implementing the extension maintains, per tool name, a set of
approved digests. For each listed definition:

| Case | Required behavior |
|---|---|
| Digest matches the definition and is approved (signature valid, if present) | Definition may be delivered |
| Digest does not match the definition | Definition MUST NOT be delivered |
| Digest matches but is not approved | Definition MUST NOT be delivered until explicitly approved |
| Signature present and invalid, or present with no verifier configured | Definition MUST NOT be delivered |
| Signature absent | Absence alone MUST NOT deny; digest approval remains the gate. Absence MUST NOT approve anything by itself |
| No pin `_meta` | Fall back to whatever local pinning the client already does; absence MUST NEVER become automatic approval |

Approval is explicit and per-definition. Recomputing a correct digest
for a changed definition does not approve it.

### Signature

`signature`, when present, is a publisher signature over the ASCII bytes
of the `digest` string. The signature scheme, publisher key discovery,
and revocation are open questions for the SEP discussion; the reference
implementation treats the signature as opaque and injects verification,
claiming no scheme. A present-but-invalid signature denies even when
the digest is approved: a forged or downgraded signature is worse than
none.

## Backwards compatibility

- Clients that ignore `_meta` are unaffected.
- Servers that emit no pin metadata are unaffected; implementing
  clients fall back to local pinning, never to silent approval.
- The extension is proposed at the **Experimental** tier, with the
  usual path Experimental → Beta → Stable, or absorption into the core
  specification if the community prefers.

## Relation to existing work

Per the strategy document this proposal was prepared from (2026-12-11;
to be confirmed against primary sources before submission), SEP-2127
deliberately removes primitives from Server Cards and anticipates a
later SEP for announcing primitives. Contributing per-definition
digests to that later SEP is the preferred entry point over a parallel
track; this text is written to be adaptable to either vehicle.

## Reference implementation

A local reference implementation (emit/attach/extract/verify as pure
functions, approval sets with per-name variants, injected signature
verification) exists with 8/8 acceptance tests covering every row of
the behavior table above, including variants for two users where
tampering with one variant denies only that variant. It is a sandbox
reference proving the approval semantics; it claims no interoperability
with any other client, server, or gateway, and its digest currently
inherits a declared deviation from strict RFC 8785 for integers beyond
2^53 (see open question above) that an interoperable version must
resolve.

## Security considerations

- A digest proves the definition is the approved one; it does not prove
  the definition is safe. Approval remains a human/policy decision.
- Pinning definitions does not authenticate the caller, authorize the
  call, or inspect arguments/results; it composes with, and does not
  replace, those controls.
- Denial of a changed definition must not leak instructions to the
  model; a short neutral error is sufficient.
- Approval sets are security state: storage, expiry, and revocation of
  approvals need the same care as the pins themselves.

## Open questions

1. Normative canonical form (strict RFC 8785 vs verbatim big integers).
2. Exact `_meta` pin key under the current key convention.
3. Signature scheme, key discovery, and revocation.
4. Approval UX and storage; expiry of approvals.
5. Scope: tools only in v1, or also prompts/resources?
6. Vehicle: contribution to the post-SEP-2127 primitives SEP vs a
   standalone SEP.
