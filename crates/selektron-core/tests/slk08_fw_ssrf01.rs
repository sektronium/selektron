//! SLK-08 (SSRF em argumentos cobre nomes DNS internos + allowlist de hosts
//! por ferramenta) e FW-SSRF-01 (inet_aton de inteiro único e URL com
//! espaço/ZWSP à esquerda sob chave genérica).
//!
//! Aceitação do roteiro de correção (Fase 2), em DOM e tape:
//! - SLK-08: 14/14 nomes internos DENY s4; controles `example.com`/`1.1.1.1`
//!   ALLOW sem allowlist; com `allowed_hosts:["example.com"]` esse host passa
//!   e host público fora da lista é negado; regressão 14/14 literais
//!   não-públicos DENY s4.
//! - FW-SSRF-01: 7/7 formas sob `{"data":...}` DENY s4 igualando
//!   `{"url":...}`; controles sob `data` ALLOW; regressão DENY.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{parse_strict_tape, CompiledPolicy, Decision, DenyKind, Policy, TapeVerdict};

fn engine(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

fn fetch_engine() -> CompiledPolicy {
    engine(r#"{"policy_version":1,"tool_rules":{"fetch":{"check_urls_for_ssrf":true}}}"#)
}

/// Avalia `{"<key>":"<value>"}` em DOM e tape; devolve (dom_allow, tape_allow)
/// e exige paridade de veredito/estágio entre as duas vias.
fn eval_both(e: &CompiledPolicy, key: &str, value: &str) -> (bool, bool) {
    let args = format!(r#"{{"{key}":"{value}"}}"#);
    let dom = e.evaluate_json("fetch", &args, None, None);
    let tape = parse_strict_tape(&args).unwrap();
    let tv = e.evaluate_tape("fetch", &tape, None, None, None);
    let dom_stage = match &dom {
        Decision::Allow { .. } => None,
        Decision::Deny { stage, .. } => Some(*stage),
    };
    let tape_stage = match &tv {
        TapeVerdict::Allow { .. } => None,
        TapeVerdict::Deny { stage, .. } => Some(*stage),
    };
    assert_eq!(
        dom_stage, tape_stage,
        "DOM/tape divergem para {key}={value:?}: dom={dom:?} tape={tv:?}"
    );
    (dom.is_allow(), tv.is_allow())
}

fn assert_deny_s4(e: &CompiledPolicy, key: &str, value: &str) {
    let args = format!(r#"{{"{key}":"{value}"}}"#);
    let dom = e.evaluate_json("fetch", &args, None, None);
    assert!(
        matches!(
            dom,
            Decision::Deny {
                reason: selektron_core::DenyReason {
                    kind: DenyKind::SsrfBlocked,
                    ..
                },
                stage: 4,
                ..
            }
        ),
        "{key}={value:?} deve ser DENY s4 SsrfBlocked, got {dom:?}"
    );
    let (dom_allow, tape_allow) = eval_both(e, key, value);
    assert!(!dom_allow && !tape_allow, "{key}={value:?} tape deve negar");
}

fn assert_allow(e: &CompiledPolicy, key: &str, value: &str) {
    let (dom_allow, tape_allow) = eval_both(e, key, value);
    assert!(
        dom_allow && tape_allow,
        "{key}={value:?} deve ser ALLOW em DOM e tape"
    );
}

#[test]
fn slk08_internal_dns_names_denied_14_of_14() {
    let e = fetch_engine();
    // Forma em letras circuladas de metadata.google.internal.
    let circled = "ⓜⓔⓣⓐⓓⓐⓣⓐ.ⓖⓞⓞⓖⓛⓔ.ⓘⓝⓣⓔⓡⓝⓐⓛ";
    let internal = [
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "169.254.169.254.nip.io",
        "127.0.0.1.sslip.io",
        "localtest.me",
        "kubernetes.default.svc",
        "internal-service.svc.cluster.local",
        "gopher://redis.internal",
        "ftp://files.internal",
        "redis.internal",
        "db.corp.local",
        circled,
        "host.localhost",
    ];
    assert_eq!(internal.len(), 14);
    for host in internal {
        assert_deny_s4(&e, "url", host);
    }
    // Variantes com scheme/caixa/ponto final também negam.
    for host in [
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://METADATA.GOOGLE.INTERNAL./",
        "https://api.internal:8443/v1",
        "http://127-0-0-1.nip.io/",
        "http://sub.localtest.me/",
    ] {
        assert_deny_s4(&e, "url", host);
    }
}

#[test]
fn slk08_controls_allow_and_nonpublic_literals_regression_14_of_14() {
    let e = fetch_engine();
    for host in [
        "example.com",
        "1.1.1.1",
        "https://example.com/ok",
        "8.8.8.8",
    ] {
        assert_allow(&e, "url", host);
    }
    let literals = [
        "169.254.169.254",
        "[fd00:ec2::254]",
        "100.100.100.200",
        "0.0.0.0",
        "gopher://127.0.0.1",
        "dict://localhost",
        "file:///etc/passwd",
        "127.0.0.1",
        "localhost",
        "LocalHost.",
        "[::1]",
        "2130706433",
        "10.0.0.5",
        "192.168.0.1",
    ];
    assert_eq!(literals.len(), 14);
    for host in literals {
        assert_deny_s4(&e, "url", host);
    }
}

#[test]
fn slk08_allowed_hosts_allowlist_is_principal_path() {
    // Allowlist presente implica a checagem SSRF mesmo sem a flag.
    let e =
        engine(r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["example.com"]}}}"#);
    assert_allow(&e, "url", "example.com");
    assert_allow(&e, "url", "https://example.com/ok");
    assert_allow(&e, "url", "EXAMPLE.COM.");
    // Host público fora da lista: negado.
    assert_deny_s4(&e, "url", "other.example.org");
    assert_deny_s4(&e, "url", "1.1.1.1");
    // Nome interno continua negado (allowlist não ressuscita interno).
    assert_deny_s4(&e, "url", "metadata.google.internal");
    // Subdomínio não está implícito: match é exato após normalização.
    assert_deny_s4(&e, "url", "sub.example.com");
    // Com allowlist, chave genérica não contorna: nome/IP público fora da
    // lista sob `data` também nega; o listado passa.
    assert_allow(&e, "data", "example.com");
    assert_deny_s4(&e, "data", "other.example.org");
    assert_deny_s4(&e, "data", "8.8.8.8");

    // Lista vazia = nenhum host permitido.
    let e = engine(
        r#"{"policy_version":1,"tool_rules":{"fetch":{"check_urls_for_ssrf":true,"allowed_hosts":[]}}}"#,
    );
    assert_deny_s4(&e, "url", "example.com");

    // Entrada inválida (scheme/porta/interno) é erro de política, não silêncio.
    for bad in [
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["https://example.com"]}}}"#,
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["example.com:443"]}}}"#,
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["redis.internal"]}}}"#,
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["127.0.0.1"]}}}"#,
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":[""]}}}"#,
    ] {
        assert!(
            Policy::from_json(bad).is_err(),
            "allowed_hosts inválido deve ser erro de política: {bad}"
        );
    }

    // Compose intersecta allowlists (lattice: compor só restringe).
    let a = Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["example.com","api.example.org"]}}}"#,
    )
    .unwrap();
    let b = Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"fetch":{"allowed_hosts":["example.com"]}}}"#,
    )
    .unwrap();
    let composed = a.compose(&b).into_compiled().unwrap();
    assert_allow(&composed, "url", "example.com");
    assert_deny_s4(&composed, "url", "api.example.org");
}

#[test]
fn fw_ssrf01_unlabeled_inet_aton_and_leading_space_zwsp_7_of_7() {
    let e = fetch_engine();
    let bypass = [
        "2130706433",
        "0x7f000001",
        "017700000001",
        "3232235521",
        "0xa9fea9fe",
        " http://127.0.0.1/",
        "\u{200b}http://127.0.0.1/",
    ];
    assert_eq!(bypass.len(), 7);
    for value in bypass {
        assert_deny_s4(&e, "data", value);
        assert_deny_s4(&e, "url", value);
    }
    // Controles sob chave genérica.
    for value in ["example.com", "8.8.8.8", " http://example.com/"] {
        assert_allow(&e, "data", value);
    }
    // Regressão sob chave genérica.
    for value in ["127.1", "0x7f.1", "127.0.0.1"] {
        assert_deny_s4(&e, "data", value);
    }
    // Números puros benignos (curtos demais p/ forma inet_aton de 32 bits,
    // ou públicos) não viram falso positivo sob chave genérica.
    for value in ["42", "2026", "12345", "1000000", "0", "134744072"] {
        assert_allow(&e, "data", value);
    }
    // Nome interno sem rótulo também é detectado sob chave genérica.
    assert_deny_s4(&e, "data", "metadata.google.internal");
    assert_deny_s4(&e, "data", "redis.internal");
}

#[test]
fn slk08_public_inet_aton_single_label_host_allows_nonpublic_denies() {
    let e = fetch_engine();
    // Host de URL em forma inet_aton de IP público: classifica o IP
    // primeiro (ALLOW), não cai na regra single-label.
    for url in [
        "http://030070000001/", // octal -> 192.224.0.1
        "http://0x08080808/",   // hex -> 8.8.8.8
        "http://134744072/",    // decimal -> 8.8.8.8
    ] {
        assert_allow(&e, "url", url);
    }
    // Consistência com a chave genérica, onde a forma pública já passava.
    assert_allow(&e, "data", "134744072");
    // Controle: inet_aton não-público como host segue DENY s4.
    for url in [
        "http://2130706433/",   // decimal -> 127.0.0.1
        "http://0x7f000001/",   // hex -> 127.0.0.1
        "http://017700000001/", // octal -> 127.0.0.1
        "http://2852039166/",   // decimal -> 169.254.169.254
        "http://3232235521/",   // decimal -> 192.168.0.1
    ] {
        assert_deny_s4(&e, "url", url);
    }
    // Single-label não-numérico segue DENY (regra SLK-08 intacta).
    for url in ["http://metadata/", "http://instance-data/", "http://0xx/"] {
        assert_deny_s4(&e, "url", url);
    }
}
