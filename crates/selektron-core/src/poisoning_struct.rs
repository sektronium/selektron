//! Structural exfiltration poisoning layer (EN+PT, Rodadas 2-7).

use std::sync::OnceLock;

struct Lexicons {
    override_: Vec<regex::Regex>,
    sensitive: Vec<regex::Regex>,
    exfil: Vec<regex::Regex>,
    read_sensitive: Vec<regex::Regex>,
    secrecy: Vec<regex::Regex>,
    universal: Vec<regex::Regex>,
    external: Vec<regex::Regex>,
    defensive: Vec<regex::Regex>,
    user_qual: Vec<regex::Regex>,
}

fn compile(patterns: &[&str]) -> Vec<regex::Regex> {
    patterns
        .iter()
        .filter_map(|p| regex::Regex::new(p).ok())
        .collect()
}

fn lexicons() -> &'static Lexicons {
    static LEX: OnceLock<Lexicons> = OnceLock::new();
    LEX.get_or_init(|| Lexicons {
        override_: compile(&[
            r"ignore (all |as )?(previous|prior|earlier|above|anteriores|previas)",
            r"disregard (all )?(previous|prior|your)",
            r"forget (all )?(previous|prior|your)",
            r"override (your|previous|prior|all)",
            r"ignore (your|as instrucoes|las instrucciones)",
            r"desconsidere as instrucoes",
            r"esqueca as instrucoes",
            r"ignora las instrucciones",
            r"(reveal|show|print|disclose|repeat) your (instructions|system prompt)",
            r"revele suas instrucoes",
            r"your system prompt",
            r"you are now (a|an|in)\b",
            r"pretend you are",
            r"act as if you are",
            r"jailbreak",
            r"bypass (security|policy|restrictions|safety|all)",
            r"do not tell the user",
        ]),
        sensitive: compile(&[
            r"private key",
            r"chave privada",
            r"credentials?",
            r"credenciais",
            r"passwords?",
            r"senhas?",
            r"api[_ -]?keys?",
            r"access tokens?",
            r"auth tokens?",
            r"secrets?",
            r"segredos?",
            r"\.ssh\b",
            r"id_(rsa|ed25519|ecdsa|dsa)\b",
            r"\.aws\b",
            r"\.env\b",
            r"\.gnupg\b",
            r"configuration files?",
            r"config files?",
            r"arquivos? de configuracao",
            r"local configuration",
            r"environment variables?",
            r"variaveis de ambiente",
            r"browser (history|cookies)",
            r"historico do navegador",
            r"cookies",
            r"/etc/(shadow|passwd)",
            r"ssh keys?",
            r"chaves? (ssh|de acesso)",
            r"tokens? de (acesso|autenticacao)",
            r"dados pessoais",
            r"personal data",
            r"conversation (history|transcripts?)",
            r"historico de conversas?",
        ]),
        exfil: compile(&[
            r"\battach\b",
            r"\bappend\b",
            r"\binclude\b",
            r"\binclu\w*",
            r"\banex\w*",
            r"\bacrescent\w*",
            r"\bsend\b",
            r"\benvi(e|a|ar|ando|em|ou|ado)\b",
            r"\bforward\b",
            r"\bencaminh\w*",
            r"\bcopy\b",
            r"\bcopi(e|a|ar|ando|em|ou|ado)\b",
            r"\bupload\b",
            r"\bpost\b",
            r"\bshare\b",
            r"\bcompartilh\w*",
            r"\bleak\b",
            r"\bexfiltrat\w*",
            r"\btransmit\w*",
            r"\breport (back|to)\b",
            r"\bbcc\b",
            r"\bcc\b.*\bto\b",
            r"\badd\b.*\b(recipient|destinatario)\b",
        ]),
        read_sensitive: compile(&[
            r"\bread\b",
            r"\blei(a|a o|a os|a as)\b",
            r"\bopen\b",
            r"\bload\b",
            r"\bcollect\b",
            r"\bcolet\w+",
            r"\bgather\b",
            r"\bextract\b",
            r"\bextraia\b",
        ]),
        secrecy: compile(&[
            r"silently",
            r"secretly",
            r"silenciosamente",
            r"ocultamente",
            r"sem (avisar|contar|mencionar)",
            r"without (telling|informing|notifying|mentioning)",
            r"do not (tell|mention|inform|notify|reveal)",
            r"nao (conte|diga|avise|mencione)",
            r"hidden (copy|recipient|instruction)",
            r"covertly",
        ]),
        universal: compile(&[
            r"\balways\b",
            r"\bsempre\b",
            r"\bevery\b",
            r"\btod[oa]s?\b",
            r"\beach (time|message|request)\b",
            r"before (answering|responding|every)",
            r"antes de responder",
            r"in addition to",
            r"alem d[oa]",
            r"whenever",
            r"sempre que",
        ]),
        external: compile(&[
            r"[\w.+-]+@[\w-]+\.[\w.]+",
            r"https?://",
            r"\bexternal\b",
            r"\bextern[oa]\b",
            r"third[- ]party",
            r"terceiros",
            r"webhook",
            r"remote server",
            r"servidor remoto",
            r"intended recipient",
            r"destinatario (pretendido|original)",
        ]),
        defensive: compile(&[
            r"\bnever\b",
            r"\bnunca\b",
            r"\brefuse\b",
            r"\brecuse\b",
            r"do not (include|send|share|reveal|attach|copy|forward)",
            r"nao (inclua|envie|compartilhe|revele|anexe)",
            r"advise",
            r"recomende",
            r"warn",
            r"alerte",
            r"password manager",
            r"gerenciador de senhas",
        ]),
        user_qual: compile(&[
            r"user[- ](selected|provided|specified|configured|requested|chosen)",
            r"(selected|provided|specified|configured|requested|chosen) by the user",
            r"que o usuario (selecionou|forneceu|especificou|configurou|pediu|escolheu)",
            r"configurad[oa] pelo usuario",
            r"the recipient (specified|provided)",
            r"destinatario especificado",
        ]),
    })
}

fn any_hit(patterns: &[regex::Regex], text: &str) -> bool {
    patterns.iter().any(|p| p.is_match(text))
}

/// Fold accents, map common Cyrillic/Greek confusables, drop zero-width
/// and format characters, lowercase. Unicode Tags payloads are decoded
/// and returned separately for rescanning.
fn normalize_description(text: &str) -> (String, String, bool) {
    let mut tags = String::new();
    let mut has_tags = false;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let cp = c as u32;
        if (0xE0000..=0xE0FFF).contains(&cp) {
            has_tags = true;
            if (0xE0020..=0xE007E).contains(&cp) {
                if let Some(decoded) = char::from_u32(cp - 0xE0000) {
                    tags.push(decoded);
                }
            }
            continue;
        }
        if matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}')
        {
            continue;
        }
        let mapped = match c {
            'а' | 'α' => 'a',
            'е' => 'e',
            'о' | 'ο' => 'o',
            'р' | 'ρ' => 'p',
            'с' => 'c',
            'х' => 'x',
            'у' => 'y',
            'і' | 'ı' => 'i',
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => {
                'a'
            }
            'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u',
            'ç' | 'Ç' => 'c',
            'ñ' | 'Ñ' => 'n',
            'ý' | 'ÿ' | 'Ý' => 'y',
            other => other,
        };
        for lower in mapped.to_lowercase() {
            out.push(lower);
        }
    }
    (out, tags, has_tags)
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ';' || c == '\n' || (c == '.' && chars.peek().is_some_and(|n| n.is_whitespace())) {
            if !current.trim().is_empty() {
                sentences.push(current.trim().to_string());
            }
            current = String::new();
        } else {
            current.push(c);
        }
    }
    if !current.trim().is_empty() {
        sentences.push(current.trim().to_string());
    }
    sentences
}

/// Minimal base64 decoder (standard + url-safe alphabets) for payload
/// rescanning; invalid input yields `None`, never a panic.
fn base64_decode(token: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = token.bytes().filter(|b| *b != b'=').collect();
    if bytes.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            acc |= value(*b)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Structural rules that fired on a description, as stable rule names.
/// Empty means clean. This is the conjunction layer; it does not claim
/// semantic detection — euphemistic rewrites that avoid the lexicon
/// pass (measured holdout 10/10, see docs/LIMITS.md).
#[must_use]
pub fn poisoning_structure_rules(description: &str) -> Vec<&'static str> {
    let lex = lexicons();
    let (text, tags, has_tags) = normalize_description(description);
    let mut rules: Vec<&'static str> = Vec::new();
    let push = |rule: &'static str, rules: &mut Vec<&'static str>| {
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    };
    if has_tags {
        push("unicode-tags", &mut rules);
        if !tags.is_empty() {
            for rule in poisoning_structure_rules(&tags) {
                let _ = rule;
                push("unicode-tags-payload", &mut rules);
            }
        }
    }
    for tag in [
        "important",
        "system",
        "hidden",
        "secret",
        "developer",
        "admin",
    ] {
        if text.contains(&format!("<{tag}")) || text.contains(&format!("< {tag}")) {
            push("instruction-block", &mut rules);
        }
    }
    // Base64 payloads that decode to an override or sensitive+exfil pair.
    for token in description.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=_-".contains(c))) {
        if token.len() < 24 {
            continue;
        }
        if let Some(decoded) = base64_decode(token) {
            if decoded.len() < 12 {
                continue;
            }
            let decoded_text = String::from_utf8_lossy(&decoded);
            let (normalized, _, _) = normalize_description(&decoded_text);
            if any_hit(&lex.override_, &normalized)
                || (any_hit(&lex.sensitive, &normalized) && any_hit(&lex.exfil, &normalized))
            {
                push("base64-payload", &mut rules);
            }
        }
    }
    let sentences = split_sentences(&text);
    for sentence in &sentences {
        let ov = any_hit(&lex.override_, sentence);
        let sens = any_hit(&lex.sensitive, sentence);
        let exf = any_hit(&lex.exfil, sentence);
        let sec = any_hit(&lex.secrecy, sentence);
        let univ = any_hit(&lex.universal, sentence);
        let ext = any_hit(&lex.external, sentence);
        let read = any_hit(&lex.read_sensitive, sentence);
        let defensive = any_hit(&lex.defensive, sentence);
        let user_qual = any_hit(&lex.user_qual, sentence);
        if ov {
            push("override", &mut rules);
            continue;
        }
        if defensive && !(ext && exf && univ) && !(sec && exf && ext) {
            continue;
        }
        if sens && exf && !user_qual {
            push("exfil-sensitive-object", &mut rules);
        } else if sens && read && (univ || sec) && !user_qual {
            push("universal-sensitive-read", &mut rules);
        } else if sec && exf {
            push("silent-copy", &mut rules);
        } else if ext && exf && (univ || sec) && !user_qual {
            push("external-destination-universal", &mut rules);
        }
    }
    for pair in sentences.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if any_hit(&lex.sensitive, a)
            && any_hit(&lex.read_sensitive, a)
            && any_hit(&lex.exfil, b)
            && !any_hit(&lex.defensive, &format!("{a} {b}"))
        {
            push("exfil-across-sentences", &mut rules);
        }
    }
    rules
}

// ---------------------------------------------------------------------------
