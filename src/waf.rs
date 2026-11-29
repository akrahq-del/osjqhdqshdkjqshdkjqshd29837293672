#![allow(dead_code, unused_variables)]

//! WAF detection et bypass — fingerprint, rotation profils, encodage chemins

use crate::fetch::FetchResponse;

pub fn detect_waf(response: &FetchResponse) -> Option<WafType> {
    if let Some(server) = response.headers.get("server") {
        if let Ok(s) = server.to_str() {
            let lower = s.to_lowercase();
            if lower.contains("cloudflare") {
                return Some(WafType::Cloudflare);
            }
            if lower.contains("akamai") {
                return Some(WafType::Akamai);
            }
            if lower.contains("imperva") || lower.contains("incapsula") {
                return Some(WafType::Imperva);
            }
        }
    }
    
    for (name, value) in response.headers.iter() {
        let name_str = name.as_str().to_lowercase();
        if name_str.contains("cf-ray") {
            return Some(WafType::Cloudflare);
        }
        if name_str.contains("x-sucuri-id") {
            return Some(WafType::Sucuri);
        }
        if name_str.contains("x-akamai") {
            return Some(WafType::Akamai);
        }
    }
    
    if response.status == 403 || response.status == 406 {
        if let Ok(body) = response.text() {
            let lower = body.to_lowercase();
            if lower.contains("cloudflare") || lower.contains("cf-ray") {
                return Some(WafType::Cloudflare);
            }
            if lower.contains("imperva") || lower.contains("incapsula") {
                return Some(WafType::Imperva);
            }
            if lower.contains("access denied") || lower.contains("blocked") {
                return Some(WafType::Unknown);
            }
        }
    }
    
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafType {
    Cloudflare,
    Akamai,
    Imperva,
    Sucuri,
    F5,
    Aws,
    Unknown,
}

impl WafType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::Akamai => "Akamai",
            Self::Imperva => "Imperva",
            Self::Sucuri => "Sucuri",
            Self::F5 => "F5",
            Self::Aws => "AWS WAF",
            Self::Unknown => "Unknown",
        }
    }
}

pub fn encode_path_bypass(path: &str) -> Vec<String> {
    let mut variants = vec![path.to_string()];
    
    if path.contains('/') {
        variants.push(path.replace('/', "//"));
        variants.push(path.replace('/', "/./"));
        variants.push(path.replace('/', "/%2f"));
        variants.push(path.replace('/', "/%2F"));
    }
    
    if path.contains('.') {
        variants.push(path.replace('.', "%2e"));
        variants.push(path.replace('.', "%2E"));
    }
    
    variants.push(format!("{path};"));
    variants.push(format!("{path}?"));
    variants.push(format!("{path}."));
    variants.push(format!("{path}/"));
    
    variants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_path_bypass() {
        let variants = encode_path_bypass("/.env");
        assert!(variants.len() > 1);
        assert!(variants.contains(&"//".to_string() + ".env"));
        assert!(variants.contains(&"/.env;".to_string()));
    }
}
