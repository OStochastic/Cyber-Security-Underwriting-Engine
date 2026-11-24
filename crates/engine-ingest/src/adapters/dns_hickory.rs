use std::net::IpAddr;

use async_trait::async_trait;
use engine_core::{DmarcPolicy, DnsEmailPosture, EngineError, EngineResult, SpfPolicy};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;

use crate::traits::DnsProvider;

pub struct HickoryDnsProvider {
    resolver: TokioAsyncResolver,
}

impl HickoryDnsProvider {
    pub fn new() -> Self {
        let mut opts = ResolverOpts::default();
        opts.attempts = 2;
        let resolver = TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), opts);
        Self { resolver }
    }
}

impl Default for HickoryDnsProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl DnsProvider for HickoryDnsProvider {
    async fn resolve_ips(&self, domain: &str) -> EngineResult<Vec<IpAddr>> {
        let lookup = self
            .resolver
            .lookup_ip(domain)
            .await
            .map_err(|e| EngineError::Ingestion {
                provider: "dns_hickory".into(),
                message: format!("failed to resolve IPs for '{domain}': {e}"),
            })?;
        Ok(lookup.iter().collect())
    }

    async fn inspect_email_posture(&self, domain: &str) -> EngineResult<DnsEmailPosture> {
        let mut posture = DnsEmailPosture::default();

        // 1. SPF via root TXT records.
        if let Ok(txt_lookup) = self.resolver.txt_lookup(domain).await {
            for record in txt_lookup.iter() {
                let text = record.to_string();
                if text.to_ascii_lowercase().starts_with("v=spf1") {
                    posture.has_spf = true;
                    posture.spf_policy = parse_spf_policy(&text);
                    posture.spf_record = Some(text);
                    break;
                }
            }
        }

        // 2. DMARC via _dmarc.<domain> TXT records.
        let dmarc_host = format!("_dmarc.{domain}");
        if let Ok(dmarc_lookup) = self.resolver.txt_lookup(dmarc_host.as_str()).await {
            for record in dmarc_lookup.iter() {
                let text = record.to_string();
                if text.to_ascii_lowercase().starts_with("v=dmarc1") {
                    let (policy, pct) = parse_dmarc_record(&text);
                    posture.has_dmarc = true;
                    posture.dmarc_policy = policy;
                    posture.dmarc_pct = pct;
                    posture.dmarc_record = Some(text);
                    break;
                }
            }
        }

        // 3. MX records.
        if let Ok(mx_lookup) = self.resolver.mx_lookup(domain).await {
            posture.mx_records = mx_lookup
                .iter()
                .map(|mx| mx.exchange().to_string().trim_end_matches('.').to_string())
                .collect();
        }

        // 4. Passive DNSSEC indicator via DNSKEY lookup.
        if let Ok(dnskey) = self.resolver.lookup(domain, RecordType::DNSKEY).await {
            posture.dnssec_enabled = dnskey.iter().next().is_some();
        }

        Ok(posture)
    }
}

pub fn parse_spf_policy(record: &str) -> SpfPolicy {
    let lower = record.to_ascii_lowercase();
    for token in lower.split_whitespace() {
        match token {
            "-all" => return SpfPolicy::HardFail,
            "~all" => return SpfPolicy::SoftFail,
            "?all" => return SpfPolicy::Neutral,
            "+all" | "all" => return SpfPolicy::Permissive,
            _ => {}
        }
    }
    SpfPolicy::Neutral
}

pub fn parse_dmarc_record(record: &str) -> (DmarcPolicy, Option<u8>) {
    let mut policy = DmarcPolicy::Missing;
    let mut pct = None;

    for part in record.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            match key.as_str() {
                "p" => {
                    policy = match val.as_str() {
                        "reject" => DmarcPolicy::Reject,
                        "quarantine" => DmarcPolicy::Quarantine,
                        "none" => DmarcPolicy::None,
                        _ => DmarcPolicy::Missing,
                    };
                }
                "pct" => {
                    if let Ok(parsed) = val.parse::<u8>() {
                        pct = Some(parsed.min(100));
                    }
                }
                _ => {}
            }
        }
    }
    (policy, pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spf_policies() {
        assert_eq!(
            parse_spf_policy("v=spf1 include:_spf.google.com -all"),
            SpfPolicy::HardFail
        );
        assert_eq!(parse_spf_policy("v=spf1 mx ~all"), SpfPolicy::SoftFail);
        assert_eq!(parse_spf_policy("v=spf1 +all"), SpfPolicy::Permissive);
    }

    #[test]
    fn parses_dmarc_records() {
        assert_eq!(
            parse_dmarc_record("v=DMARC1; p=reject; rua=mailto:sec@example.se; pct=100"),
            (DmarcPolicy::Reject, Some(100))
        );
        assert_eq!(
            parse_dmarc_record("v=DMARC1; p=quarantine; pct=50"),
            (DmarcPolicy::Quarantine, Some(50))
        );
        assert_eq!(
            parse_dmarc_record("v=DMARC1; p=none"),
            (DmarcPolicy::None, None)
        );
    }
}
