use engine_core::{
    ControlDiscrepancy, ControlSubscores, DmarcPolicy, ExternalAttackSurface, FactorSource,
    FindingSeverity, PatchCadence, RiskCategory, RiskFactorEvaluation, RiskModelConfig,
    ScoreBreakdown, SpfPolicy, TechnicalSubscores, TestFrequency, TlsVersion,
    UnderwritingApplication,
};

pub struct ScoringOutput {
    pub scores: ScoreBreakdown,
    pub risk_factors: Vec<RiskFactorEvaluation>,
    pub discrepancies: Vec<ControlDiscrepancy>,
}

pub fn compute_scores(
    app: &UnderwritingApplication,
    surface: &ExternalAttackSurface,
    cfg: &RiskModelConfig,
) -> ScoringOutput {
    let mut factors = Vec::new();

    // --- Technical subscores (each 0..=100, higher = higher risk) ---
    let net_score = score_network_exposure(surface, &mut factors);
    let vuln_hdr_score = score_vulns_and_headers(surface, &mut factors);
    let dns_score = score_dns_email(surface, &mut factors);
    let tls_score = score_tls(surface, &mut factors);

    let technical_score = clamp_round(
        net_score * cfg.technical_subweights.network_exposure
            + vuln_hdr_score * cfg.technical_subweights.vulnerabilities_and_headers
            + dns_score * cfg.technical_subweights.dns_email
            + tls_score * cfg.technical_subweights.tls,
    );

    // --- Internal control subscores (each 0..=100, higher = higher risk) ---
    let id_score = score_identity(app, &mut factors);
    let ep_score = score_endpoint(app, &mut factors);
    let bkp_score = score_backups(app, &mut factors);
    let patch_gov_score = score_patching_governance(app, &mut factors);

    let controls_score = clamp_round(
        id_score * cfg.control_subweights.identity
            + ep_score * cfg.control_subweights.endpoint
            + bkp_score * cfg.control_subweights.backups
            + patch_gov_score * cfg.control_subweights.patching_and_governance,
    );

    // --- Cross-check discrepancies between questionnaire and external telemetry ---
    let (discrepancies, raw_penalty) = evaluate_discrepancies(app, surface, &mut factors);
    let discrepancy_penalty = round2(raw_penalty.min(cfg.weights.max_discrepancy_penalty));

    let combined_risk_score = clamp_round(
        technical_score * cfg.weights.technical
            + controls_score * cfg.weights.controls
            + discrepancy_penalty,
    );

    ScoringOutput {
        scores: ScoreBreakdown {
            technical_score,
            controls_score,
            discrepancy_penalty,
            combined_risk_score,
            technical_weight: cfg.weights.technical,
            controls_weight: cfg.weights.controls,
            technical_subscores: TechnicalSubscores {
                network_exposure: round2(net_score),
                vulnerabilities_and_headers: round2(vuln_hdr_score),
                dns_email: round2(dns_score),
                tls: round2(tls_score),
            },
            control_subscores: ControlSubscores {
                identity: round2(id_score),
                endpoint: round2(ep_score),
                backups: round2(bkp_score),
                patching_and_governance: round2(patch_gov_score),
            },
        },
        risk_factors: factors,
        discrepancies,
    }
}

fn score_network_exposure(
    surface: &ExternalAttackSurface,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let exp = &surface.network_exposure;

    if exp.exposed_rdp {
        pts += 50.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-RDP".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Publicly Exposed RDP (TCP/3389)".into(),
            severity: FindingSeverity::Critical,
            impact_points: 50.0,
            rationale: "Direct internet-facing RDP is one of the primary initial access vectors for ransomware.".into(),
            evidence: format!("Port 3389 observed on {}", surface.target_domain),
            recommendation: Some("Remove direct RDP exposure and require VPN with MFA.".into()),
        });
    }

    if exp.exposed_smb {
        pts += 45.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-SMB".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Publicly Exposed SMB (TCP/445)".into(),
            severity: FindingSeverity::Critical,
            impact_points: 45.0,
            rationale: "Exposing SMB to the public internet enables credential relay, lateral movement, and wormable exploits.".into(),
            evidence: format!("Port 445 observed on {}", surface.target_domain),
            recommendation: Some("Block TCP/445 at the perimeter firewall immediately.".into()),
        });
    }

    if !exp.exposed_databases.is_empty() {
        let db_pts = (exp.exposed_databases.len() as f64 * 30.0).min(60.0);
        pts += db_pts;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-DB".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Publicly Exposed Database Ports".into(),
            severity: FindingSeverity::High,
            impact_points: db_pts,
            rationale: "Database services exposed to the internet sharply increase data exfiltration and extortion risk.".into(),
            evidence: format!("Exposed database ports: {:?}", exp.exposed_databases),
            recommendation: Some("Restrict database listeners to private subnets only.".into()),
        });
    }

    if !exp.exposed_insecure_remote.is_empty() {
        let rem_pts = (exp.exposed_insecure_remote.len() as f64 * 25.0).min(50.0);
        pts += rem_pts;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-LEGACY-REMOTE".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Insecure Legacy Remote Protocols Exposed".into(),
            severity: FindingSeverity::High,
            impact_points: rem_pts,
            rationale: "Legacy protocols such as Telnet, FTP, or VNC transmit weak or cleartext authentication.".into(),
            evidence: format!("Exposed insecure ports: {:?}", exp.exposed_insecure_remote),
            recommendation: Some("Disable Telnet/FTP/VNC on public interfaces and migrate to encrypted alternatives.".into()),
        });
    }

    let extra_high_risk = exp
        .exposed_services
        .iter()
        .filter(|s| s.is_high_risk && s.port != 3389 && s.port != 445)
        .count();
    if extra_high_risk > 0 && exp.exposed_databases.is_empty() && exp.exposed_insecure_remote.is_empty() {
        let p = (extra_high_risk as f64 * 15.0).min(30.0);
        pts += p;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-HIGHRISK".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Additional High-Risk Services Exposed".into(),
            severity: FindingSeverity::Medium,
            impact_points: p,
            rationale: "Non-standard or management ports exposed externally widen the attack surface.".into(),
            evidence: format!("{extra_high_risk} additional high-risk service(s) detected"),
            recommendation: Some("Audit perimeter firewall rules and restrict management interfaces.".into()),
        });
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-NET-CLEAN".into(),
            category: RiskCategory::NetworkExposure,
            source: FactorSource::Technical,
            title: "Clean External Port Footprint".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "No high-risk remote management or database ports were observed publicly.".into(),
            evidence: format!(
                "{} total exposed service(s) across {} resolved IP(s)",
                exp.exposed_services.len(),
                surface.resolved_ips.len()
            ),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_vulns_and_headers(
    surface: &ExternalAttackSurface,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let v = &surface.vulnerabilities;

    if v.kev_count > 0 {
        let p = (v.kev_count as f64 * 45.0).min(70.0);
        pts += p;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-CVE-KEV".into(),
            category: RiskCategory::Vulnerabilities,
            source: FactorSource::Technical,
            title: "CISA KEV Actively Exploited Vulnerabilities".into(),
            severity: FindingSeverity::Critical,
            impact_points: p,
            rationale: "Vulnerabilities on the CISA KEV catalog are actively exploited in the wild and carry extreme near-term breach probability.".into(),
            evidence: format!("{} KEV vulnerability(ies) observed", v.kev_count),
            recommendation: Some("Apply vendor patches or compensating WAF/virtual-patch controls immediately.".into()),
        });
    }

    if v.critical_count > 0 {
        let p = (v.critical_count as f64 * 25.0).min(55.0);
        pts += p;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-CVE-CRIT".into(),
            category: RiskCategory::Vulnerabilities,
            source: FactorSource::Technical,
            title: "Critical Severity CVEs Detected".into(),
            severity: FindingSeverity::Critical,
            impact_points: p,
            rationale: "Critical external CVEs (CVSS >= 9.0) often permit unauthenticated remote code execution.".into(),
            evidence: format!("{} critical CVE(s) detected", v.critical_count),
            recommendation: Some("Prioritize emergency patching of external-facing software.".into()),
        });
    }

    if v.high_count > 0 {
        let p = (v.high_count as f64 * 12.0).min(36.0);
        pts += p;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-CVE-HIGH".into(),
            category: RiskCategory::Vulnerabilities,
            source: FactorSource::Technical,
            title: "High Severity CVEs Detected".into(),
            severity: FindingSeverity::High,
            impact_points: p,
            rationale: "High severity external CVEs increase likelihood of opportunistic exploitation.".into(),
            evidence: format!("{} high-severity CVE(s) detected", v.high_count),
            recommendation: Some("Remediate within standard high-severity patch SLA.".into()),
        });
    }

    let h = &surface.http_headers;
    if h.endpoint_reachable {
        let mut hdr_pts = 0.0;
        let mut missing = Vec::new();
        if !h.hsts_present {
            hdr_pts += 10.0;
            missing.push("Strict-Transport-Security");
        }
        if !h.csp_present {
            hdr_pts += 8.0;
            missing.push("Content-Security-Policy");
        }
        if !h.x_frame_options_present {
            hdr_pts += 5.0;
            missing.push("X-Frame-Options");
        }
        if !h.x_content_type_options_nosniff {
            hdr_pts += 4.0;
            missing.push("X-Content-Type-Options");
        }
        if hdr_pts > 0.0 {
            pts += hdr_pts;
            factors.push(RiskFactorEvaluation {
                factor_id: "TECH-HTTP-HEADERS".into(),
                category: RiskCategory::HttpHeaders,
                source: FactorSource::Technical,
                title: "Missing HTTP Security Hardening Headers".into(),
                severity: if hdr_pts >= 18.0 {
                    FindingSeverity::Medium
                } else {
                    FindingSeverity::Low
                },
                impact_points: hdr_pts,
                rationale: "Missing browser security headers weaken defense-in-depth against XSS, clickjacking, and downgrade attacks.".into(),
                evidence: format!("Missing headers: {}", missing.join(", ")),
                recommendation: Some("Configure HSTS, CSP, X-Frame-Options, and X-Content-Type-Options at the reverse proxy/CDN.".into()),
            });
        }
        if let Some(server) = &h.server_header {
            if server.chars().any(|c| c.is_ascii_digit()) {
                pts += 5.0;
                factors.push(RiskFactorEvaluation {
                    factor_id: "TECH-HTTP-BANNER".into(),
                    category: RiskCategory::HttpHeaders,
                    source: FactorSource::Technical,
                    title: "Detailed Server Version Banner Exposed".into(),
                    severity: FindingSeverity::Low,
                    impact_points: 5.0,
                    rationale: "Exposing exact web server versions facilitates automated vulnerability fingerprinting.".into(),
                    evidence: format!("Server header: '{server}'"),
                    recommendation: Some("Suppress detailed server version tokens in HTTP responses.".into()),
                });
            }
        }
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-VULN-CLEAN".into(),
            category: RiskCategory::Vulnerabilities,
            source: FactorSource::Technical,
            title: "No Critical/High External CVEs & Strong HTTP Headers".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Passive vulnerability checks and HTTP security headers reflect strong perimeter hygiene.".into(),
            evidence: "0 KEV/Critical/High CVEs and core HTTP security headers present".into(),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_dns_email(
    surface: &ExternalAttackSurface,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let dns = &surface.dns_email;

    let (spf_pts, spf_sev, spf_msg) = match dns.spf_policy {
        SpfPolicy::HardFail => (0.0, FindingSeverity::Positive, "SPF enforces HardFail (-all)"),
        SpfPolicy::SoftFail => (10.0, FindingSeverity::Low, "SPF uses SoftFail (~all) instead of strict HardFail"),
        SpfPolicy::Neutral => (25.0, FindingSeverity::Medium, "SPF uses Neutral (?all), providing weak spoofing control"),
        SpfPolicy::Permissive => (40.0, FindingSeverity::High, "SPF uses Permissive (+all), allowing any host to send mail"),
        SpfPolicy::Missing => (35.0, FindingSeverity::High, "No SPF TXT record published for primary domain"),
    };
    pts += spf_pts;
    if spf_pts > 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-DNS-SPF".into(),
            category: RiskCategory::DnsEmail,
            source: FactorSource::Technical,
            title: "Weak or Missing SPF Policy".into(),
            severity: spf_sev,
            impact_points: spf_pts,
            rationale: "Weak SPF policies increase susceptibility to domain spoofing and business email compromise (BEC).".into(),
            evidence: spf_msg.into(),
            recommendation: Some("Publish a strict SPF record terminating in '-all'.".into()),
        });
    }

    let (dmarc_pts, dmarc_sev, dmarc_msg) = match dns.dmarc_policy {
        DmarcPolicy::Reject => (0.0, FindingSeverity::Positive, "DMARC enforces p=reject"),
        DmarcPolicy::Quarantine => (10.0, FindingSeverity::Low, "DMARC enforces p=quarantine"),
        DmarcPolicy::None => (30.0, FindingSeverity::Medium, "DMARC is in monitoring-only mode (p=none)"),
        DmarcPolicy::Missing => (45.0, FindingSeverity::High, "No DMARC record published at _dmarc"),
    };
    pts += dmarc_pts;
    if dmarc_pts > 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-DNS-DMARC".into(),
            category: RiskCategory::DnsEmail,
            source: FactorSource::Technical,
            title: "Weak or Missing DMARC Enforcement".into(),
            severity: dmarc_sev,
            impact_points: dmarc_pts,
            rationale: "Without DMARC enforcement (quarantine/reject), attackers can impersonate the insured's domain in phishing campaigns.".into(),
            evidence: dmarc_msg.into(),
            recommendation: Some("Advance DMARC policy to p=quarantine or p=reject with pct=100.".into()),
        });
    }

    if !dns.dnssec_enabled {
        pts += 15.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-DNS-DNSSEC".into(),
            category: RiskCategory::DnsEmail,
            source: FactorSource::Technical,
            title: "DNSSEC Not Enabled".into(),
            severity: FindingSeverity::Low,
            impact_points: 15.0,
            rationale: "DNSSEC protects domain lookups against cache poisoning and DNS hijacking.".into(),
            evidence: format!("DNSSEC not validated for {}", surface.target_domain),
            recommendation: Some("Enable DNSSEC signing with the registrar and authoritative DNS provider.".into()),
        });
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-DNS-STRONG".into(),
            category: RiskCategory::DnsEmail,
            source: FactorSource::Technical,
            title: "Strong Email Authentication & DNS Integrity".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Strict SPF, enforced DMARC, and DNSSEC substantially reduce BEC and spoofing risk.".into(),
            evidence: "SPF HardFail, DMARC Reject, and DNSSEC enabled".into(),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_tls(surface: &ExternalAttackSurface, factors: &mut Vec<RiskFactorEvaluation>) -> f64 {
    let mut pts: f64 = 0.0;
    let tls = &surface.tls;

    if !tls.tls_reachable {
        pts += 70.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-TLS-UNREACHABLE".into(),
            category: RiskCategory::Tls,
            source: FactorSource::Technical,
            title: "HTTPS/TLS Endpoint Unreachable".into(),
            severity: FindingSeverity::High,
            impact_points: 70.0,
            rationale: "Unable to verify encrypted web transport posture on primary domain port 443.".into(),
            evidence: format!("TLS handshake failed on {}:443", tls.checked_host),
            recommendation: Some("Verify HTTPS availability and certificate configuration.".into()),
        });
        return pts.min(100.0);
    }

    if tls.supports_deprecated_tls
        || matches!(
            tls.negotiated_version,
            Some(TlsVersion::Tls10 | TlsVersion::Tls11)
        )
    {
        pts += 45.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-TLS-DEPRECATED".into(),
            category: RiskCategory::Tls,
            source: FactorSource::Technical,
            title: "Deprecated TLS Protocol Supported (< TLS 1.2)".into(),
            severity: FindingSeverity::High,
            impact_points: 45.0,
            rationale: "TLS 1.0/1.1 are cryptographically deprecated and indicate outdated perimeter infrastructure.".into(),
            evidence: format!(
                "negotiated={:?}, supports_deprecated_tls={}",
                tls.negotiated_version, tls.supports_deprecated_tls
            ),
            recommendation: Some("Disable TLS 1.0 and 1.1; require TLS 1.2+ with modern cipher suites.".into()),
        });
    }

    if !tls.cert_valid {
        pts += 50.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-TLS-INVALID-CERT".into(),
            category: RiskCategory::Tls,
            source: FactorSource::Technical,
            title: "Invalid or Expired TLS Certificate".into(),
            severity: FindingSeverity::High,
            impact_points: 50.0,
            rationale: "Invalid or expired certificates point to weak certificate lifecycle management and operational hygiene.".into(),
            evidence: format!(
                "cert_valid=false, days_until_expiry={:?}, self_signed={}",
                tls.cert_days_until_expiry, tls.cert_self_signed
            ),
            recommendation: Some("Renew certificate and automate certificate lifecycle management (e.g., ACME).".into()),
        });
    } else if tls.cert_self_signed {
        pts += 40.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-TLS-SELFSIGNED".into(),
            category: RiskCategory::Tls,
            source: FactorSource::Technical,
            title: "Self-Signed TLS Certificate".into(),
            severity: FindingSeverity::High,
            impact_points: 40.0,
            rationale: "Self-signed public certificates undermine trust verification and expose users to MITM attacks.".into(),
            evidence: "Server presented a self-signed certificate".into(),
            recommendation: Some("Replace with a certificate issued by a trusted public CA.".into()),
        });
    } else if let Some(days) = tls.cert_days_until_expiry {
        if days < 14 {
            pts += 25.0;
            factors.push(RiskFactorEvaluation {
                factor_id: "TECH-TLS-EXPIRING".into(),
                category: RiskCategory::Tls,
                source: FactorSource::Technical,
                title: "TLS Certificate Expiring Imminently".into(),
                severity: FindingSeverity::Medium,
                impact_points: 25.0,
                rationale: "Imminent expiration risks outage and indicates missing automated renewal.".into(),
                evidence: format!("Certificate expires in {days} day(s)"),
                recommendation: Some("Renew certificate immediately and configure automated alerts/renewal.".into()),
            });
        } else if days < 30 {
            pts += 12.0;
            factors.push(RiskFactorEvaluation {
                factor_id: "TECH-TLS-EXPIRING-SOON".into(),
                category: RiskCategory::Tls,
                source: FactorSource::Technical,
                title: "TLS Certificate Expiring Within 30 Days".into(),
                severity: FindingSeverity::Low,
                impact_points: 12.0,
                rationale: "Short remaining certificate validity warrants checking automated renewal workflows.".into(),
                evidence: format!("Certificate expires in {days} day(s)"),
                recommendation: Some("Confirm automated certificate renewal is operating.".into()),
            });
        }
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "TECH-TLS-STRONG".into(),
            category: RiskCategory::Tls,
            source: FactorSource::Technical,
            title: "Modern TLS Configuration & Valid Certificate".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Encrypted transport uses modern TLS with a valid trusted certificate.".into(),
            evidence: format!(
                "negotiated={:?}, days_until_expiry={:?}",
                tls.negotiated_version, tls.cert_days_until_expiry
            ),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_identity(
    app: &UnderwritingApplication,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let id = &app.controls.identity;

    if !id.mfa_on_privileged_admin {
        pts += 45.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-ID-ADMIN-MFA".into(),
            category: RiskCategory::Identity,
            source: FactorSource::Questionnaire,
            title: "No MFA on Privileged Admin Accounts".into(),
            severity: FindingSeverity::Critical,
            impact_points: 45.0,
            rationale: "Compromised administrative credentials without MFA frequently lead to full domain takeover.".into(),
            evidence: "controls.identity.mfa_on_privileged_admin = false".into(),
            recommendation: Some("Mandate MFA (ideally FIDO2/WebAuthn) on all privileged accounts.".into()),
        });
    }
    if !id.mfa_on_vpn_remote {
        pts += 40.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-ID-VPN-MFA".into(),
            category: RiskCategory::Identity,
            source: FactorSource::Questionnaire,
            title: "No MFA on VPN / Remote Access".into(),
            severity: FindingSeverity::Critical,
            impact_points: 40.0,
            rationale: "Unprotected remote access is a top ransomware intrusion vector via stolen or brute-forced credentials.".into(),
            evidence: "controls.identity.mfa_on_vpn_remote = false".into(),
            recommendation: Some("Enable MFA for all VPN, VDI, and remote access gateways.".into()),
        });
    }
    if !id.mfa_on_email {
        pts += 25.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-ID-EMAIL-MFA".into(),
            category: RiskCategory::Identity,
            source: FactorSource::Questionnaire,
            title: "No MFA on Corporate Email".into(),
            severity: FindingSeverity::High,
            impact_points: 25.0,
            rationale: "Absence of email MFA greatly increases Business Email Compromise and invoice fraud frequency.".into(),
            evidence: "controls.identity.mfa_on_email = false".into(),
            recommendation: Some("Enforce MFA across all Microsoft 365 / Google Workspace mailboxes.".into()),
        });
    }
    if !id.sso_enforced {
        pts += 10.0;
    }
    if !id.pam_deployed {
        pts += 10.0;
    }
    if !id.sso_enforced || !id.pam_deployed {
        let mut missing = Vec::new();
        if !id.sso_enforced {
            missing.push("SSO");
        }
        if !id.pam_deployed {
            missing.push("PAM");
        }
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-ID-IAM-MATURITY".into(),
            category: RiskCategory::Identity,
            source: FactorSource::Questionnaire,
            title: "Incomplete Advanced IAM Controls (SSO/PAM)".into(),
            severity: FindingSeverity::Low,
            impact_points: (if !id.sso_enforced { 10.0 } else { 0.0 })
                + (if !id.pam_deployed { 10.0 } else { 0.0 }),
            rationale: "Centralized SSO and Privileged Access Management reduce credential sprawl and lateral movement.".into(),
            evidence: format!("Missing IAM controls: {}", missing.join(", ")),
            recommendation: Some("Adopt centralized SSO and just-in-time PAM for administrative tiers.".into()),
        });
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-ID-STRONG".into(),
            category: RiskCategory::Identity,
            source: FactorSource::Questionnaire,
            title: "Comprehensive Identity & MFA Controls".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Full MFA coverage alongside SSO and PAM strongly mitigates credential-based attacks.".into(),
            evidence: "MFA enabled on email, VPN, admin; SSO and PAM deployed".into(),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_endpoint(
    app: &UnderwritingApplication,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let ep = &app.controls.endpoint;

    if !ep.edr_deployed {
        pts += 75.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-EP-NO-EDR".into(),
            category: RiskCategory::Endpoint,
            source: FactorSource::Questionnaire,
            title: "No EDR Deployed".into(),
            severity: FindingSeverity::Critical,
            impact_points: 75.0,
            rationale: "Without Endpoint Detection & Response, dwell times and ransomware encryption blast radius increase sharply.".into(),
            evidence: "controls.endpoint.edr_deployed = false".into(),
            recommendation: Some("Deploy managed EDR/XDR across all workstations and servers.".into()),
        });
    } else if ep.edr_coverage_pct < 80 {
        pts += 35.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-EP-EDR-PARTIAL".into(),
            category: RiskCategory::Endpoint,
            source: FactorSource::Questionnaire,
            title: "Low EDR Endpoint Coverage (< 80%)".into(),
            severity: FindingSeverity::High,
            impact_points: 35.0,
            rationale: "Uncovered endpoints create blind spots that attackers target for initial staging.".into(),
            evidence: format!("EDR coverage reported at {}%", ep.edr_coverage_pct),
            recommendation: Some("Expand EDR agent rollout to at least 95% of all endpoints and servers.".into()),
        });
    } else if ep.edr_coverage_pct < 95 {
        pts += 15.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-EP-EDR-GOOD".into(),
            category: RiskCategory::Endpoint,
            source: FactorSource::Questionnaire,
            title: "Moderate EDR Coverage (80–94%)".into(),
            severity: FindingSeverity::Low,
            impact_points: 15.0,
            rationale: "Strong EDR foundation, though closing remaining asset inventory gaps further reduces risk.".into(),
            evidence: format!("EDR coverage reported at {}%", ep.edr_coverage_pct),
            recommendation: Some("Close remaining unmanaged endpoint gaps toward 95%+ coverage.".into()),
        });
    }

    if !ep.mdm_enforced {
        pts += 15.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-EP-NO-MDM".into(),
            category: RiskCategory::Endpoint,
            source: FactorSource::Questionnaire,
            title: "MDM / Device Compliance Not Enforced".into(),
            severity: FindingSeverity::Low,
            impact_points: 15.0,
            rationale: "Lack of MDM weakens disk encryption enforcement, remote wipe, and patch compliance.".into(),
            evidence: "controls.endpoint.mdm_enforced = false".into(),
            recommendation: Some("Enroll corporate laptops and mobile devices in MDM with encryption enforcement.".into()),
        });
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-EP-STRONG".into(),
            category: RiskCategory::Endpoint,
            source: FactorSource::Questionnaire,
            title: "High-Coverage EDR & Enforced MDM".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Broad EDR telemetry combined with MDM lowers incident severity and containment time.".into(),
            evidence: format!("EDR deployed ({}% coverage), MDM enforced", ep.edr_coverage_pct),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_backups(
    app: &UnderwritingApplication,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let b = &app.controls.backups;

    if !b.has_backups {
        pts += 85.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-BKP-NONE".into(),
            category: RiskCategory::Backups,
            source: FactorSource::Questionnaire,
            title: "No Regular Backups Maintained".into(),
            severity: FindingSeverity::Critical,
            impact_points: 85.0,
            rationale: "Absence of backups turns destructive cyber incidents into catastrophic business interruption losses.".into(),
            evidence: "controls.backups.has_backups = false".into(),
            recommendation: Some("Establish automated 3-2-1 backup architecture immediately.".into()),
        });
        return pts.min(100.0);
    }

    if !b.offline_or_immutable_backups {
        pts += 55.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-BKP-NOT-IMMUTABLE".into(),
            category: RiskCategory::Backups,
            source: FactorSource::Questionnaire,
            title: "Backups Are Not Offline or Immutable".into(),
            severity: FindingSeverity::High,
            impact_points: 55.0,
            rationale: "Online mutable backups are routinely encrypted or deleted by modern ransomware operators.".into(),
            evidence: "controls.backups.offline_or_immutable_backups = false".into(),
            recommendation: Some("Implement air-gapped or WORM/immutable cloud backups isolated from domain credentials.".into()),
        });
    }

    let test_pts = match b.restore_test_frequency {
        TestFrequency::Monthly => 0.0,
        TestFrequency::Quarterly => 4.0,
        TestFrequency::Annually => 14.0,
        TestFrequency::Never => 25.0,
    };
    if test_pts > 0.0 {
        pts += test_pts;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-BKP-TEST-FREQ".into(),
            category: RiskCategory::Backups,
            source: FactorSource::Questionnaire,
            title: "Infrequent or Unverified Backup Restore Testing".into(),
            severity: if test_pts >= 20.0 {
                FindingSeverity::High
            } else {
                FindingSeverity::Low
            },
            impact_points: test_pts,
            rationale: "Untested backups frequently fail under incident recovery pressure, extending business interruption.".into(),
            evidence: format!("restore_test_frequency = {:?}", b.restore_test_frequency),
            recommendation: Some("Conduct and document full restore drills at least quarterly.".into()),
        });
    }

    if let Some(rto) = b.rto_hours {
        if rto > 48 {
            pts += 10.0;
            factors.push(RiskFactorEvaluation {
                factor_id: "CTRL-BKP-HIGH-RTO".into(),
                category: RiskCategory::Backups,
                source: FactorSource::Questionnaire,
                title: "Extended Recovery Time Objective (> 48h)".into(),
                severity: FindingSeverity::Medium,
                impact_points: 10.0,
                rationale: "Longer RTO directly increases business interruption claim severity.".into(),
                evidence: format!("Reported RTO: {rto} hours"),
                recommendation: Some("Optimize restore runbooks to bring critical-system RTO below 24–48 hours.".into()),
            });
        }
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-BKP-STRONG".into(),
            category: RiskCategory::Backups,
            source: FactorSource::Questionnaire,
            title: "Resilient Immutable Backups with Frequent Restore Testing".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Offline/immutable backups tested regularly sharply curb ransomware extortion leverage.".into(),
            evidence: format!(
                "Immutable backups enabled, restore tests: {:?}",
                b.restore_test_frequency
            ),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn score_patching_governance(
    app: &UnderwritingApplication,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> f64 {
    let mut pts: f64 = 0.0;
    let p = &app.controls.patching;
    let g = &app.controls.governance;

    let (cadence_pts, cadence_sev) = match p.critical_patch_cadence {
        PatchCadence::Within72h => (0.0, FindingSeverity::Positive),
        PatchCadence::Within7d => (5.0, FindingSeverity::Low),
        PatchCadence::Within30d => (18.0, FindingSeverity::Medium),
        PatchCadence::Over30d => (32.0, FindingSeverity::High),
        PatchCadence::AdHoc => (45.0, FindingSeverity::High),
    };
    if cadence_pts > 0.0 {
        pts += cadence_pts;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-PATCH-CADENCE".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "Slow or Informal Critical Patch Cadence".into(),
            severity: cadence_sev,
            impact_points: cadence_pts,
            rationale: "Exploitation of perimeter vulnerabilities often begins within days of disclosure.".into(),
            evidence: format!("critical_patch_cadence = {:?}", p.critical_patch_cadence),
            recommendation: Some("Target <= 7 days (ideally 72h for internet-facing assets) for critical patches.".into()),
        });
    }

    if !p.automated_vuln_scanning {
        pts += 15.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-PATCH-NO-SCAN".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "No Automated Vulnerability Scanning".into(),
            severity: FindingSeverity::Medium,
            impact_points: 15.0,
            rationale: "Continuous visibility into software exposure is essential for timely remediation.".into(),
            evidence: "controls.patching.automated_vuln_scanning = false".into(),
            recommendation: Some("Deploy recurring internal and external vulnerability scanning.".into()),
        });
    }

    if p.eol_systems_in_production {
        pts += 20.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-PATCH-EOL".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "End-of-Life Systems Present in Production".into(),
            severity: FindingSeverity::High,
            impact_points: 20.0,
            rationale: "Unsupported operating systems or applications no longer receive vendor security patches.".into(),
            evidence: "controls.patching.eol_systems_in_production = true".into(),
            recommendation: Some("Isolate EOL hosts on segmented VLANs and schedule decommissioning.".into()),
        });
    }

    if !g.incident_response_plan {
        pts += 15.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-GOV-NO-IRP".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "No Documented Incident Response Plan".into(),
            severity: FindingSeverity::Medium,
            impact_points: 15.0,
            rationale: "Organizations without tested IR playbooks experience higher containment and legal costs.".into(),
            evidence: "controls.governance.incident_response_plan = false".into(),
            recommendation: Some("Formalize and tabletop-test an Incident Response Plan annually.".into()),
        });
    }

    if !g.annual_security_training {
        pts += 10.0;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-GOV-NO-TRAINING".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "No Annual Security Awareness Training".into(),
            severity: FindingSeverity::Low,
            impact_points: 10.0,
            rationale: "Phishing and social engineering remain leading initial compromise vectors.".into(),
            evidence: "controls.governance.annual_security_training = false".into(),
            recommendation: Some("Roll out annual phishing simulations and security awareness training.".into()),
        });
    }

    if g.cyber_claims_last_3_years > 0 {
        let claim_pts = (g.cyber_claims_last_3_years as f64 * 15.0).min(30.0);
        pts += claim_pts;
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-GOV-PRIOR-CLAIMS".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "Prior Cyber Claims / Incidents in Last 3 Years".into(),
            severity: FindingSeverity::High,
            impact_points: claim_pts,
            rationale: "Adverse historical loss experience is a statistically strong predictor of repeat claims.".into(),
            evidence: format!(
                "{} prior cyber claim(s) reported in last 3 years",
                g.cyber_claims_last_3_years
            ),
            recommendation: Some("Review post-incident root cause analysis and verify completed remediation.".into()),
        });
    }

    if pts == 0.0 {
        factors.push(RiskFactorEvaluation {
            factor_id: "CTRL-GOV-STRONG".into(),
            category: RiskCategory::PatchingGovernance,
            source: FactorSource::Questionnaire,
            title: "Strong Patch Cadence & Cyber Governance".into(),
            severity: FindingSeverity::Positive,
            impact_points: 0.0,
            rationale: "Rapid critical patching, automated scanning, IR readiness, and clean loss history demonstrate mature governance.".into(),
            evidence: "72h critical patching, automated scanning, IR plan, training, 0 prior claims".into(),
            recommendation: None,
        });
    }

    pts.min(100.0)
}

fn evaluate_discrepancies(
    app: &UnderwritingApplication,
    surface: &ExternalAttackSurface,
    factors: &mut Vec<RiskFactorEvaluation>,
) -> (Vec<ControlDiscrepancy>, f64) {
    let mut discrepancies = Vec::new();
    let mut penalty = 0.0;

    // DISC-001: Claims rapid critical patching (<= 7 days) yet KEV or Critical CVEs observed externally.
    if matches!(
        app.controls.patching.critical_patch_cadence,
        PatchCadence::Within72h | PatchCadence::Within7d
    ) && (surface.vulnerabilities.kev_count > 0 || surface.vulnerabilities.critical_count > 0)
    {
        let pts = 6.0;
        penalty += pts;
        let d = ControlDiscrepancy {
            discrepancy_id: "DISC-001".into(),
            title: "Rapid Patch Cadence Claim Contradicted by External Critical/KEV CVEs".into(),
            claimed_control: format!(
                "Critical patch cadence reported as {:?}",
                app.controls.patching.critical_patch_cadence
            ),
            observed_finding: format!(
                "External scan detected {} KEV and {} critical CVE(s)",
                surface.vulnerabilities.kev_count, surface.vulnerabilities.critical_count
            ),
            penalty_points: pts,
            underwriter_note: "Verify whether perimeter assets are excluded from internal patch management SLAs.".into(),
        };
        factors.push(RiskFactorEvaluation {
            factor_id: d.discrepancy_id.clone(),
            category: RiskCategory::Discrepancy,
            source: FactorSource::CrossCheck,
            title: d.title.clone(),
            severity: FindingSeverity::High,
            impact_points: pts,
            rationale: "Discrepancy between self-attested patch speed and externally observable critical vulnerabilities.".into(),
            evidence: format!("{} vs {}", d.claimed_control, d.observed_finding),
            recommendation: Some(d.underwriter_note.clone()),
        });
        discrepancies.push(d);
    }

    // DISC-002: Claims no EOL systems yet deprecated TLS (< 1.2) observed externally.
    if !app.controls.patching.eol_systems_in_production && surface.tls.supports_deprecated_tls {
        let pts = 4.0;
        penalty += pts;
        let d = ControlDiscrepancy {
            discrepancy_id: "DISC-002".into(),
            title: "No-EOL Attestation Contradicted by Deprecated TLS Protocols".into(),
            claimed_control: "Applicant attested no end-of-life systems in production".into(),
            observed_finding: format!(
                "Deprecated TLS protocol (< 1.2) observed on {}",
                surface.tls.checked_host
            ),
            penalty_points: pts,
            underwriter_note: "Confirm whether legacy load balancers or web appliances remain in service.".into(),
        };
        factors.push(RiskFactorEvaluation {
            factor_id: d.discrepancy_id.clone(),
            category: RiskCategory::Discrepancy,
            source: FactorSource::CrossCheck,
            title: d.title.clone(),
            severity: FindingSeverity::Medium,
            impact_points: pts,
            rationale: "Legacy TLS protocols commonly correlate with unmaintained or legacy perimeter appliances.".into(),
            evidence: format!("{} vs {}", d.claimed_control, d.observed_finding),
            recommendation: Some(d.underwriter_note.clone()),
        });
        discrepancies.push(d);
    }

    // DISC-003: Claims automated vulnerability scanning yet RDP/SMB or databases are publicly exposed.
    if app.controls.patching.automated_vuln_scanning
        && (surface.network_exposure.exposed_rdp
            || surface.network_exposure.exposed_smb
            || !surface.network_exposure.exposed_databases.is_empty())
    {
        let pts = 5.0;
        penalty += pts;
        let d = ControlDiscrepancy {
            discrepancy_id: "DISC-003".into(),
            title: "Automated Scanning Claimed Alongside High-Risk Public Exposure".into(),
            claimed_control: "Automated vulnerability scanning reported as enabled".into(),
            observed_finding: format!(
                "exposed_rdp={}, exposed_smb={}, exposed_databases={:?}",
                surface.network_exposure.exposed_rdp,
                surface.network_exposure.exposed_smb,
                surface.network_exposure.exposed_databases
            ),
            penalty_points: pts,
            underwriter_note: "Confirm external attack surface is covered by vulnerability scanning scope and alerting.".into(),
        };
        factors.push(RiskFactorEvaluation {
            factor_id: d.discrepancy_id.clone(),
            category: RiskCategory::Discrepancy,
            source: FactorSource::CrossCheck,
            title: d.title.clone(),
            severity: FindingSeverity::High,
            impact_points: pts,
            rationale: "Routine external scanning should flag exposed RDP/SMB or database ports immediately.".into(),
            evidence: format!("{} vs {}", d.claimed_control, d.observed_finding),
            recommendation: Some(d.underwriter_note.clone()),
        });
        discrepancies.push(d);
    }

    (discrepancies, penalty)
}

fn clamp_round(v: f64) -> f64 {
    round2(v.clamp(0.0, 100.0))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
