use engine_core::{
    ExternalAttackSurface, FactorSource, HardStopConfig, HardStopTrigger, UnderwritingApplication,
};

/// Evaluates deterministic underwriting knock-out / referral rules.
pub fn evaluate_hard_stops(
    app: &UnderwritingApplication,
    surface: &ExternalAttackSurface,
    cfg: &HardStopConfig,
) -> Vec<HardStopTrigger> {
    let mut triggers = Vec::new();

    // HS-001: Missing MFA on privileged admin accounts or remote/VPN access.
    if !app.controls.identity.mfa_on_privileged_admin || !app.controls.identity.mfa_on_vpn_remote {
        let mut missing = Vec::new();
        if !app.controls.identity.mfa_on_privileged_admin {
            missing.push("privileged admin accounts");
        }
        if !app.controls.identity.mfa_on_vpn_remote {
            missing.push("VPN/remote access");
        }
        triggers.push(HardStopTrigger {
            rule_id: "HS-001".into(),
            title: "Missing Mandatory MFA on Privileged or Remote Access".into(),
            action: cfg.no_mfa_admin_or_vpn,
            source: FactorSource::Questionnaire,
            evidence: format!("MFA not enforced on: {}", missing.join(", ")),
            remediation: "Enforce phishing-resistant MFA across all privileged admin accounts and VPN/remote access entry points prior to binding.".into(),
        });
    }

    // HS-002: Publicly exposed RDP (3389) or SMB (445).
    if surface.network_exposure.exposed_rdp || surface.network_exposure.exposed_smb {
        let mut services = Vec::new();
        if surface.network_exposure.exposed_rdp {
            services.push("RDP (TCP/3389)");
        }
        if surface.network_exposure.exposed_smb {
            services.push("SMB (TCP/445)");
        }
        triggers.push(HardStopTrigger {
            rule_id: "HS-002".into(),
            title: "Critical Remote Administration or File Sharing Exposed to Internet".into(),
            action: cfg.exposed_rdp_or_smb,
            source: FactorSource::Technical,
            evidence: format!(
                "External exposure detected on {}: {}",
                surface.target_domain,
                services.join(", ")
            ),
            remediation: "Immediately restrict RDP/SMB behind a VPN with MFA or Zero Trust network access and verify closure via rescan.".into(),
        });
    }

    // HS-003: Neither offline/immutable backups nor EDR deployed.
    if !app.controls.backups.offline_or_immutable_backups && !app.controls.endpoint.edr_deployed {
        triggers.push(HardStopTrigger {
            rule_id: "HS-003".into(),
            title: "Severe Ransomware Resilience Gap (No Offline Backups and No EDR)".into(),
            action: cfg.no_offline_backups_and_no_edr,
            source: FactorSource::Questionnaire,
            evidence: "Applicant lacks both offline/immutable backups and Endpoint Detection & Response (EDR).".into(),
            remediation: "Implement immutable/offline backups with verified restore testing and deploy EDR across endpoints.".into(),
        });
    }

    // HS-004: Externally observed CISA KEV or Critical CVE (CVSS >= 9.0).
    if surface.vulnerabilities.kev_count > 0 || surface.vulnerabilities.critical_count > 0 {
        let cve_ids: Vec<String> = surface
            .vulnerabilities
            .findings
            .iter()
            .filter(|f| f.is_kev || f.severity == engine_core::CveSeverity::Critical)
            .map(|f| f.cve_id.clone())
            .take(5)
            .collect();
        triggers.push(HardStopTrigger {
            rule_id: "HS-004".into(),
            title: "Actively Exploited (KEV) or Critical External Vulnerabilities Detected".into(),
            action: cfg.exposed_kev_or_critical_cve,
            source: FactorSource::Technical,
            evidence: format!(
                "{} KEV and {} critical CVE(s) observed: {}",
                surface.vulnerabilities.kev_count,
                surface.vulnerabilities.critical_count,
                cve_ids.join(", ")
            ),
            remediation: "Patch or mitigate listed perimeter vulnerabilities and provide evidence of remediation before quoting.".into(),
        });
    }

    // HS-005: End-of-life systems in production combined with external exposure or legacy TLS.
    if app.controls.patching.eol_systems_in_production
        && (!surface.network_exposure.exposed_services.is_empty()
            || surface.tls.supports_deprecated_tls)
    {
        triggers.push(HardStopTrigger {
            rule_id: "HS-005".into(),
            title: "End-of-Life Systems Present Alongside Exposed Perimeter Footprint".into(),
            action: cfg.eol_systems_with_exposure,
            source: FactorSource::CrossCheck,
            evidence: format!(
                "EOL systems reported in production with {} exposed service(s) and deprecated_tls={}.",
                surface.network_exposure.exposed_services.len(),
                surface.tls.supports_deprecated_tls
            ),
            remediation: "Confirm strict network segmentation of EOL systems or present a funded decommissioning timeline.".into(),
        });
    }

    triggers
}
