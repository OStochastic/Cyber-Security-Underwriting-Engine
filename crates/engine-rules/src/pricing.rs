use engine_core::{IndicativePricing, RiskModelConfig, UnderwritingApplication};
use rust_decimal::prelude::{FromPrimitive, ToPrimitive};
use rust_decimal::Decimal;

/// Computes a transparent, deterministic indicative annual base premium using exact Decimal math.
pub fn calculate_indicative_pricing(
    app: &UnderwritingApplication,
    combined_risk_score: f64,
    cfg: &RiskModelConfig,
) -> IndicativePricing {
    let pricing = &cfg.pricing;
    let currency = app.company.currency;
    let fx = cfg.fx_to_sek(currency);

    // 1. Convert annual revenue into SEK to match configured revenue band.
    let revenue_sek = app.company.annual_revenue * fx;
    let base_premium_sek = pricing
        .revenue_bands_sek
        .iter()
        .find(|band| match band.max_revenue {
            Some(upper) => revenue_sek <= upper,
            None => true,
        })
        .map(|band| band.base_premium)
        .unwrap_or_else(|| {
            pricing
                .revenue_bands_sek
                .last()
                .map(|b| b.base_premium)
                .unwrap_or(Decimal::ZERO)
        });

    // Convert base premium back into the applicant's requested currency.
    let base_premium = (base_premium_sek / fx).round_dp(2);

    // 2. Industry sector multiplier.
    let industry_multiplier = cfg.industry_multiplier(app.company.industry);

    // 3. Risk score multiplier via linear interpolation across [0, 100].
    let score_ratio = Decimal::from_f64(combined_risk_score.clamp(0.0, 100.0) / 100.0)
        .unwrap_or(Decimal::ZERO);
    let risk_score_multiplier = (pricing.risk_score_multiplier_min
        + (pricing.risk_score_multiplier_max - pricing.risk_score_multiplier_min) * score_ratio)
        .round_dp(4);

    // 4. Concave Increased Limit Factor (ILF): sqrt(requested_limit_sek / reference_limit_sek)
    let limit_sek = (app.coverage.requested_limit * fx).to_f64().unwrap_or(1.0);
    let ref_limit_sek = pricing.reference_limit_sek.to_f64().unwrap_or(10_000_000.0);
    let raw_limit_factor = (limit_sek / ref_limit_sek).max(0.01).sqrt();
    let limit_factor = clamp_decimal(
        Decimal::from_f64(raw_limit_factor).unwrap_or(Decimal::ONE),
        pricing.min_limit_factor,
        pricing.max_limit_factor,
    )
    .round_dp(4);

    // 5. Deductible credit/debit: (reference_deductible_sek / requested_deductible_sek)^0.12
    let ded_sek = (app.coverage.requested_deductible * fx)
        .to_f64()
        .unwrap_or(10_000.0)
        .max(10_000.0);
    let ref_ded_sek = pricing.reference_deductible_sek.to_f64().unwrap_or(100_000.0);
    let raw_ded_factor = (ref_ded_sek / ded_sek).powf(0.12);
    let deductible_factor = clamp_decimal(
        Decimal::from_f64(raw_ded_factor).unwrap_or(Decimal::ONE),
        pricing.min_deductible_factor,
        pricing.max_deductible_factor,
    )
    .round_dp(4);

    let indicative_annual_premium = (base_premium
        * industry_multiplier
        * risk_score_multiplier
        * limit_factor
        * deductible_factor)
        .round_dp(2);

    let mut notes = vec![format!(
        "Revenue band matched at {:.0} SEK equivalent (base rate: {} {}).",
        revenue_sek.round_dp(0),
        base_premium,
        currency
    )];
    if currency != engine_core::Currency::Sek {
        notes.push(format!(
            "Converted using configured FX rate 1 {} = {} SEK.",
            currency, fx
        ));
    }

    IndicativePricing {
        currency,
        base_premium,
        industry_multiplier,
        risk_score_multiplier,
        limit_factor,
        deductible_factor,
        indicative_annual_premium,
        pricing_notes: notes,
    }
}

fn clamp_decimal(v: Decimal, min: Decimal, max: Decimal) -> Decimal {
    if v < min {
        min
    } else if v > max {
        max
    } else {
        v
    }
}
