
def calculate_risk(rule_result: dict, ml_result: dict) -> dict:
    """
    Combine rule-based detection and ML probability.
    Returns risk score from 0 to 100.
    """

    ml_score = ml_result["risk_probability"] * 100
    threat_count = rule_result["threat_count"]
    ml_prediction = ml_result["prediction"]

    if threat_count > 0:
        rule_score = min(100, 45 + (threat_count - 1) * 15)
    else:
        rule_score = 0

    # Explicit rule matches increase risk.
    if threat_count > 0:
        risk_score = max(rule_score, ml_score)

    # ML classified the prompt as safe.
    elif ml_prediction == 0:
        risk_score = min(ml_score, 29)

    else:
        risk_score = ml_score

    risk_score = round(max(0, min(100, risk_score)), 2)

    if risk_score >= 70:
        decision = "BLOCK"
    elif risk_score >= 30:
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    return {
        "risk_score": risk_score,
        "decision": decision,
        "rule_score": rule_score,
        "ml_score": round(ml_score, 2)
    }
