from .models import SignalBundle, ScoreResponse

def score(bundle: SignalBundle) -> ScoreResponse:
    reasons = []
    score = 0

    # 1) HTTPS & certificate health (basic)
    https = bool(bundle.transport.https)
    cert = bundle.transport.cert or {}
    cert_valid = cert.get("valid", True)

    if not https:
        score += 10
        reasons.append("Page not loaded over HTTPS")
    if https and not cert_valid:
        score += 10
        reasons.append("Certificate invalid/expired")

    # 2) HSTS
    hsts = bundle.transport.hsts
    if https:
        if hsts is False:
            score += 3
            reasons.append("No HSTS policy")

    # 3) Mixed content (only matters if main page is HTTPS)
    if https and bundle.transport.mixed_content:
        score += 5
        reasons.append("Mixed content (HTTP subresources on HTTPS page)")

    verdict = "safe"
    if score >= 65:
        verdict = "harmful"
    elif score >= 45:
        verdict = "caution"

    return ScoreResponse(verdict=verdict, score=score, top_reasons=reasons[:3])
