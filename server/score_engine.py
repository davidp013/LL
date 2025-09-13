from .models import SignalBundle, ScoreResponse

def score(bundle: SignalBundle) -> ScoreResponse:
    reasons = []
    score = 0

    # 1) HTTPS & cert health
    if not bundle.transport.https or (bundle.transport.cert and not bundle.transport.cert.get("valid", True)):
        score += 10; reasons.append("HTTPS/certificate issues")

    # 2) HSTS & mixed-content
    if bundle.transport.hsts is False: score += 3; reasons.append("No HSTS")
    if bundle.transport.mixed_content: score += 5; reasons.append("Mixed content")

    # 3) Domain age (stub; fill via WHOIS later)
    # score += ...

    # 4) Lookalike v1 (stub; fill later)
    # score += ...

    # 5) E-shop identity (stub; fill later)
    # 6) Payment methods risk (stub; fill later)
    # 7) Official-domain linkage (defuser) (stub; negative weight)
    # 8) Reputation (hard block handled in app)

    verdict = "safe"
    if score >= 65: verdict = "harmful"
    elif score >= 45: verdict = "caution"

    return ScoreResponse(verdict=verdict, score=score, top_reasons=reasons[:3])
