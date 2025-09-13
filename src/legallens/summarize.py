import os
import re
from typing import Tuple
from openai import OpenAI
from dotenv import load_dotenv

# Load environment variables early
load_dotenv()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

client = OpenAI(api_key=OPENAI_API_KEY) if OPENAI_API_KEY else None

SYSTEM_PROMPT = (
    "You are LegalLens, a privacy-policy analyst. Summarize clearly and concisely for everyday users."
)

USER_PROMPT_TEMPLATE = (
    """
Given the Privacy Policy text below, produce a concise, non-legalese summary with:
1) What data they collect (bulleted)
2) How they use it (bulleted)
3) Who they share it with (bulleted)
4) Retention & user rights (access/erase/opt-out)
5) Tracking/cookies/ads
6) Contact details for privacy requests (if present)

Then output a **Risk rating** as one of:
- GREEN (standard, clear, transparent),
- YELLOW (information missing, vague, or minor concerns),
- RED (explicit broad sharing, unclear rights despite detail, or sensitive data misuse).

⚠️ Important: If the Privacy Policy provides little or no information, default to **YELLOW**, not RED.
Only use RED when the text explicitly shows serious issues (broad sharing, sale of data, sensitive data usage, denial of rights, etc.).

Keep it under ~150–200 words, plain language. If info is missing, say "not specified".

URL: {url}
Language detected: {lang}
---
TEXT START
{snippet}
TEXT END
"""
).strip()


async def summarize_policy(text: str, policy_url: str, language: str = "unknown") -> Tuple[str, str]:
    """Return (summary_text, risk_level). Risk is RED/YELLOW/GREEN or 'n/a'."""
    snippet = text[:16000] if text else ""

    # Dev fallback: no API key set – keep flow working
    if client is None:
        return (
            "(Dev mode) No LLM key configured. Extracted text length: %d chars. Configure OPENAI_API_KEY to enable real summaries."
            % len(snippet),
            "n/a",
        )

    user_prompt = USER_PROMPT_TEMPLATE.format(url=policy_url, lang=language, snippet=snippet)

    try:
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=500,
        )
        content = (resp.choices[0].message.content or "").strip()
    except Exception as e:
        # Graceful error message instead of raising a 500
        return (f"(LLM error) {e.__class__.__name__}: {e}", "n/a")

    # --- Robust risk parse ---
    m = re.search(r"risk\s*rating\s*:\s*(RED|YELLOW|GREEN)\b", content, re.IGNORECASE)
    if m:
        risk = m.group(1).upper()
    else:
        uc = content.upper()
        risk = ""
        for tok in ("RED", "YELLOW", "GREEN"):
            if tok in uc:
                risk = tok
                break
        if not risk:
            risk = "n/a"
    # -------------------------

    return content, risk
