import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from legallens.extractor import extract_policy_text
from legallens.summarize import summarize_policy
from langdetect import detect, LangDetectException



class SummarizeReq(BaseModel):
    policy_url: str
    html: str | None = None

app = FastAPI(title="LegalLens Backend", version="0.1.0")


# Dev: allow all; tighten later
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/summarize")
async def summarize(req: SummarizeReq):
    text = extract_policy_text(req.html or "")
    try:
        lang = detect(text) if text and len(text) > 64 else "unknown"
    except LangDetectException:
        lang = "unknown"


# Cap text length (~50k chars) to keep latency/cost sane
    text = text[:50000]


    summary, risk = await summarize_policy(text, policy_url=req.policy_url, language=lang)
    return {
        "summary": summary,
        "risk": risk,
        "detected_language": lang,
    }