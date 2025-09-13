from pydantic import BaseModel, Field
from typing import List, Optional

class Transport(BaseModel):
    https: bool
    hsts: Optional[bool] = None
    mixed_content: Optional[bool] = None
    cert: Optional[dict] = None  # {"valid": bool, "expires_in_days": int}

class CTA(BaseModel):
    text: str
    href: str

class Page(BaseModel):
    title: Optional[str] = None
    h1: Optional[str] = None
    favicon_url: Optional[str] = None

class Dom(BaseModel):
    primary_ctas: List[CTA] = []
    paths: List[str] = []
    payments: List[str] = []
    identity_blocks: List[str] = []
    policy_links: List[str] = []

class NetInfo(BaseModel):
    redirect_count: int = 0

class SignalBundle(BaseModel):
    url: str
    transport: Transport
    page: Page = Page()
    dom: Dom = Dom()
    net: NetInfo = NetInfo()

class ScoreResponse(BaseModel):
    verdict: str = Field(..., description="safe|caution|harmful")
    score: int
    top_reasons: List[str]
