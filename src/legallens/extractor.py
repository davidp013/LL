from bs4 import BeautifulSoup
import re

try:
    from readability import Document
    HAVE_READABILITY = True
except Exception:
    HAVE_READABILITY = False

BLOCKLIKE = {"script","style","noscript","svg","img","video","audio","canvas","iframe","nav","header","footer","form","button"}

LIKELY_SELECTORS = [
    "article","main","[role=main]","#content","#main",
    "section.privacy, .privacy, .policy, .gdpr"
]

MIN_SECTION_LEN = 400  # characters

def _clean_html(html: str) -> BeautifulSoup:
    parser = "lxml"
    try:
        import lxml  # noqa: F401
    except Exception:
        parser = "html.parser"
    soup = BeautifulSoup(html or "", parser)
    for tag in soup.find_all(BLOCKLIKE):
        tag.decompose()
    for c in soup(text=lambda t: isinstance(t, (type(soup.comment),))):
        c.extract()
    return soup

def _longest_chunks(soup: BeautifulSoup) -> str:
    candidates = []
    for sel in LIKELY_SELECTORS:
        for el in soup.select(sel):
            txt = el.get_text(" ", strip=True)
            if len(txt) >= MIN_SECTION_LEN:
                candidates.append(txt)
    if candidates:
        candidates.sort(key=len, reverse=True)
        return "\n\n".join(candidates[:3])

    body = soup.body or soup
    text = body.get_text(" ", strip=True)
    return re.sub(r"\s+", " ", text)

def extract_policy_text(html: str) -> str:
    if not html:
        return ""
    # First try readability for a strong main-article extract
    if HAVE_READABILITY:
        try:
            doc = Document(html)
            cleaned = doc.summary(html_partial=True)
            soup = _clean_html(cleaned)
            txt = _longest_chunks(soup)
            if txt and len(txt) > 600:
                return txt
        except Exception:
            pass
    # Fallback to our soup heuristics
    soup = _clean_html(html)
    return _longest_chunks(soup)
