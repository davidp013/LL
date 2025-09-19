# server/confusables.py
# Minimal homoglyph mapping (subset of Unicode confusables, UTS #39 inspired)
# This is intentionally compact; extend as you see issues in the wild.

from __future__ import annotations
from typing import Dict

# Map a single codepoint to its ASCII "skeleton" char
CONFUSABLES_SINGLE: Dict[str, str] = {
    # Latin lookalikes
    "À":"A","Á":"A","Â":"A","Ã":"A","Ä":"A","Å":"A","Ā":"A","Ă":"A","Ą":"A","Ǎ":"A","α":"a","Α":"A",
    "à":"a","á":"a","â":"a","ã":"a","ä":"a","å":"a","ā":"a","ă":"a","ą":"a","ǎ":"a",

    "Β":"B","В":"B","ᛒ":"b",
    "β":"b","Ь":"b","Ꮟ":"b","Ƅ":"b",

    "Ç":"C","Ć":"C","Ĉ":"C","Ċ":"C","Č":"C","С":"C","Ϲ":"C",
    "ç":"c","ć":"c","ĉ":"c","ċ":"c","č":"c","с":"c",

    "Ð":"D","Ď":"D","Đ":"D","Ԁ":"D","ԁ":"d","đ":"d","ď":"d",

    "È":"E","É":"E","Ê":"E","Ë":"E","Ē":"E","Ĕ":"E","Ė":"E","Ę":"E","Ě":"E","Ε":"E","Е":"E",
    "è":"e","é":"e","ê":"e","ë":"e","ē":"e","ĕ":"e","ė":"e","ę":"e","ě":"e","е":"e",

    "Ģ":"G","Ğ":"G","Ġ":"G","Ĝ":"G","Ǵ":"G","ɢ":"g","ġ":"g","ğ":"g","ĝ":"g","ǵ":"g",

    "Ĥ":"H","Ħ":"H","Н":"H","Η":"H","ĥ":"h","ħ":"h","н":"h","η":"h",

    "Ì":"I","Í":"I","Î":"I","Ï":"I","Ī":"I","Ĭ":"I","Į":"I","İ":"I","І":"I","Ⅰ":"I","ɪ":"i","ı":"i",
    "ì":"i","í":"i","î":"i","ï":"i","ī":"i","ĭ":"i","į":"i","і":"i","ⅰ":"i",

    "Ј":"J","Ĵ":"J","ј":"j","ĵ":"j",

    "Ķ":"K","Κ":"K","К":"K","ķ":"k","κ":"k","к":"k",

    "Ĺ":"L","Ļ":"L","Ľ":"L","Ŀ":"L","Ł":"L","ĺ":"l","ļ":"l","ľ":"l","ŀ":"l","ł":"l","І":"l","Ӏ":"l","|":"l",

    "Μ":"M","М":"M","ｍ":"m","м":"m",

    "Ñ":"N","Ņ":"N","Ň":"N","Ν":"N","Н":"H","ñ":"n","ņ":"n","ň":"n","η":"n","п":"n",

    "Ò":"O","Ó":"O","Ô":"O","Õ":"O","Ö":"O","Ø":"O","Ō":"O","Ő":"O","Ơ":"O","Ο":"O","О":"O","0":"o",
    "ò":"o","ó":"o","ô":"o","õ":"o","ö":"o","ø":"o","ō":"o","ő":"o","ơ":"o","ο":"o","о":"o",

    "Ρ":"P","Р":"P","ρ":"p","р":"p",

    "Ŕ":"R","Ŗ":"R","Ř":"R","ʀ":"r","ŕ":"r","ŗ":"r","ř":"r",

    "Ś":"S","Ŝ":"S","Ş":"S","Š":"S","Ѕ":"S","ѕ":"s","ś":"s","ŝ":"s","ş":"s","š":"s","§":"s",

    "Τ":"T","Т":"T","ť":"t","ŧ":"t","т":"t",

    "Ù":"U","Ú":"U","Û":"U","Ü":"U","Ū":"U","Ŭ":"U","Ů":"U","Ű":"U","Ų":"U","Ʊ":"U",
    "ù":"u","ú":"u","û":"u","ü":"u","ū":"u","ŭ":"u","ů":"u","ű":"u","ų":"u",

    "Ŵ":"W","Ẁ":"W","Ẃ":"W","Ẅ":"W","ʍ":"w","ŵ":"w","ẁ":"w","ẃ":"w","ẅ":"w",

    "Χ":"X","Х":"X","х":"x","χ":"x","ⅹ":"x",

    "Ý":"Y","Ÿ":"Y","Υ":"Y","Ү":"Y","У":"Y","ý":"y","ÿ":"y","у":"y","ү":"y",

    "Ź":"Z","Ż":"Z","Ž":"Z","Ζ":"Z","З":"Z","ź":"z","ż":"z","ž":"z","з":"z",
}

# Common multi-char confusables (rare in domains; kept tiny)
CONFUSABLES_MULTI = {
    "rn": "m",
    "vv": "w",
    "lI": "ll",
}

def to_skeleton(label: str) -> str:
    """Return a lowercase ASCII-ish skeleton of a domain label."""
    if not label:
        return ""
    # Apply multi-char first
    out = label
    for k, v in CONFUSABLES_MULTI.items():
        out = out.replace(k, v).replace(k.upper(), v)
    # Map single chars
    out2 = []
    for ch in out:
        mapped = CONFUSABLES_SINGLE.get(ch, ch)
        # Normalize digits that are common swaps (optional)
        if mapped in "0123456789":
            # don't collapse digits by default
            out2.append(mapped)
        else:
            out2.append(mapped)
    return "".join(out2).lower()
