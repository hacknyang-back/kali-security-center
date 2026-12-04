"""UI strings live in locales/ui.json as {key: [ko, en]} so both languages stay side by side."""
import json
from functools import cache
from pathlib import Path

LOC = Path(__file__).parent / "locales"
LANGS = ("ko", "en")


@cache
def table(lang: str) -> dict:
    i = LANGS.index(lang)
    out = {}
    for f in sorted(LOC.glob("*.json")):
        out.update({k: v[i] for k, v in json.loads(f.read_text()).items() if len(v) > i and v[i]})
    return out


def t(lang: str, key: str, **kw) -> str:
    s = table(lang).get(key) or table("ko").get(key) or key
    return s.format(**kw) if kw else s


def L(obj, lang: str):
    """Pick a language from a {ko, en} content object; Korean is the source language."""
    if not isinstance(obj, dict):
        return obj or ""
    return obj.get(lang) or obj.get("ko") or ""


def missing(obj, lang: str) -> bool:
    return isinstance(obj, dict) and lang != "ko" and not obj.get(lang)
