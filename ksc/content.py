"""Local learning content (JSON files in content/learn). Add a card = add a JSON object, no code change."""
import json
from functools import cache
from pathlib import Path

LEARN = Path(__file__).parent / "content" / "learn"


@cache
def cards() -> dict:
    out = {}
    for f in sorted(LEARN.glob("*.json")):
        for c in json.loads(f.read_text()):
            out[c["id"]] = c
    return out


def by_type(kind: str) -> list[dict]:
    return [c for c in cards().values() if c["type"] == kind]


def port_card(port: int) -> dict | None:
    return next((c for c in by_type("port") if port in c.get("ports", [])), None)


def get(cid: str) -> dict | None:
    return cards().get(cid)


@cache
def kb() -> dict:
    d = json.loads((LEARN.parent / "kb.json").read_text("utf-8"))
    d["map25"] = {old: o for o in d["owasp2025"] for old in o[3]}  # 2021 ID -> 2025 category
    return d


@cache
def _samples() -> dict:
    return json.loads((LEARN.parent / "samples.json").read_text("utf-8"))


def samples(tool: str) -> dict | None:
    """Educational sample result for a tool: content only, never written to the DB or mixed with project data."""
    return _samples().get(tool)


def comparisons() -> list[dict]:
    return json.loads((LEARN.parent / "compare.json").read_text("utf-8"))
