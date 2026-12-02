#!/usr/bin/env python3
"""Golden set check and local-model benchmark (probe 2.0 plan 08 Task 19).

  tools/ai_bench.py --check
      offline: 20 items in tests/fixtures/ai_golden, 5 per kind, every schema accepts its own `expect`.
  tools/ai_bench.py --url http://llm:8080 --name qwen3-4b [--container llm] [--out docs/bench.md]
      online: each item goes to {url}/v1/chat/completions the way the app sends it (system prompt, the data
      in the app's fence); prints tok/s, s/item, JSON valid %, agreement %, peak RSS; --out appends one
      Markdown table row.

The tool never writes the database and never runs a model answer as code.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel import ai  # noqa: E402

GOLD = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "ai_golden"
KINDS = ("article", "pathlabel", "dsplan", "why")
PER_KIND = 5
TIMEOUT = 120
RE_SIZE = re.compile(r"^\s*([\d.]+)\s*([KMGT]?i?B)", re.I)
UNITS = {"b": 1, "kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12, "kib": 2 ** 10, "mib": 2 ** 20, "gib": 2 ** 30,
         "tib": 2 ** 40}


def load() -> list[tuple[Path, dict]]:
    return [(p, json.loads(p.read_text())) for p in sorted(GOLD.glob("*.json"))]


def _sample(schema: dict | None):
    """A placeholder value of a schema's type (fills required fields `expect` leaves out)."""
    schema = schema or {}
    if "enum" in schema:
        return schema["enum"][0]
    return {"string": "x", "array": [], "integer": 0, "boolean": False, "object": {}}.get(schema.get("type"), "x")


def self_check(item: dict) -> None:
    """Raises ValueError when the item is malformed or its schema rejects its own `expect`."""
    if item.get("kind") not in KINDS:
        raise ValueError(f"unknown kind {item.get('kind')!r}")
    if not isinstance(item.get("system"), str) or not item["system"].strip():
        raise ValueError("no system prompt")
    if "data" not in item or not isinstance(item.get("expect"), dict) or not item["expect"]:
        raise ValueError("data or expect missing")
    schema = item.get("schema")
    if schema is None:
        if not isinstance(item["expect"].get("contains"), list) or not item["expect"]["contains"]:
            raise ValueError("a plain-text item needs expect.contains")
        return
    obj = dict(item["expect"])
    for r in schema.get("required", []):
        obj.setdefault(r, _sample(schema.get("properties", {}).get(r)))
    try:
        ai.check(obj, schema)
    except ai.BadAnswer as e:
        raise ValueError(f"schema rejects expect: {e}") from None


def messages(item: dict) -> list[dict]:
    """The system message and the user message: the item's data, cleaned and fenced as the app does."""
    return [{"role": "system", "content": item["system"]},
            {"role": "user", "content": ai.seal(ai.data_for(item["kind"], item["data"]))}]


def _agree(item: dict, ans) -> bool:
    exp = item["expect"]
    if item.get("schema") is None:
        low = str(ans).lower()
        return all(str(w).lower() in low for w in exp.get("contains", []))
    if item["kind"] == "article":
        k = "applies" if "applies" in exp else "verdict"
        return ans.get(k) == exp.get(k)
    for k, v in exp.items():
        if k == "checks":
            if set(ans.get(k) or []) != set(v):
                return False
        elif ans.get(k) != v:
            return False
    return True


def score(item: dict, answer: str) -> dict:
    """{"valid": the answer fits (JSON + schema, or non-empty text), "agree": it matches `expect`}."""
    schema = item.get("schema")
    if schema is None:
        text = (answer or "").strip()
        return {"valid": bool(text), "agree": bool(text) and _agree(item, text)}
    try:
        ans = ai.check(ai.parse_json(answer or ""), schema)
    except (ai.BadAnswer, ValueError, TypeError):
        return {"valid": False, "agree": False}
    return {"valid": True, "agree": _agree(item, ans)}


def _bytes(mem: str) -> float | None:
    m = RE_SIZE.match(mem or "")
    return float(m.group(1)) * UNITS.get(m.group(2).lower(), 1) if m else None


def rss(container: str) -> float | None:
    try:
        r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return _bytes(r.stdout.split("/")[0]) if r.returncode == 0 else None


def _human(b: float | None) -> str:
    if b is None:
        return "n/a"
    return f"{b / 2 ** 30:.2f} GiB" if b >= 2 ** 30 else f"{b / 2 ** 20:.0f} MiB"


def summary(rows: list[dict]) -> dict:
    n = len(rows) or 1
    secs = sum(r.get("seconds") or 0 for r in rows)
    toks = sum(r.get("tokens") or 0 for r in rows)
    peaks = [r["rss"] for r in rows if r.get("rss") is not None]
    return {"items": len(rows),
            "valid_pct": round(100.0 * sum(1 for r in rows if r.get("valid")) / n, 1),
            "agree_pct": round(100.0 * sum(1 for r in rows if r.get("agree")) / n, 1),
            "sec_per_item": round(secs / n, 2),
            "tok_s": round(toks / secs, 1) if secs else 0.0,
            "peak_rss": _human(max(peaks)) if peaks else "n/a"}


def ask(url: str, item: dict) -> tuple[str, int, float]:
    import httpx
    body = {"model": "local", "messages": messages(item), "temperature": 0, "max_tokens": 600}
    if item.get("schema"):
        body["response_format"] = {"type": "json_schema",
                                   "json_schema": {"name": item["kind"], "schema": item["schema"]}}
    t0 = time.monotonic()
    r = httpx.post(url.rstrip("/") + "/v1/chat/completions", json=body, timeout=TIMEOUT)
    sec = time.monotonic() - t0
    r.raise_for_status()
    j = r.json()
    text = ((j.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    return text, int((j.get("usage") or {}).get("completion_tokens") or 0), sec


def check_all() -> int:
    items = load()
    for p, it in items:
        try:
            self_check(it)
        except ValueError as e:
            print(f"{p.name}: {e}")
            return 1
    kinds = [it["kind"] for _, it in items]
    if len(items) != PER_KIND * len(KINDS) or any(kinds.count(k) != PER_KIND for k in KINDS):
        print(f"golden set incomplete: {len(items)} items, want {PER_KIND} per kind {', '.join(KINDS)}")
        return 1
    print(f"golden set ok: {len(items)} items")
    return 0


def bench(url: str, name: str, container: str | None, out: str | None) -> int:
    rows = []
    for p, it in load():
        try:
            text, toks, sec = ask(url, it)
        except Exception as e:  # noqa: BLE001 - one failed item is a failed row, not a stopped run
            print(f"{p.name}: {e}")
            text, toks, sec = "", 0, float(TIMEOUT)
        row = {**score(it, text), "seconds": sec, "tokens": toks, "rss": rss(container) if container else None}
        rows.append(row)
        print(f"{p.name}: valid={row['valid']} agree={row['agree']} {sec:.1f}s {toks} tok")
    sm = summary(rows)
    print(json.dumps(sm))
    if out:
        with open(out, "a") as f:
            f.write(f"| {name} | {sm['tok_s']} | {sm['sec_per_item']} | {sm['valid_pct']} | {sm['agree_pct']} "
                    f"| {sm['peak_rss']} |\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="offline: validate the golden set")
    ap.add_argument("--url", help="llama.cpp server base URL")
    ap.add_argument("--name", help="model name for the table row")
    ap.add_argument("--container", help="docker container to sample the memory of")
    ap.add_argument("--out", help="Markdown file to append one table row to")
    a = ap.parse_args(argv)
    if a.check:
        return check_all()
    if a.url and a.name:
        return bench(a.url, a.name, a.container, a.out)
    ap.print_usage()
    return 2


if __name__ == "__main__":
    sys.exit(main())
