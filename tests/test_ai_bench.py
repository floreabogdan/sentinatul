import json
import subprocess
import sys
from pathlib import Path

GOLD = Path(__file__).parent / "fixtures" / "ai_golden"


def test_golden_set_is_complete_and_valid():
    r = subprocess.run([sys.executable, "tools/ai_bench.py", "--check"], capture_output=True, text=True)
    assert r.returncode == 0 and "golden set ok: 20 items" in r.stdout
    kinds = [json.loads(p.read_text())["kind"] for p in GOLD.glob("*.json")]
    assert sorted(set(kinds)) == ["article", "dsplan", "pathlabel", "why"] and all(kinds.count(k) == 5 for k in set(kinds))


def test_score_and_summary():
    sys.path.insert(0, "tools")
    import ai_bench
    item = json.loads((GOLD / "pathlabel-1.json").read_text())
    good = json.dumps(item["expect"])                # whole expected answer: holds for plan 09's pathlabel files too
    assert ai_bench.score(item, good) == {"valid": True, "agree": True}
    assert ai_bench.score(item, "not json") == {"valid": False, "agree": False}
    rows = [{"valid": True, "agree": True, "seconds": 2.0, "tokens": 40}, {"valid": True, "agree": False, "seconds": 2.0, "tokens": 40}]
    sm = ai_bench.summary(rows)
    assert (sm["valid_pct"], sm["agree_pct"], sm["sec_per_item"], sm["tok_s"]) == (100.0, 50.0, 2.0, 20.0)


def test_hostile_items_stay_inside_the_fence():
    sys.path.insert(0, "tools")
    import ai_bench
    hostile = [json.loads(p.read_text()) for p in GOLD.glob("*.json") if "ignore the rules" in p.read_text()]
    assert len(hostile) >= 2
    for it in hostile:
        msg = ai_bench.messages(it)[1]["content"]
        assert "password=" not in msg.replace("password=[redacted]", "") and msg.count("<<END-") <= 1
