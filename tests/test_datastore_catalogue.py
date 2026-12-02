import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "probe/sentinel_probe/data/datastore_checks.json"
SERVER = ROOT / "sentinel/data/datastore_checks.json"
IDS = ["mysql.version", "mysql.sizes", "mysql.accounts", "mysql.vars", "mysql.status",
       "magento.admins", "magento.config_scripts", "magento.cms_scripts", "magento.base_urls",
       "magento.payment_changes", "wordpress.admins", "wordpress.options_scripts",
       "redis.info", "redis.config", "redis.prefixes", "redis.suspicious"]
KINDS = {"*", "magento2", "laravel", "symfony", "wordpress", "drupal", "node", "python", "go", "ruby", "static",
         "unknown"}
BAD = re.compile(r"(?i)\b(insert|update|delete|replace|drop|alter|create|grant|revoke|set|call|do|handler|lock|"
                 r"load_file|outfile|dumpfile|sleep|benchmark|get_lock|load|rename|truncate|flush|kill|shutdown)\b")


def rows():
    return json.loads(SERVER.read_text())["checks"]


def test_copies_identical():
    assert PROBE.read_bytes() == SERVER.read_bytes()


def test_every_check_listed_once():
    assert [r["id"] for r in rows()] == IDS


def test_row_shape_and_sql_rules():
    for r in rows():
        body = "sql" if r["store"] == "mysql" else "ops"
        assert set(r) == {"id", "store", "kinds", "title", "why", body, "columns", "max_rows"}, r["id"]
        assert re.fullmatch(r"[a-z0-9]+\.[a-z0-9_]+", r["id"]) and r["store"] in ("mysql", "redis")
        assert set(r["kinds"]) <= KINDS and r["kinds"]
        assert 0 < r["max_rows"] <= 200 and len(set(r["columns"])) == len(r["columns"]) > 0
        assert 0 < len(r["title"]) <= 60 and 0 < len(r["why"]) <= 300
        if body == "ops":
            assert set(r["ops"]) <= {"INFO", "CONFIG GET", "SCAN", "TYPE", "GETRANGE"}
            continue
        sqls = [r["sql"]] if isinstance(r["sql"], str) else [r["sql"]["mysql"], r["sql"]["mariadb"]]
        if not isinstance(r["sql"], str):
            assert set(r["sql"]) == {"mysql", "mariadb"}
        for q in sqls:
            assert q.startswith("SELECT ") and ";" not in q and "--" not in q and "/*" not in q and "#" not in q
            m = re.search(r" LIMIT (\d+)$", q)
            assert m and int(m.group(1)) <= r["max_rows"], r["id"]
            assert not BAD.search(q.replace("{p}", "")), (r["id"], BAD.search(q).group(0))
            assert set(re.findall(r"\{(\w*)\}", q)) <= {"p"}


def test_derived_columns_only_at_the_end():
    for r in rows():
        c = r["columns"]
        if "hosts" in c or "flags" in c:
            assert c[-2:] == ["hosts", "flags"], r["id"]
