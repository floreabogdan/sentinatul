"""Projects (plan 03 tables) for the plan 08 project AI tests: add_project inserts projects + project_docs rows."""
import hashlib
import json

from sentinel.db import now


def add_project(c, sid: int, key: str, kind: str = "magento2", facts: dict | None = None,
                docs: dict[str, str] | None = None) -> None:
    facts = dict(facts or {"kind": kind})
    fj = json.dumps(facts, sort_keys=True)
    docs = docs or {}
    dh = hashlib.sha256("".join(docs[n] for n in sorted(docs)).encode()).hexdigest() if docs else ""
    t = now()
    c.execute("INSERT OR REPLACE INTO projects(server_id, key, name, path, kind, facts, facts_hash, docs_hash,"
              " first_seen, last_seen) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
              (sid, key, key, f"/var/www/docker/{key}", kind, fj, hashlib.sha256(fj.encode()).hexdigest(), dh, t, t))
    for name, text in docs.items():
        c.execute("INSERT OR REPLACE INTO project_docs(server_id, key, name, text, sha256, at) VALUES(?, ?, ?, ?, ?, ?)",
                  (sid, key, name, text, hashlib.sha256(text.encode()).hexdigest(), t))
    c.commit()
