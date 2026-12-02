"""The 2.0 action kinds (design §4.2): stop/start a container or a project, roll back, isolate/reconnect, run a
recipe, deploy a commit. Reached from legacy check_item/run_item through HOOKS["action"] (kit.action_lookup)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Callable

from . import kit, legacy, recipes, sites, statefiles

KINDS2 = ("stop_container", "start_container", "stop_project", "start_project", "rollback_container",
          "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")
CODE_KINDS = ("run_recipe", "deploy_commit")
PARAM_KEYS2 = {"stop_container": {"container"}, "start_container": {"container"},
               "rollback_container": {"container"}, "isolate_container": {"container"},
               "reconnect_container": {"container"}, "stop_project": {"project"}, "start_project": {"project"},
               "run_recipe": {"name", "project"}, "deploy_commit": {"project", "commit", "recipe"}}
RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

CHECK_SITES = 5
CHECK_AFTER = ("start_container", "start_project", "rollback_container", "reconnect_container", "run_recipe",
               "deploy_commit")
BROKE = "a site that answered before does not answer now (nothing was reverted)"
INDEX_LIST = 50

IMPL: dict = {}
COMMANDS: dict = {}


def impl(kind: str, commands: tuple = ()):
    def deco(fn):
        IMPL[kind] = fn
        COMMANDS[kind] = tuple(commands)
        return fn
    return deco


def _where(project: str) -> str:
    return project or "the host"


def refusal(kind: str, p: dict, cfg: dict) -> str | None:
    """Why the values of this item must not run here (first failing check wins), or None."""
    keys = PARAM_KEYS2[kind]
    if "container" in keys:
        name = p.get("container")
        if not isinstance(name, str) or not legacy.RE_CONTAINER.match(name):
            return "bad container name"
        if recipes.protected(cfg, name):
            return f"{name} is protected on this server (protected_containers)"
    if "project" in keys:
        proj = p.get("project")
        if not isinstance(proj, str) or not (RE_PROJECT.match(proj) or (proj == "" and kind == "run_recipe")):
            return "bad project name"
    if "commit" in keys:
        if not isinstance(p.get("commit"), str) or not RE_COMMIT.match(p["commit"]):
            return "bad commit id"
    names = []
    if kind == "run_recipe":
        names.append(p.get("name"))
    if kind == "deploy_commit" and p.get("recipe") != "":
        names.append(p.get("recipe"))
    for x in names:
        rec = recipes.recipe(cfg, x) if isinstance(x, str) else None
        if rec is None:
            return f"no recipe {x} in config.json"
        if rec["project"] != p["project"]:
            return f"recipe {x} belongs to {_where(rec['project'])}, not {_where(p['project'])}"
    if "project" in keys and p["project"]:          # run_recipe with project "" acts on the host: no project rules
        row = index_of(cfg).get(p["project"])
        if not isinstance(row, dict):
            return f"no project {p['project']} on this server (as of the last audit)"
        for c in _strs(row.get("containers")):
            if recipes.protected(cfg, c):
                return f"project {p['project']} holds protected container {c} (protected_containers)"
    return None


# ---- project index (state/projects-index.json) and the site check around an action ----

def _strs(v) -> list:
    return [x for x in v if isinstance(x, str)][:INDEX_LIST] if isinstance(v, list) else []


def _s(v) -> str:
    return v if isinstance(v, str) else ""


@kit.collector("actions-index", kinds=("audit", "inventory"), budget=5.0, after=("discovery",))
def index_projects(ctx) -> None:
    """{name: path, owner, kind, sites, containers, git_rel, git_state} of the discovery rows, for the actions."""
    try:
        disc = ctx.share.get("discovery")
        rows = disc.get("projects") if isinstance(disc, dict) else None
        index = {}
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict) or not isinstance(r.get("name"), str) or not RE_PROJECT.match(r["name"]):
                continue
            git = r.get("git") if isinstance(r.get("git"), dict) else {}
            index[r["name"]] = {"path": _s(r.get("path")), "owner": _s(r.get("owner")), "kind": _s(r.get("kind")),
                                "sites": _strs(r.get("sites")), "containers": _strs(r.get("containers")),
                                "git_rel": _s(git.get("rel")), "git_state": _s(git.get("state"))}
        ctx.legacy._put(Path(ctx.state) / recipes.INDEX, json.dumps(index, sort_keys=True).encode())
    except Exception as e:  # noqa: BLE001 - a collector never raises
        ctx.legacy.note("actions-index", "error", str(e))


def index_of(cfg: dict) -> dict:
    return recipes.load_index(str(cfg.get("state") or legacy.STATE))


_index = index_of


def project_of(index: dict, container: str) -> str | None:
    for name in sorted(index):
        row = index[name]
        if isinstance(row, dict) and container in (row.get("containers") or []):
            return name
    return None


def sites_for(index: dict, kind: str, p: dict) -> list:
    """The sites an action may touch: the sites of the container's project, or of the named project."""
    if "container" in PARAM_KEYS2.get(kind, ()):
        project = project_of(index, p.get("container"))
    else:
        project = p.get("project") or None
    row = index.get(project) if project else None
    return _strs(row.get("sites")) if isinstance(row, dict) else []


def site_check(cfg: dict, names: list) -> dict:
    out = {}
    for name in names[:CHECK_SITES]:
        try:
            row = sites.check_site(cfg, name)
        except Exception:  # noqa: BLE001 - a check that crashes is "no answer"
            row = {}
        st = row.get("status") if isinstance(row, dict) else None
        out[name] = st if isinstance(st, int) and not isinstance(st, bool) else None
    return out


def _answers(st) -> bool:
    return st is not None and st < 400


def site_lines(before: dict, after: dict) -> tuple:
    """One line per site whose answer changed; True when a site that answered does not any more."""
    lines, broke = [], False
    for name, was in before.items():
        now = after.get(name)
        if now == was:
            continue
        lines.append(f"sites: {name} {'no answer' if was is None else was} → {'no answer' if now is None else now}")
        if _answers(was) and not _answers(now):
            broke = True
    return lines, broke


def _trim(text: str) -> str:
    return legacy.redact(str(text))[-legacy.RESULT_CHARS:]


def run_kind(kind: str, agent, p: dict, rid: str, req: dict) -> tuple:
    """Value checks, protected refusal, the kind, then redact and keep the 1500-char tail."""
    cfg = getattr(agent, "cfg", None) or {}
    why = refusal(kind, p, cfg)
    if why:
        return False, "refused: " + why
    checked = sites_for(_index(cfg), kind, p)
    before = site_check(cfg, checked) if checked else {}
    try:
        ok, detail = IMPL[kind](agent, p, cfg, rid)
    except kit.Refused as e:
        return False, _trim(f"refused: {e}")
    except Exception as e:  # noqa: BLE001 - a kind bug is a failed action, never a crashed poll
        return False, _trim(f"{kind} failed: {type(e).__name__}: {e}")
    ok, lines = bool(ok), [str(detail)]
    if checked:
        changed, broke = site_lines(before, site_check(cfg, checked))
        lines += changed
        if broke and ok and kind in CHECK_AFTER:
            lines.append(BROKE)
            ok = False
    return ok, _trim("\n".join(lines))


def status_extra(out: dict, cfg: dict, state) -> None:
    """X-Probe-Status: the enabled 2.0 kinds in `actions`, the feature word `actions2` (before "meta")."""
    acts = out.setdefault("actions", [])
    for k in KINDS2:
        if k in (cfg.get("actions") or []) and k not in acts:
            if k == "deploy_commit" and not git_ok():       # git older than 2.15 or missing: not offered
                continue
            acts.append(k)
    cmds = out.setdefault("commands", [])
    if "actions2" not in cmds:
        cmds.insert(cmds.index("meta") if "meta" in cmds else len(cmds), "actions2")


def install(leg) -> None:
    leg.KINDS2 = KINDS2
    leg.PARAM_KEYS2 = {k: set(v) for k, v in PARAM_KEYS2.items()}
    leg.Agent.pre_update = staticmethod(record_rollback)


# ---- containers: stop, start ----

INSPECT = ("docker", "inspect", "--type", "container")
DOCKER_STOP = ("docker", "stop", "--time", "30")


def _text(out: bytes) -> str:
    return out.decode("utf-8", "replace").strip()


def _failed(verb: str, out: bytes, err: str) -> str:
    return f"docker {verb} failed: {(err or '').strip() or _text(out)}"


def _inspect(name: str, fmt: str) -> str:
    rc, out, _err = kit.sh([*INSPECT, "--format", fmt, name], timeout=30)
    if rc != 0:
        raise kit.Refused(f"no container {name}")
    return _text(out)


def state_of(name: str) -> str:
    """.State.Status of a container (running, exited, ...); Refused when docker does not know it."""
    return _inspect(name, "{{.State.Status}}")


@impl("stop_container", commands=(INSPECT, DOCKER_STOP))
def stop_container(agent, p, cfg, rid):
    c = p["container"]
    if state_of(c) != "running":
        return True, f"{c} was not running"
    rc, out, err = kit.sh([*DOCKER_STOP, c], timeout=120)
    return (True, f"{c} stopped") if rc == 0 else (False, _failed("stop", out, err))


@impl("start_container", commands=(INSPECT, ("docker", "start")))
def start_container(agent, p, cfg, rid):
    c = p["container"]
    if state_of(c) == "running":
        return True, f"{c} was already running"
    rc, out, err = kit.sh(["docker", "start", c], timeout=120)
    return (True, f"{c} started") if rc == 0 else (False, _failed("start", out, err))


# ---- containers: isolate, reconnect (state/isolated.json) ----

ISOLATED = "isolated.json"
NET_DISCONNECT = ("docker", "network", "disconnect", "-f")
NET_CONNECT = ("docker", "network", "connect")


def _state_dir(cfg: dict) -> Path:
    return Path(cfg.get("state") or legacy.STATE)


def read_state(cfg: dict, file: str) -> dict:
    data = statefiles.read_json(_state_dir(cfg), file, {})
    return data if isinstance(data, dict) else {}


def write_state(cfg: dict, file: str, data: dict) -> None:
    statefiles.write_json(_state_dir(cfg), file, data)


def _now_iso() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _networks(c: str) -> list:
    raw = _inspect(c, "{{json .NetworkSettings.Networks}}")
    try:
        nets = json.loads(raw or "null")
    except ValueError:
        nets = None
    out = []
    for name in sorted(nets) if isinstance(nets, dict) else []:
        if not isinstance(name, str) or not legacy.RE_CONTAINER.match(name):
            continue
        row = nets[name] if isinstance(nets[name], dict) else {}
        aliases = row.get("Aliases") if isinstance(row.get("Aliases"), list) else []
        out.append({"name": name, "aliases": [a for a in aliases
                                              if isinstance(a, str) and legacy.RE_CONTAINER.match(a)]})
    return out


@impl("isolate_container", commands=(INSPECT, NET_DISCONNECT))
def isolate_container(agent, p, cfg, rid):
    c = p["container"]
    held = read_state(cfg, ISOLATED)
    if isinstance(held.get(c), dict):
        raise kit.Refused(f"{c} is already isolated (since {held[c].get('at', '?')})")
    nets = _networks(c)
    for n in nets:
        if n["name"] in ("host", "none"):
            raise kit.Refused(f"{c} uses the {n['name']} network; it cannot be isolated")
    if not nets:
        raise kit.Refused(f"{c} has no network")
    held[c] = {"at": _now_iso(), "networks": nets}
    write_state(cfg, ISOLATED, held)          # before the first disconnect: a crash leaves a record
    done, failed = [], []
    for n in nets:
        rc, out, err = kit.sh([*NET_DISCONNECT, n["name"], c], timeout=60)
        if rc == 0:
            done.append(n["name"])
        else:
            failed.append(f"{n['name']} ({(err or _text(out)).strip()})")
    text = f"{c} isolated: disconnected from {', '.join(done) or 'nothing'}"
    if failed:
        return False, text + "; failed: " + ", ".join(failed)
    return True, text


@impl("reconnect_container", commands=(NET_CONNECT,))
def reconnect_container(agent, p, cfg, rid):
    c = p["container"]
    held = read_state(cfg, ISOLATED)
    rec = held.get(c)
    if not isinstance(rec, dict) or not isinstance(rec.get("networks"), list):
        raise kit.Refused(f"{c} was not isolated by Sentinel (no record in isolated.json)")
    done, left, failed = [], [], []
    for n in rec["networks"]:
        if not isinstance(n, dict) or not isinstance(n.get("name"), str) or not legacy.RE_CONTAINER.match(n["name"]):
            continue
        argv = [*NET_CONNECT]
        for a in n.get("aliases") or []:
            if isinstance(a, str) and legacy.RE_CONTAINER.match(a):
                argv += ["--alias", a]
        rc, out, err = kit.sh(argv + [n["name"], c], timeout=60)
        if rc == 0:
            done.append(n["name"])
        else:
            left.append(n)
            failed.append(f"{n['name']} ({(err or _text(out)).strip()})")
    if left:
        held[c] = {**rec, "networks": left}
    else:
        held.pop(c, None)
    write_state(cfg, ISOLATED, held)
    text = f"{c} reconnected to {', '.join(done) or 'nothing'}"
    if failed:
        return False, text + "; failed: " + ", ".join(failed)
    return True, text


# ---- commands run outside the part of a kind (legacy update_container, X-Probe-Status, a recipe's argv) ----

def own_part(name: str, commands: tuple, budget: float):
    """kit.sh runs only the commands the running part declares: an unregistered part (nothing reaches it by name)
    declaring exactly `commands`, inside the deadline and mode of the part that is running, if any."""
    mode = "collect"
    if kit._STACK:
        budget = min(budget, kit._STACK[-1][1] - time.monotonic())
        mode = kit._STACK[-1][2]
    part = kit.Part(name=name, group="action", fn=own_part, kinds=(), budget=float(budget), after=(),
                    needs_root=False, reads=(), commands=tuple(commands), config=None, word="", params=())
    return kit._running(part, budget, mode)


# ---- rollback records (state/rollback.json), written by Agent.pre_update before an update ----

ROLLBACK = "rollback.json"
KEEP_ROLLBACK = 3
RECORD_BUDGET = 300.0
RE_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


def rollback_tag(name: str, epoch: int) -> str:
    n = re.sub(r"[^a-z0-9._-]", "-", name.lower())
    n = re.sub(r"[._-]{2,}", "-", n).strip("._-")
    h = hashlib.sha1(name.encode()).hexdigest()[:8]
    return f"sentinel-rollback/{n}-{h}:{epoch}"


def _iso(epoch: float) -> str:
    import datetime as dt
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@impl("rollback-record", commands=(INSPECT, ("docker", "tag"), ("docker", "rmi")))
def _record(agent, p, cfg, rid):
    c, iid = p["container"], p["image_id"]
    try:
        conf = json.loads(_inspect(c, "{{json .Config}}") or "null")
    except ValueError:
        conf = None
    conf = conf if isinstance(conf, dict) else {}
    labels = conf.get("Labels") if isinstance(conf.get("Labels"), dict) else {}
    image = conf.get("Image") if isinstance(conf.get("Image"), str) else ""
    project = labels.get("com.docker.compose.project", "")
    held = read_state(cfg, ROLLBACK)
    recs = [r for r in held.get(c, []) if isinstance(r, dict)] if isinstance(held.get(c), list) else []
    if recs and recs[-1].get("image_id") == iid:
        return True, f"{c}: {iid[:19]} already recorded"
    now = int(time.time())
    tag = rollback_tag(c, now)
    rc, out, err = kit.sh(["docker", "tag", iid, tag], timeout=60)
    if rc != 0:
        return False, _failed("tag", out, err)
    recs.append({"container": c, "service": p.get("service", ""), "project": project if isinstance(project, str)
                 else "", "image": image, "image_id": iid, "tag": tag, "at": _iso(now)})
    for old in recs[:-KEEP_ROLLBACK]:
        if isinstance(old.get("tag"), str) and old["tag"].startswith("sentinel-rollback/"):
            kit.sh(["docker", "rmi", old["tag"]], timeout=60)      # failure ignored: the record goes anyway
    held[c] = recs[-KEEP_ROLLBACK:]
    write_state(cfg, ROLLBACK, held)
    return True, f"{c}: {iid[:19]} recorded as {tag}"


def record_rollback(container: str, service: str, image_id: str) -> None:
    """Agent.pre_update of the 2.0 probe: tag the running image so rollback_container can return to it."""
    if not isinstance(image_id, str) or not RE_IMAGE_ID.match(image_id):
        raise RuntimeError("no image id")
    # legacy update_container runs outside any kit part, and kit.sh only runs the commands of the running part:
    # an unregistered part of its own (not in kit's registry, so nothing can reach it by name)
    try:
        with own_part("rollback-record", COMMANDS["rollback-record"], RECORD_BUDGET):
            ok, detail = IMPL["rollback-record"](None, {"container": container, "service": service,
                                                        "image_id": image_id}, {"state": str(legacy.STATE)}, "")
    except kit.Refused as e:
        raise RuntimeError(str(e)) from None
    if not ok:
        raise RuntimeError(detail)


# ---- compose target (the 1.x identity checks of update_container), rollback_container, topology flags ----

COMPOSE = ("docker", "compose", "-p")


def compose_of(agent, name: str, verb: str = "roll back") -> dict:
    """{project, service, workdir, files, user (None = root), base}; Refused with the 1.x messages."""
    if agent is not None and hasattr(agent, "compose_v2") and not agent.compose_v2():
        raise kit.Refused(f"docker compose v2 missing, {verb} the project by hand")
    try:
        labels = json.loads(_inspect(name, "{{json .Config.Labels}}") or "null")
    except ValueError:
        labels = None
    labels = labels if isinstance(labels, dict) else {}
    project = labels.get("com.docker.compose.project")
    service = labels.get("com.docker.compose.service")
    wd = labels.get("com.docker.compose.project.working_dir")
    files = [f for f in str(labels.get("com.docker.compose.project.config_files") or "").split(",") if f]
    if not (isinstance(project, str) and project and isinstance(service, str) and service
            and isinstance(wd, str) and wd and files):
        raise kit.Refused(f"{name} was not started by docker compose, {verb} the project by hand")
    if not all(os.path.isfile(f) for f in files) or not os.path.isdir(wd):
        raise kit.Refused(f"compose files of {name} are gone ({', '.join(files)})")
    env = [os.path.join(wd, ".env")] if os.path.lexists(os.path.join(wd, ".env")) else []
    pw, why = legacy.compose_identity(files + env, dirs=[wd])
    if pw is None:
        raise kit.Refused(why)
    why = legacy.compose_includes(files)
    if why:
        raise kit.Refused(why)
    base = [*COMPOSE, project, "--project-directory", wd]
    for f in files:
        base += ["-f", f]
    return {"project": project, "service": service, "workdir": wd, "files": files,
            "user": None if pw.pw_uid == 0 else pw.pw_name, "base": base}


def _records(cfg: dict, name: str) -> list:
    recs = read_state(cfg, ROLLBACK).get(name)
    return [r for r in recs if isinstance(r, dict)] if isinstance(recs, list) else []


@impl("rollback_container", commands=(INSPECT, ("docker", "image", "inspect"), ("docker", "tag"), COMPOSE))
def rollback_container(agent, p, cfg, rid):
    c = p["container"]
    recs = _records(cfg, c)
    if not recs:
        raise kit.Refused(f"no rollback record for {c} (it was not updated by a 2.0 probe)")
    rec = recs[-1]
    image, tag, iid = str(rec.get("image") or ""), str(rec.get("tag") or ""), str(rec.get("image_id") or "")
    if "@sha256:" in image:
        raise kit.Refused(f"{c} runs an image pinned by digest ({image[:80]}); change the compose file by hand")
    if not image or not tag.startswith("sentinel-rollback/"):
        raise kit.Refused(f"the rollback record of {c} is damaged")
    rc, _out, _err = kit.sh(["docker", "image", "inspect", "--format", "{{.Id}}", tag], timeout=30)
    if rc != 0:
        raise kit.Refused(f"the saved image of {c} is gone (pruned?)")
    target = compose_of(agent, c)
    rc, out, err = kit.sh(["docker", "tag", tag, image], timeout=60)
    if rc != 0:
        return False, _failed("tag", out, err)
    rc, out, err = kit.sh(target["base"] + ["up", "-d", "--no-deps", target["service"]], timeout=600,
                          user=target["user"])
    if rc != 0:
        return False, f"image {image} set back, recreate failed: {(err or '').strip() or _text(out)}"
    when = str(rec.get("at") or "?")[:16].replace("T", " ")
    who = f" as {target['user']}" if target["user"] else ""
    return True, (f"{c}: image {image} set back to {iid[:19]} saved {when}, "
                  f"recreated ({target['project']}/{target['service']}){who}")


def container_flags(cfg: dict, name: str) -> dict:
    """The action flags of one container row of meta/topology.json (design §5.2)."""
    held = read_state(cfg, ISOLATED)
    return {"rollback": [{"image_id": r.get("image_id"), "at": r.get("at")} for r in _records(cfg, name)],
            "isolated": isinstance(held.get(name), dict), "protected": recipes.protected(cfg, name)}


# ---- compose projects: stop, start ----

PAST = {"stop": "stopped", "start": "started"}


def compose_targets(agent, index_row: dict, verb: str) -> list:
    """One compose_of result per distinct (project, workdir, files) of the row's containers, with "names"."""
    names = _strs(index_row.get("containers")) if isinstance(index_row, dict) else []
    if not names:
        raise kit.Refused(f"project {index_row.get('name', '?') if isinstance(index_row, dict) else '?'} "
                          "has no containers")
    groups: dict = {}
    for c in names:
        t = compose_of(agent, c, verb)
        key = (t["project"], t["workdir"], tuple(t["files"]))
        if key not in groups:
            groups[key] = {**t, "names": []}
        groups[key]["names"].append(c)
    return list(groups.values())


def _project_verb(agent, p, cfg, verb: str):
    name = p["project"]
    row = index_of(cfg).get(name)
    if isinstance(row, dict) and not _strs(row.get("containers")):
        raise kit.Refused(f"project {name} has no containers")
    targets = compose_targets(agent, {**(row or {}), "name": name}, verb)
    lines, ok = [], True
    for t in targets:                               # a failure does not stop the others: a half-stopped project is reported
        rc, out, err = kit.sh(t["base"] + [verb], timeout=300, user=t["user"])
        if rc == 0:
            lines.append(f"{name}: compose project {t['project']} {PAST[verb]} ({', '.join(t['names'])})"
                         + (f" as {t['user']}" if t["user"] else ""))
        else:
            ok = False
            lines.append(f"{name}: docker compose {verb} failed for {t['project']}: "
                         f"{((err or '').strip() or _text(out))[-400:]}")
    return ok, "\n".join(lines)


@impl("stop_project", commands=(INSPECT, COMPOSE))
def stop_project(agent, p, cfg, rid):
    return _project_verb(agent, p, cfg, "stop")


@impl("start_project", commands=(INSPECT, COMPOSE))
def start_project(agent, p, cfg, rid):
    return _project_verb(agent, p, cfg, "start")


# ---- recipes: the admin's own argv from root-owned config.json (D5) ----

RECIPE_TEXT = 1200


def recipe_result(cfg: dict, name: str) -> tuple:
    rec = recipes.recipe(cfg, name)
    if rec is None:
        raise kit.Refused(f"no recipe {name} in config.json")
    user = None if rec["user"] == "root" else rec["user"]
    argv = list(rec["argv"])
    # kit.sh runs only the commands the running part declares; a recipe's argv is known only now, from config.json:
    # an unregistered part that declares exactly this argv, inside the deadline of the action that runs it
    with own_part("recipe", (tuple(argv),), float(rec["timeout"])):
        rc, out, err = kit.sh(argv, timeout=rec["timeout"], user=user)
    text = (out.decode("utf-8", "replace") + (err or "")).strip()[-RECIPE_TEXT:]
    head = f"recipe {name} ({rec['label']}) " + ("finished" if rc == 0 else f"failed (exit {rc})")
    head += f" as {user}" if user else ""
    return rc == 0, head + ("\n" + text if text else "")


@impl("run_recipe", commands=())
def run_recipe(agent, p, cfg, rid):
    return recipe_result(cfg, p["name"])


# ---- deploy_commit: fast-forward a checkout to a commit of origin, git as the owner (design §7.5) ----

GIT = ("git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")
GIT_MIN = (2, 15)
GIT_VERSION: tuple | None = None
RE_GIT_VERSION = re.compile(r"git version (\d+)\.(\d+)")


def git_version() -> tuple:
    global GIT_VERSION
    if GIT_VERSION is None:
        try:
            with own_part("git-version", (("git", "--version"),), 10.0):
                rc, out, _err = kit.sh(["git", "--version"], timeout=10)
            m = RE_GIT_VERSION.search(out.decode("utf-8", "replace")) if rc == 0 else None
            GIT_VERSION = (int(m.group(1)), int(m.group(2))) if m else ()
        except Exception:  # noqa: BLE001 - no readable git is "no git"
            GIT_VERSION = ()
    return GIT_VERSION


def git_ok() -> bool:
    v = git_version()
    return bool(v) and v >= GIT_MIN


def git_env(pw) -> dict:
    return {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": pw.pw_dir, "LANG": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
            "GIT_SSH_COMMAND": "ssh -o BatchMode=yes"}


def owner_of(path: str):
    import pwd
    return pwd.getpwuid(os.stat(path).st_uid)


def _tail(out: bytes, err: str) -> str:
    return ((err or "").strip() or _text(out))[-400:]


@impl("deploy_commit", commands=(("git", "--version"), GIT))
def deploy_commit(agent, p, cfg, rid):
    name, commit = p["project"], p["commit"]
    if not git_ok():
        raise kit.Refused("git 2.15 or newer needed")
    row = index_of(cfg).get(name)
    row = row if isinstance(row, dict) else {}
    state = row.get("git_state") or "none"
    if state != "ok":
        raise kit.Refused(f"project {name} has no usable git checkout (git: {state})")
    path = os.path.realpath(str(row.get("path") or ""))
    repo = os.path.realpath(os.path.join(path, str(row.get("git_rel") or "")))
    if not row.get("path") or not (repo == path or repo.startswith(path + os.sep)) or not os.path.isdir(repo):
        raise kit.Refused(f"the git directory of {name} is outside the project")
    pw = owner_of(repo)
    if pw.pw_uid == 0:
        raise kit.Refused(f"the checkout of {name} is owned by root; Sentinel never runs git as root")
    env = git_env(pw)

    def git(*args, timeout=60):
        return kit.sh([*GIT, *args], timeout=timeout, user=pw.pw_name, cwd=repo, env=env)

    rc, out, err = git("status", "--porcelain=v1", "--untracked-files=no")
    if rc != 0:
        return False, f"{name}: git status failed: {_tail(out, err)}"
    changed = [l for l in _text(out).splitlines() if l.strip()]
    if changed:
        raise kit.Refused(f"the checkout of {name} has local changes ({len(changed)} files); nothing was deployed")
    rc, out, _err = git("symbolic-ref", "--short", "-q", "HEAD")
    branch = _text(out) if rc == 0 else ""
    if not branch:
        raise kit.Refused(f"the checkout of {name} is on a detached HEAD")
    rc, out, err = git("rev-parse", "HEAD")
    old = _text(out)
    if rc != 0 or not RE_COMMIT.match(old):
        return False, f"{name}: git rev-parse HEAD failed: {_tail(out, err)}"
    rc, out, err = git("fetch", "--no-tags", "origin", timeout=300)
    if rc != 0:
        return False, f"{name}: git fetch failed: {_tail(out, err)}"
    if git("cat-file", "-e", commit + "^{commit}")[0] != 0:
        raise kit.Refused(f"commit {commit[:12]} is not in origin after git fetch")
    if git("merge-base", "--is-ancestor", "HEAD", commit)[0] != 0:
        raise kit.Refused(f"{commit[:12]} does not follow HEAD {old[:12]} (no fast-forward)")
    rc, out, _err = git("branch", "-r", "--contains", commit)
    if rc != 0 or f"origin/{branch}" not in [l.strip() for l in _text(out).splitlines()]:
        raise kit.Refused(f"{commit[:12]} is not on origin/{branch}")
    rc, out, err = git("merge", "--ff-only", commit, timeout=300)
    if rc != 0:
        return False, f"{name}: git merge --ff-only failed: {_tail(out, err)}"
    rc, out, _err = git("diff", "--name-only", old, commit)
    n = len([l for l in _text(out).splitlines() if l.strip()]) if rc == 0 else 0
    head = f"{name}: {branch} {old[:12]} → {commit[:12]}, {n} files changed"
    if p.get("recipe"):
        ok2, text = recipe_result(cfg, p["recipe"])
        return ok2, head + "\n" + text
    return True, head


# ---- registration (keep at the end: the @impl functions above fill IMPL and COMMANDS) ----

def _entry(kind: str) -> Callable:
    def run(agent, p, rid, req):
        return run_kind(kind, agent, p, rid, req)
    run.__name__ = kind
    return run


for _k in KINDS2:
    IMPL.setdefault(_k, lambda agent, p, cfg, rid, _k=_k: (False, f"{_k} is not built yet"))
    kit.action_kind(_k, params=tuple(sorted(PARAM_KEYS2[_k])), commands=COMMANDS.get(_k, ()))(_entry(_k))
