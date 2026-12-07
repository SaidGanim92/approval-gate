"""The owner's code, the signed approvals it produces, and the counters that guard them.

The code itself is never stored. It is stretched into a signing seed; the gate keeps only the public
key that belongs to that seed. A valid approval therefore needs the code: files on disk can check one,
they cannot make one.
"""
import hashlib
import hmac
import json
import os
import re
import time

from . import ed25519

PREFIX = b"approval-gate/v1\n"
CONFIG_PREFIX = b"approval-gate/config/v1\n"
TTL_SECONDS, MAX_USES = 900, 20
CLOCK_SLACK = 60   # an approval dated further ahead than this was made before the clock was set back: it is not used
CODE_SHAPE = "[A-Za-z0-9]{8,64}"   # the chat pattern looks for this shape after the approval word
CODE = re.compile(CODE_SHAPE)
MAX_FAILS, FAIL_WINDOW, LOCK_SECONDS = 5, 900, 900
PENDING_SECONDS, PENDING_KEEP = 1800, 8
COSMETIC = ("description", "action_summary", "timeout")   # what a call says about itself, and how long to wait for it
PRICE = re.compile(r"credit|amount|price|cost|budget", re.I)
LONG = re.compile(r"[A-Za-z0-9_\-]{24,}")   # long enough to be a key or a token: never copied into a summary
SECRETIVE = re.compile(r"key|token|secret|passw|auth|credential|cookie|session|(?:^|[_\-])(?:pin|otp|pwd|code)(?:[_\-]|$)", re.I)


def code_problem(code):
    """None for a usable code, else the name of what is wrong with it."""
    if not isinstance(code, str) or not CODE.fullmatch(code):
        return "code_shape"
    # A digit keeps an ordinary sentence ("approve changes") from being read as a wrong code. A letter makes
    # the code harder to find for whoever tries codes against the key on disk.
    if not any(c.isdigit() for c in code) or not any(c.isalpha() for c in code):
        return "code_mix"
    return None


def _iterations():
    start = time.time()
    hashlib.pbkdf2_hmac("sha256", b"calibrate", b"0" * 16, 100000)
    took = max(time.time() - start, 1e-4)
    return int(min(5000000, max(600000, 100000 * 0.35 / took)))


def _seed(code, key):
    iterations = int(key["iterations"])
    if not 1000 <= iterations <= 20000000:
        raise ValueError("iterations out of range")
    return hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), bytes.fromhex(key["salt"]), iterations, dklen=32)


def new_key(code):
    """What the gate stores for a code: how to stretch it, and the public key. Not the code."""
    key = {"kdf": "pbkdf2_sha256", "iterations": _iterations(), "salt": os.urandom(16).hex()}
    key["public"] = ed25519.public_key(_seed(code, key)).hex()
    return key


def check(code, key):
    """The signing seed when code is the owner's code, else None."""
    try:
        seed = _seed(code, key)
        good = hmac.compare_digest(ed25519.public_key(seed).hex(), str(key["public"]))
    except (KeyError, TypeError, ValueError):
        return None
    return seed if good else None


def digest(tool_name, tool_input):
    """The identity of a call: the same action gives the same digest, a changed one does not.
    Everything the call carries counts, except its notes about itself: the same command outside the sandbox,
    or with one more space inside a quoted text, is another call."""
    core = {k: v for k, v in tool_input.items() if k not in COSMETIC}
    if isinstance(core.get("command"), str):
        core["command"] = core["command"].strip()
    raw = json.dumps([tool_name, core], sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def summary(tool_name, tool_input):
    """One short line the owner can recognise the action by: its main text, then the small values that set how
    much it does (a count, a length, a model), so that two calls that differ only there do not look alike."""
    name = tool_name.split("__")[-1] if tool_name.startswith("mcp__") else tool_name
    detail, main = "", None
    for key in ("command", "prompt", "text", "action_summary", "title", "name", "query", "url"):
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            detail = " ".join("".join(ch for ch in value if ch.isprintable() or ch.isspace()).split())
            detail = LONG.sub(lambda found: found.group(0)[:4] + "…", detail)
            main = key
            break
    if len(detail) > 70:
        detail = detail[:69] + "…"
    small = []
    for key, value in tool_input.items():
        if key == main or key in COSMETIC or SECRETIVE.search(key):
            continue
        short = isinstance(value, str) and 0 < len(value) <= 20 and value.isprintable() and not any(ch.isspace() for ch in value)
        if _number(value) or short:
            small.append((not PRICE.search(key), "%s=%s" % (key[:24], value)))
    small = [pair[1] for pair in sorted(small, key=lambda pair: pair[0])][:6]   # what it costs comes first
    line = "%s: %s" % (name, detail) if detail else name
    return line + (" [%s]" % ", ".join(small) if small else "")


def _canon(data):
    kept = {k: v for k, v in data.items() if k != "sig"}
    return json.dumps(kept, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _body(record):
    return PREFIX + _canon(record)


def sign_config(config, seed):
    """Seal the owner's choices with the code: an edit made without the code no longer verifies."""
    config["sig"] = ed25519.sign(seed, CONFIG_PREFIX + _canon(config)).hex()
    return config


def config_ok(config):
    """True when the config is exactly what the owner sealed with the code."""
    try:
        public, sig = bytes.fromhex(config["key"]["public"]), bytes.fromhex(config["sig"])
        return ed25519.verify(public, CONFIG_PREFIX + _canon(config), sig)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def fingerprint(key):
    """A short name for the public key. Claude Code hands it to every hook run from its own copy of the settings."""
    return hashlib.sha256(bytes.fromhex(key["public"])).hexdigest()[:16]


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def genuine(record, key):
    """True for an approval that has the right shape and was signed with the owner's code."""
    if not isinstance(record, dict) or not isinstance(record.get("session"), str) or not isinstance(record.get("nonce"), str):
        return False
    uses, bind = record.get("uses"), record.get("bind")
    if not _number(record.get("expires")) or not _number(record.get("granted")):
        return False
    if not isinstance(uses, int) or isinstance(uses, bool) or not 1 <= uses <= 999:
        return False
    if not isinstance(bind, dict) or bind.get("kind") not in ("exact", "tool", "any") or not isinstance(record.get("sig"), str):
        return False
    try:
        return ed25519.verify(bytes.fromhex(key["public"]), _body(record), bytes.fromhex(record["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def prune(state, now):
    """Drop what has expired and anything that is not the shape the gate wrote."""
    approvals = state.get("approvals") if isinstance(state.get("approvals"), list) else []
    state["approvals"] = [r for r in approvals if isinstance(r, dict) and _number(r.get("expires")) and r["expires"] > now]
    live = {r.get("nonce") for r in state["approvals"]}
    used = state.get("used") if isinstance(state.get("used"), dict) else {}
    state["used"] = {n: [m for m in marks if isinstance(m, str)] for n, marks in used.items()
                     if n in live and isinstance(marks, list)}
    pending = {}
    for session, rows in (state.get("pending") if isinstance(state.get("pending"), dict) else {}).items():
        rows = [p for p in rows if isinstance(p, dict) and isinstance(p.get("digest"), str) and isinstance(p.get("tool"), str)
                and isinstance(p.get("what"), str) and _number(p.get("at")) and now - p["at"] < PENDING_SECONDS] \
            if isinstance(rows, list) else []
        if rows:
            pending[session] = rows[-PENDING_KEEP:]
    state["pending"] = pending
    fails = state.get("fails") if isinstance(state.get("fails"), list) else []
    state["fails"] = [t for t in fails if _number(t) and now - t < FAIL_WINDOW]
    if not _number(state.get("locked_until")):
        state["locked_until"] = 0
    return state


def locked_until(state, now):
    """The time the gate stays shut after too many wrong codes, or 0."""
    until = state.get("locked_until") or 0
    return until if until > now else 0


def fail(state, now):
    """Count one wrong code; the gate shuts after MAX_FAILS of them. Returns how many are counted now."""
    state["fails"].append(now)
    if len(state["fails"]) >= MAX_FAILS:
        state["locked_until"] = now + LOCK_SECONDS
        state["fails"] = []
        return MAX_FAILS
    return len(state["fails"])


def note_pending(state, session, tool_name, tool_input, now):
    """Remember a stopped call, so the next approval can be tied to exactly it."""
    rows = state["pending"].setdefault(session, [])
    mark = digest(tool_name, tool_input)
    rows[:] = [p for p in rows if p["digest"] != mark]
    rows.append({"digest": mark, "tool": tool_name, "what": summary(tool_name, tool_input), "at": now})
    del rows[:-PENDING_KEEP]


def grant(state, seed, session, count, ttl_seconds, now):
    """Sign an approval for this session. Without a number it covers exactly the calls that were stopped, once each;
    with a number, that many calls of the same tools; with nothing stopped yet, the next calls that need approval."""
    pending = state["pending"].pop(session, [])
    if pending and count == 1:
        bind = {"kind": "exact", "digests": [p["digest"] for p in pending], "what": " | ".join(p["what"] for p in pending)}
        count = len(pending)
    elif pending:
        tools = sorted({p["tool"] for p in pending})
        bind = {"kind": "tool", "tools": tools, "what": ", ".join(t.split("__")[-1] for t in tools)}
    else:
        bind = {"kind": "any", "what": ""}
    record = {"v": 1, "session": session, "nonce": os.urandom(8).hex(), "granted": int(now),
              "expires": int(now + ttl_seconds), "uses": count, "bind": bind}
    record["sig"] = ed25519.sign(seed, _body(record)).hex()
    state["approvals"].append(record)
    state["fails"] = []
    return record


def _digests(record):
    marks = record["bind"].get("digests")
    return marks if isinstance(marks, list) else []


def _covers(record, tool_name, mark, spent):
    bind = record["bind"]
    if bind["kind"] == "exact":   # each stopped call passes once: one of them never passes twice in place of another
        return mark in _digests(record) and mark not in spent
    if bind["kind"] == "tool":
        return tool_name in (bind.get("tools") if isinstance(bind.get("tools"), list) else [])
    return True


def active(state, key, session, now):
    """Genuine approvals that still have uses left: [(record, uses_left)]. session=None: every session's."""
    found = []
    for record in state["approvals"]:
        if (session is not None and record.get("session") != session) or not genuine(record, key) or record["expires"] <= now:
            continue
        if record["granted"] > now + CLOCK_SLACK:   # the clock went back: the 15 minutes would last longer than that
            continue
        left = record["uses"] - len(state["used"].get(record["nonce"], []))
        if left > 0:
            found.append((record, left))
    return found


def consume(state, key, session, tool_name, tool_input, now):
    """(True, approval) when a genuine approval covers this call, and one use of it is taken.
    Otherwise (False, an approval that was given for something else, or None)."""
    mark = digest(tool_name, tool_input)
    other = None
    for record, _ in reversed(active(state, key, session, now)):
        spent = state["used"].get(record["nonce"], [])
        if _covers(record, tool_name, mark, spent):
            state["used"][record["nonce"]] = spent + [mark]
            return True, record
        other = other or record
    return False, other


def named(record, tool_name, tool_input):
    """True when an approval lists exactly this call. After consume() refused the call, that means it has already passed."""
    return record["bind"]["kind"] == "exact" and digest(tool_name, tool_input) in _digests(record)
