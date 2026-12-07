"""Claude Code's settings file: put the gate's two hooks in, take them out, see whether they are still there."""
import json
import os
import time

EVENTS = ("PreToolUse", "UserPromptSubmit")
TIMEOUT = 30
MIN_TIMEOUT = 10   # a hook that is given less time than this may be cut off before it answers


def default_path():
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return os.path.join(base, "settings.json")


def command(python, launcher, home, pin, closed=False):
    """The line Claude Code runs. pin is the fingerprint of the owner's key at the time the hooks were written.
    closed: when the line cannot run at all (Python was removed), the tool call is blocked instead of let through."""
    for part in (python, launcher, home):
        if any(ch in part for ch in '"$`\n'):
            raise ValueError("this path cannot be quoted safely: %r" % part)
    line = '"%s" "%s" hook --home "%s" --key %s' % (python, launcher, home, pin)
    return line + " || exit 2" if closed and os.name == "posix" else line


def lines(python, launcher, home, pin):
    """The line the gate writes for each event."""
    return {event: command(python, launcher, home, pin, closed=event == "PreToolUse") for event in EVENTS}


def _mine(hook, launcher):
    """True for any hook that names the gate's program, whole or not. This is what install replaces and uninstall removes."""
    return isinstance(hook, dict) and isinstance(hook.get("command"), str) and launcher in hook["command"]


def _intact(hook, line):
    """True for the hook exactly as the gate wrote it. A line with something put before it ("true || ..."), a hook
    that runs in the background or under a condition, or one cut off after a second, no longer guards anything."""
    if not isinstance(hook, dict) or set(hook) - {"type", "command", "timeout"}:
        return False
    timeout = hook.get("timeout", TIMEOUT)
    return hook.get("type") == "command" and hook.get("command") == line \
        and isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout >= MIN_TIMEOUT


def _calls(entry, launcher, every_tool, line=None):
    if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
        return False
    if every_tool and entry.get("matcher") not in (None, "", "*"):
        return False
    if line is None:
        return any(_mine(hook, launcher) for hook in entry["hooks"])
    return not set(entry) - {"matcher", "hooks"} and any(_intact(hook, line) for hook in entry["hooks"])


def count(text, launcher, exact=None):
    """How many of the two events still run the gate in this settings text (0 to 2); -1 when it is not valid JSON.
    exact: the lines the gate wrote (see lines()). With them a hook counts only when it is exactly that line;
    without them, any hook that names the gate's program counts."""
    try:
        data = json.loads(text)
    except ValueError:
        return -1
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict) or data.get("disableAllHooks") is True:
        return 0
    found = 0
    for event in EVENTS:
        rows = hooks.get(event) if isinstance(hooks.get(event), list) else []
        line = exact.get(event, "") if isinstance(exact, dict) else None
        found += any(_calls(entry, launcher, event == "PreToolUse", line) for entry in rows)
    return found


def registered(path, launcher, exact=None):
    try:
        with open(path, encoding="utf-8") as f:
            return count(f.read(), launcher, exact) == len(EVENTS)
    except (OSError, ValueError):
        return False


def load(path):
    """(settings, the file's text) for a settings file; ({}, None) when there is none.
    ValueError when the file is there and is not a JSON object: it is then left alone."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        return {}, None
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise ValueError("not a settings object")
    return data, text


def _save(path, data, original):
    """Write the settings, after keeping a copy of the file as it was. Returns the copy's path (None for a new file).
    A settings file that is a link (to a dotfiles folder, say) stays a link: the file it points to is the one written."""
    backup = None
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    if original is not None:
        backup = "%s.approval-gate-backup-%s" % (path, time.strftime("%Y%m%d-%H%M%S"))
        with open(backup, "w", encoding="utf-8") as f:
            f.write(original)
        os.chmod(backup, 0o600)
    real = os.path.realpath(path)
    tmp = real + ".approval-gate-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    if original is not None:
        os.chmod(tmp, os.stat(real).st_mode & 0o777)
    os.replace(tmp, real)
    return backup


def _without(rows, launcher):
    kept = []
    for entry in rows:
        if isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
            others = [hook for hook in entry["hooks"] if not _mine(hook, launcher)]
            if len(others) != len(entry["hooks"]):
                if not others:
                    continue
                entry = dict(entry, hooks=others)
        kept.append(entry)
    return kept


def register(path, python, launcher, home, pin):
    """Add the gate's hooks to a settings file (replacing an older copy of them). Everything else stays as it is."""
    data, original = load(path)
    hooks = data.setdefault("hooks", {})
    for event in EVENTS:
        rows = _without(hooks[event], launcher) if isinstance(hooks.get(event), list) else []
        line = command(python, launcher, home, pin, closed=event == "PreToolUse")
        entry = {"hooks": [{"type": "command", "command": line, "timeout": TIMEOUT}]}
        if event == "PreToolUse":
            entry = dict({"matcher": "*"}, **entry)
        hooks[event] = rows + [entry]
    return _save(path, data, original)


def unregister(path, launcher):
    """Take the gate's hooks out of a settings file. Returns the backup's path, or None when there was nothing to take out."""
    data, original = load(path)
    hooks = data.get("hooks", {})
    changed = False
    for event in list(hooks):
        if not isinstance(hooks[event], list):
            continue
        kept = _without(hooks[event], launcher)
        if kept != hooks[event]:
            changed = True
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
    if not changed:
        return None
    if not hooks:
        del data["hooks"]
    return _save(path, data, original)
