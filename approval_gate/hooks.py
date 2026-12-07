"""The two guards Claude Code runs: one reads what the owner types, one stands before every tool call."""
import hmac
import json
import os
import re
import sys
import time

from . import approve, rules, settings
from .store import Store
from .text import DEFAULT_WORD, t

STRICT = {"modes": dict.fromkeys(rules.CATEGORIES, "lock")}   # what applies when the config cannot be trusted
MARKS = dict.fromkeys(map(ord, "‎‏‪‫‬‭‮⁦⁧⁨⁩"))
WARN_EVERY = 300


def candidates(prompt, words):
    """Every "<word> <code> [x5]" in a prompt, from at most three places: [(code, count, strict)].
    strict means the prompt is that and nothing else. A code typed with the number stuck to it ("...x5" for
    "... x5") is offered both ways: the owner's key tells which one was meant."""
    text = prompt.translate(MARKS).strip()
    places = []
    for word in words:
        # Each run of spaces is matched one way only, so a prompt with a very long run of them is still read once.
        pattern = (r"(?<!\w)" + re.escape(word) + r"(?:\s+|\s*[:=]\s+)(" + approve.CODE_SHAPE + r")(?![A-Za-z0-9])"
                   r"(?:\s*(?:,\s*)?(?:[xX×]\s?(\d{1,3})|(\d{1,3})\s?[xX×])(?![A-Za-z0-9]))?")
        for match in re.finditer(pattern, text, re.I):
            if len(places) == 3:
                break
            code, number = match.group(1), match.group(2) or match.group(3)
            ways = [(code, int(number or 1))]
            stuck = None if number else re.fullmatch(r"([A-Za-z0-9]+?)[xX](\d{1,3})", code)
            if stuck:
                ways.append((stuck.group(1), int(stuck.group(2))))
            ways = [way for way in ways if not approve.code_problem(way[0])]
            if ways:
                strict = not text[:match.start()].strip() and not text[match.end():].strip(" \t\r\n.!,;")
                places.append([(code, count, strict) for code, count in ways])
    return [way for place in places for way in place]


RUN = r"[^\W_]{8,64}"   # letters and digits of any alphabet, as many as a code may have
COUNT = r"(?:\s*(?:,\s*)?(?:[xX×]\s?\d{1,3}|\d{1,3}\s?[xX×]))?"


def _mixed(run):
    return any(ch.isdigit() for ch in run) and any(ch.isalpha() for ch in run)


def slips(prompt, words):
    """An approval gone wrong, which must not go on to the model any more than a right one:
    ("near", run): the word, then a run of letters and digits where the code belongs that candidates() does not
    read as a code: typed with another keyboard layout, or stuck to the word.
    ("lone", run): such a run and nothing else. It may be the code, typed without the word.
    None for any other prompt. Only a prompt that is this and nothing else counts, and only a run with a letter
    and a digit in it, as every code has: an ordinary sentence, a link or a file name goes through."""
    text = prompt.translate(MARKS).strip().rstrip(" \t\r\n.!,;")
    for word in words:
        # As in candidates(): each run of spaces is matched one way only.
        match = re.fullmatch(re.escape(word) + r"(?:\s+|\s*[:=]\s*|)(" + RUN + ")" + COUNT, text, re.I)
        if match and _mixed(match.group(1)):
            return "near", match.group(1)
    if re.fullmatch(RUN, text) and _mixed(text):
        return "lone", text
    return None


def _spellings(run):
    """A run the ways a log file may hold it: as typed, or with its letters written as \\uXXXX."""
    return list(dict.fromkeys([run, json.dumps(run)[1:-1]]))


def _words(config):
    word = config.get("word") if isinstance(config, dict) else None
    return [word] if isinstance(word, str) and word.strip() else [DEFAULT_WORD]


def command_line(store):
    return 'python3 "%s"' % store.launcher


def clock(stamp):
    return time.strftime("%H:%M", time.localtime(stamp))


def hook_lines(store, config):
    """The two hook lines as the gate wrote them, or None when the config does not say which Python runs them."""
    python = config.get("python") if isinstance(config, dict) else None
    try:
        return settings.lines(python, store.launcher, store.home, approve.fingerprint(config["key"])) \
            if isinstance(python, str) else None
    except (KeyError, TypeError, ValueError):
        return None


def trusted(config, pin):
    """True when the config is what the owner sealed with the code, and its key is the one Claude Code
    was started with (pin; None when the hook line carries no fingerprint)."""
    if not isinstance(config, dict) or not isinstance(config.get("key"), dict) or not approve.config_ok(config):
        return False
    return pin is None or hmac.compare_digest(str(pin), approve.fingerprint(config["key"]))


def granted_text(record, in_chat=True):
    """What the owner reads after a right code. in_chat: the code was typed as a chat message, which was then held
    back. Claude Code shows a held-back message as blocked by a hook, so the text says that this is no error."""
    bind = record["bind"]
    if bind["kind"] == "exact":
        first = t("ok_exact" if record["uses"] == 1 else "ok_exact_many", n=record["uses"], what=bind["what"])
    elif bind["kind"] == "tool":
        first = t("ok_tool", n=record["uses"], what=bind["what"])
    else:
        first = t("ok_any_one" if record["uses"] == 1 else "ok_any", n=record["uses"])
    lines = [first, t("ok_until", time=clock(record["expires"])), t("ok_next_any" if bind["kind"] == "any" else "ok_next")]
    if in_chat:
        lines[1:1] = [t("ok_unseen")]
        lines.append(t("ok_screen"))
    return "\n".join(lines)


def _covered(record, left):
    bind = record["bind"]
    if bind["kind"] == "exact":
        return t("what_exact", what=bind["what"])
    if bind["kind"] == "tool":
        return t("what_tool", n=left, what=bind["what"])
    return t("what_any", n=left)


def _covered_all(live):
    """What all the approvals in force cover, the open ones ("the next N actions") added up."""
    parts = [_covered(record, left) for record, left in live if record["bind"]["kind"] != "any"]
    spare = sum(left for record, left in live if record["bind"]["kind"] == "any")
    return "; ".join(parts + ([t("what_any", n=spare)] if spare else []))


def decide(store, config, session, tries, now):
    """Check typed codes against the owner's key. tries: [(code, count)].
    ("ok", the approval, the code that was right) | ("wrong", how many wrong codes are counted, None) |
    ("shut", until when, None)."""
    with store.locked():
        state = approve.prune(store.state(), now)
        until = approve.locked_until(state, now)
        if until:
            return "shut", until, None
        for code, count in tries:
            seed = approve.check(code, config["key"])
            if seed:
                record = approve.grant(state, seed, session, max(1, min(count, approve.MAX_USES)), approve.TTL_SECONDS, now)
                store.save_state(state)
                store.log("approved", session=session, kind=record["bind"]["kind"], uses=record["uses"],
                          what=record["bind"]["what"])
                return "ok", record, code
        wrong = approve.fail(state, now)
        store.save_state(state)
        until = approve.locked_until(state, now)
    store.log("locked_out" if until else "wrong_code", session=session)
    return ("shut", until, None) if until else ("wrong", wrong, None)


def _block(text):
    return {"decision": "block", "reason": text}


def _deny(text):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": text}}


def _logs(data):
    """The files Claude Code may write a typed prompt into."""
    paths = []
    transcript = data.get("transcript_path")
    if isinstance(transcript, str) and transcript:
        paths.append(transcript)
        paths.append(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(transcript))), "history.jsonl"))
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    paths.append(os.path.join(base, "history.jsonl"))
    return list(dict.fromkeys(paths))


def _prompt(data, store, pin, config, found):
    """(the answer to Claude Code, the typed code that turned out to be the owner's)."""
    now = time.time()
    session = str(data.get("session_id") or "")
    safe = trusted(config, pin)
    if not found:
        live = []
        with store.locked():
            state = approve.prune(store.state(), now)
            if state["pending"].pop(session, None):   # the owner moved on: an approval no longer means those calls
                store.save_state(state)
            if safe:
                live = approve.active(state, config["key"], session, now)
        if not live:
            return None, None
        first = min(record["expires"] for record, _ in live)   # the model is told of every approval, not only the last
        text = t("context" if len(live) == 1 else "context_many", n=len(live), what=_covered_all(live), time=clock(first))
        return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": text}}, None
    if not safe:
        store.log("tampered", session=session, where="prompt")
        return _block(t("prompt_tampered", cmd=command_line(store))), None
    verdict, value, right = decide(store, config, session, [(code, count) for code, count, _ in found], now)
    if verdict == "ok":
        return _block(granted_text(value)), right
    if verdict == "shut":
        return _block(t("lockedout", time=clock(value))), None
    if any(strict for _, _, strict in found):
        return _block(t("wrong", n=value, max=approve.MAX_FAILS)), None
    return None, None   # the word inside an ordinary sentence, followed by something that is not the code


def on_prompt(data, store, pin):
    """An approval is taken out of the conversation before the model sees it; anything else goes through."""
    prompt = data.get("prompt") if isinstance(data.get("prompt"), str) else ""
    config = store.config()
    words = _words(config)
    if not approve.config_ok(config):   # the word itself may have been changed: look for the usual ones too
        words = list(dict.fromkeys(words + [DEFAULT_WORD]))
    found = candidates(prompt, words)
    slip = None if found else slips(prompt, words)
    right = None
    try:
        if slip:
            # Held back and explained. It is no guess at the code, so it is not counted as a wrong one, and what
            # was stopped keeps waiting for the approval.
            store.log("slip", session=str(data.get("session_id") or ""), kind=slip[0])
            out = _block(t("slip_" + slip[0], word=words[0]))
        else:
            out, right = _prompt(data, store, pin, config, found)
    except Exception as error:
        store.log("error", where="prompt", error=type(error).__name__)
        out = _block(t("failed")) if found or slip else None   # a typed code never goes on to the model
    if out and out.get("decision") == "block":
        from . import scrub
        # The owner's code is masked wherever it stands. A code that was wrong may be an ordinary word of the
        # conversation, so it is masked only where it follows the approval word, and a run that was typed on its
        # own only where it is the whole message.
        run = _spellings(slip[1]) if slip else []
        near = run if slip and slip[0] == "near" else []
        scrub.start(store.launcher, [code for code, _, _ in found] + near, _logs(data), words=words,
                    sure=[right] if right else [], whole=run if slip and slip[0] == "lone" else [])
    return out


def _tripwire(store, config, exact, now):
    """Tell the owner, at most once in five minutes, that a settings file no longer runs the gate."""
    gone = [path for path in config.get("settings", []) if not settings.registered(path, store.launcher, exact)]
    if not gone:
        return None
    with store.locked():
        state = approve.prune(store.state(), now)
        warned = state.get("warned")
        if isinstance(warned, (int, float)) and 0 <= now - warned < WARN_EVERY:
            return None
        state["warned"] = now
        store.save_state(state)
    store.log("tamper", path=gone[0])
    return {"systemMessage": t("tamper", path=gone[0], cmd=command_line(store))}


def _tool(name, tool_input, data, store, pin):
    now = time.time()
    session = str(data.get("session_id") or "")
    config = store.config()
    safe = trusted(config, pin)
    exact = hook_lines(store, config) if safe else None   # a config that cannot be trusted does not say what the lines are
    if rules.touches_gate(name, tool_input, store.home, store.launcher) \
            or rules.strips_hooks(name, tool_input, data.get("cwd"), store.launcher, exact):
        store.log("self", session=session, tool=name)
        return _deny(t("deny_self"))
    if rules.rewrites_settings(tool_input, config.get("settings") if safe else None):
        store.log("self", session=session, tool=name)
        return _deny(t("deny_settings"))
    if not safe:
        if rules.classify(name, tool_input, STRICT)[0] == "pass":
            return None
        store.log("tampered", session=session, tool=name)
        return _deny(t("deny_tampered", cmd=command_line(store)))
    mode, category, label = rules.classify(name, tool_input, config)
    if mode == "pass":
        return _tripwire(store, config, exact, now)
    label = label or t("cat_" + category)
    what = approve.summary(name, tool_input)
    if mode == "lock":
        store.log("locked", session=session, tool=name, what=what, category=category)
        return _deny(t("deny_locked", label=label))
    with store.locked():
        state = approve.prune(store.state(), now)
        passed, record = approve.consume(state, config["key"], session, name, tool_input, now)
        if not passed:
            approve.note_pending(state, session, name, tool_input, now)
        store.save_state(state)
    store.log("used" if passed else "blocked", session=session, tool=name, what=what, category=category)
    if passed:
        return None   # no opinion: Claude Code's own permission rules still apply
    if record and approve.named(record, name, tool_input):
        return _deny(t("deny_again", word=config["word"]))
    if record:
        return _deny(t("deny_mismatch", approved=_covered(record, record["uses"]), word=config["word"]))
    return _deny(t("deny_need", label=label, word=config["word"]))


def on_tool(data, store, pin):
    """Stop a call that needs the owner's approval and has none. A guard that fails stops it too."""
    name = data.get("tool_name") if isinstance(data.get("tool_name"), str) else ""
    tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    try:
        return _tool(name, tool_input, data, store, pin)
    except Exception as error:
        store.log("error", where="tool", tool=name, error=type(error).__name__)
        try:
            risky = rules.touches_gate(name, tool_input, store.home, store.launcher) \
                or rules.rewrites_settings(tool_input) or rules.classify(name, tool_input, STRICT)[0] != "pass"
        except Exception:
            risky = True
        return _deny(t("deny_error")) if risky else None


def main(raw, argv):
    """Run one hook. raw is what Claude Code sent on stdin; argv is what follows "hook" on the command line."""
    home = pin = None
    for flag, value in zip(argv, argv[1:]):
        if flag == "--home":
            home = value
        elif flag == "--key":
            pin = value
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the hook input is not an object")
    store = Store(home)
    event = data.get("hook_event_name")
    out = None
    if event == "UserPromptSubmit":
        out = on_prompt(data, store, pin)
    elif event == "PreToolUse":
        out = on_tool(data, store, pin)
    if out:
        sys.stdout.write(json.dumps(out))   # plain ASCII: safe whatever the terminal's encoding is
    return 0
