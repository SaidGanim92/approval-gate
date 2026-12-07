"""What needs approval: built-in categories the owner switches on or off, plus the owner's own rules.

The patterns are heuristics over tool names, shell commands and click summaries. They catch the
common routes, not every route: a script that calls a paid service from the inside is invisible here.
"""
import json
import os
import re

from . import settings

CATEGORIES = ("spend", "buy", "api", "publish", "delete")
MODES = ("off", "approve", "lock")
DEFAULT_MODES = {"spend": "approve", "buy": "lock", "api": "approve", "publish": "off", "delete": "off"}

_A, _Z = r"(?:^|[_\-.])", r"(?:[_\-.]|$)"

# A tool whose name starts by looking something up is not gated by the name patterns below. Only the first
# verb counts: get_generation_status is a lookup, generate_and_wait is not.
READ_ONLY = re.compile(
    _A + r"(?:get|list|show|search|read|describe|explore|inspect|check(?![_\-]?out)|status|balance|usage|estimate|"
    r"quote|prices?|wait|display|find|view|lookup|retrieve|download|listen|preview|logs?|history|help|guide|me)" + _Z, re.I)

# MCP servers of services that sell generation: every tool of theirs that is not read-only needs approval,
# so a tool nobody has classified yet is stopped instead of let through.
PAID_SERVERS = re.compile(
    r"higgsfield|eleven[_\-]?labs|suno|heygen|runway|replicate|stability|midjourney|leonardo|ideogram|recraft|"
    r"minimax|synthesia|playht|murf|openai|(?:^|[_\-])(?:fal|luma|pika|veo|sora|udio|kling)(?:$|[_\-])", re.I)

TOOL = {
    "spend": re.compile(
        _A + r"(?:re)?(?:generate|generation|synthesi[sz]e|render|upscale|outpaint|inpaint|reframe|dub|dubbing|clone|"
        r"train|transcribe|tts)" + _Z
        + r"|(?:text|speech|image|video|audio)[_\-]to[_\-](?:speech|text|image|video|music|audio)"
        + r"|" + _A + r"create[_\-](?:video|image|audio|speech|voice|music|song|avatar|sound)s?" + _Z
        + r"|" + _A + r"(?:audio|sounds|speech|image|video)[_\-](?:[a-z]+[_\-])?create$"
        + r"|" + _A + r"(?:audio[_\-]edit|design[_\-]voice|voice[_\-]change|run[_\-]flow|outbound[_\-]call|batch[_\-]call|"
        r"execute[_\-]preset|apps[_\-]invoke|canvas[_\-]run|separate[_\-]stems|motion[_\-]control|remove[_\-]background)" + _Z,
        re.I),
    "buy": re.compile(
        _A + r"(?:purchase|check[_\-]?out|buy|pay|payment|payout|charge|refund|withdraw|deposit|subscribe|subscription|"
        r"upgrade|renew|renewal|top[_\-]?up|recharge|add[_\-]credits|billing|rent|rental|trade|sell)s?" + _Z
        + r"|(?:place|create|submit|confirm)[_\-]orders?" + _Z
        + r"|(?:funds|money|wire|bank)[_\-]transfer|transfer[_\-](?:funds|money)|create[_\-]transfer|send[_\-]money", re.I),
    "publish": re.compile(
        _A + r"(?:publish|post|tweet|schedule|upload|deploy|send|reply|forward|broadcast|share|invite|submit)s?" + _Z, re.I),
    "delete": re.compile(
        _A + r"(?:delete|remove(?![_\-]background)|trash|destroy|purge|erase|wipe|unpublish)s?" + _Z
        + r"|" + _A + r"drop[_\-](?:table|database|collection)s?" + _Z, re.I),
}

# git, then up to eight of its own options ("-C dir", "-c name=value", "--no-pager"), then the subcommand
_GIT = r"(?<![\w\-])git(?:\s+-[cC]\s+\S+|\s+--[\w\-]+(?:=\S+)?){0,8}\s+"

BASH = {
    "buy": re.compile(
        r"api\.stripe\.com|api(?:-m)?\.(?:sandbox\.)?paypal\.com|connect\.squareup\.com|api\.wise\.com|"
        r"api\.coinbase\.com|api\.binance\.com|\bstripe\s+(?:charges|payment_intents|payouts|refunds|subscriptions|invoices)\b",
        re.I),
    "api": re.compile(
        r"api\.openai\.com|api\.anthropic\.com|api\.elevenlabs\.io|api\.replicate\.com|\bfal\.run|api\.fal\.ai|"
        r"api\.stability\.ai|api\.runwayml\.com|api\.lumalabs\.ai|api\.heygen\.com|api\.d-id\.com|api\.minimax|"
        r"api\.together\.xyz|api\.groq\.com|api\.mistral\.ai|api\.cohere\.(?:ai|com)|openrouter\.ai/api|"
        r"generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|api\.deepgram\.com|api\.assemblyai\.com|"
        r"api\.x\.ai|api\.perplexity\.ai|api\.deepseek\.com|platform\.higgsfield\.ai|api\.suno|"
        r"\bopenai\s+api\b|\breplicate\s+run\b|\bbedrock-runtime\b", re.I),
    "publish": re.compile(
        _GIT + r"push\b|\bgh\s+(?:pr|issue|release|gist|repo)\s+(?:create|comment|merge|edit)\b|\bnpm\s+publish\b|"
        r"\btwine\s+upload\b", re.I),
    "delete": re.compile(
        # rm, then up to eight words of the same command, then a flag that makes it recursive or forced
        r"(?<![\w\-])rm(?:\s+[^\s|;&]+){0,8}?\s+(?:-[a-zA-Z]*[rRf][a-zA-Z]*|--recursive|--force)(?![\w\-])|"
        + _GIT + r"(?:reset\s+--hard|clean\s+-[a-zA-Z]*f|branch\s+-D)\b|"
        r"\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bdiskutil\s+erase|\bmkfs\b|\bshred\b", re.I),
}

# One word, and later in the same part of the command another one. Each part is searched in two steps, so a very
# long command is read once. A single pattern for this ("word, anything, word") is read again from every place the
# first word stands, and a long enough command would keep the guard busy past Claude Code's time limit.
BASH_THEN = {
    "publish": [(re.compile(r"\b(?:vercel|netlify|firebase|wrangler|flyctl)\b", re.I), re.compile(r"deploy|publish|--prod", re.I))],
    "delete": [(re.compile(_GIT + r"push\b", re.I), re.compile(r"--force|\s-f\b", re.I)),
               (re.compile(r"\bfind\b", re.I), re.compile(r"\s-delete\b", re.I))],
}
PARTS = re.compile(r"[|;&]")

_HE = r"\b[והבלמכש]{0,2}"
CLICK = {
    "buy": re.compile(
        r"\b(?:buy|buys|purchase|purchases|pay|pays|checkout|check out|subscribe|subscribes|upgrade|upgrades|top[ -]?up|"
        r"add funds|place[sd]? (?:the |an |my )?order|confirm[s]? (?:the )?(?:payment|order|purchase))\b|"
        + _HE + r"(?:קנייה|קניה|רכישה|תשלום|שדרוג|מנוי|טעינה)\b|\b(?:קנה|לקנות|לרכוש|לשלם|לשדרג|להטעין)\b", re.I),
    "publish": re.compile(
        r"\b(?:publish|post|send|share|submit|tweet|upload|schedule)(?:es|s|ed|ing)?\b|"
        + _HE + r"(?:פרסום|שליחה|שיתוף|העלאה|תזמון)\b|\b(?:פרסם|מפרסם|לפרסם|שלח|שולח|לשלוח|שתף|משתף|לשתף|העלה|מעלה|להעלות|תזמן|מתזמן|לתזמן)\b",
        re.I),
    "delete": re.compile(
        r"\b(?:delete|remove|erase|discard|trash)(?:s|es|d|ing)?\b|" + _HE + r"(?:מחיקה|הסרה)\b|\b(?:מחק|מוחק|למחוק|הסר|מסיר|להסיר)\b",
        re.I),
}


SETTINGS_FILE = re.compile(r"(?:^|/)\.claude/settings[^/]*\.json$|(?:^|/)managed-settings\.json$", re.I)
NAME = re.compile(r"[\w.\-]+")
HOOKS_OFF = re.compile(r'"disableAllHooks"\s*:\s*true')
# What in a shell command can change a file: a program that edits, moves or removes, a git command that puts
# another version of a file in place, or output sent to a file.
WRITER = re.compile(
    r"(?:^|[\s;|&(`])(?:sed|perl|ruby|python[\d.]*|node|deno|bun|tee|mv|cp|rm|unlink|truncate|dd|install|ln|rsync|sponge|"
    r"patch|ed|ex|vi|vim|nvim|nano|emacs|set-content|add-content|out-file|remove-item|move-item|copy-item|clear-content)"
    r"(?=\s|$)|" + _GIT + r"(?:checkout|restore|stash|reset|apply|rm|mv|clean)\b"
    r"|(?<!>)>>?(?!>|\s*(?:&|/dev/null(?![\w./\-])))", re.I)


def split_tool(name):
    """(server, tool) for an MCP tool name, ("", name) for a built-in tool."""
    if name.startswith("mcp__"):
        parts = name.split("__", 2)
        return (parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
    return "", name


def _command(tool_input):
    """The shell command a tool is about to run (Bash, PowerShell, a terminal tool), when it carries one."""
    command = tool_input.get("command")
    return command if isinstance(command, str) else None


def _click(tool_input):
    """What a browser tool says it is about to do: the only words a click carries. A tool that runs several
    steps in one call says it once for each step, so the steps are read too."""
    said, todo = [], [tool_input]
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            said += [node[key] for key in ("action_summary", "element") if isinstance(node.get(key), str)]
            node = list(node.values())
        todo += [value for value in node if isinstance(value, (dict, list))]
    return " ".join(said) if said else None


def _snake(tool):
    """generateImage and TTSGenerate as generate_Image and TTS_Generate: the name patterns look for whole words."""
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", tool))


def _shell(command):
    """The built-in categories a shell command falls under."""
    found = {name for name, pattern in BASH.items() if pattern.search(command)}
    for part in PARTS.split(command):
        for name, pairs in BASH_THEN.items():
            if name not in found:
                for first, then in pairs:
                    hit = first.search(part)
                    if hit and then.search(part, hit.end()):
                        found.add(name)
                        break
    return [name for name in BASH if name in found]


def _lookup(tool):
    read = READ_ONLY.search(tool)
    if not read:
        return False
    acts = [found.start() for found in (pattern.search(tool) for pattern in TOOL.values()) if found]
    return not acts or read.start() <= min(acts)


def categories(tool_name, tool_input):
    """The built-in categories a call falls under, whatever their mode."""
    found = []
    command = _command(tool_input)
    if command is not None:
        found += _shell(command)
    if tool_name.startswith("mcp__"):
        server, tool = split_tool(tool_name)
        tool = _snake(tool)
        if not _lookup(tool):
            if PAID_SERVERS.search(server):
                found.append("spend")
            found += [name for name, pattern in TOOL.items() if pattern.search(tool)]
    click = _click(tool_input)
    if click is not None:
        found += [name for name, pattern in CLICK.items() if pattern.search(click)]
    return list(dict.fromkeys(found))


def _own_rules(tool_name, tool_input, rules):
    subjects = {"tool": tool_name, "bash": _command(tool_input), "click": _click(tool_input)}
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict) or rule.get("mode") not in ("free", "approve", "lock"):
            continue
        subject = subjects.get(rule.get("target"))
        if subject is None or not isinstance(rule.get("pattern"), str):
            continue
        try:
            if re.search(rule["pattern"], subject, re.I):
                yield rule
        except re.error:
            continue


def classify(tool_name, tool_input, config):
    """(mode, category, label): mode is pass, approve or lock; label is the owner's own text for an own rule."""
    config = config if isinstance(config, dict) else {}
    own = list(_own_rules(tool_name, tool_input, config.get("rules")))
    if any(rule["mode"] == "free" for rule in own):
        return "pass", "", ""
    hits = [(rule["mode"], "own", str(rule.get("label") or rule["pattern"])) for rule in own]
    modes = config.get("modes") if isinstance(config.get("modes"), dict) else {}
    for name in categories(tool_name, tool_input):
        mode = modes.get(name, DEFAULT_MODES[name])
        if mode in ("approve", "lock"):
            hits.append((mode, name, ""))
    for wanted in ("lock", "approve"):
        for hit in hits:
            if hit[0] == wanted:
                return hit
    return "pass", "", ""


def _needles(home):
    home = os.path.abspath(home)
    base = os.path.basename(home)
    return [name.casefold() for name in [home] + ([base] if len(base) >= 8 else [])]


def touches_gate(tool_name, tool_input, home, launcher):
    """True when a tool call reaches for the gate's own folder (asking for its status and log is allowed).
    Capital letters make no difference: on macOS and Windows ~/.APPROVAL-GATE is the same folder."""
    needles = _needles(home)
    command = _command(tool_input)
    if command is not None and any(needle in command.casefold() for needle in needles):
        allowed = r'^\s*"?[\w./\-]*python[\w.]*"?\s+"?' + re.escape(launcher) + r'"?\s+(?:status|version|log(?:\s+-n\s+\d{1,4})?)\s*$'
        if not re.match(allowed, command):
            return True
    for key, value in tool_input.items():
        if isinstance(value, str) and (key in ("file_path", "path", "notebook_path", "glob") or (key == "pattern" and tool_name == "Glob")):
            if any(needle in value.casefold() for needle in needles):
                return True
    return False


def _names_settings(low):
    """True when a lower-case text holds a file name such as settings.json or settings.local.json. The text is
    read name by name, so a very long one is read once."""
    for name in NAME.findall(low):
        at = name.find("settings")
        if at >= 0 and name.find(".json", at) >= 0:
            return True
    return False


def rewrites_settings(tool_input, paths=None):
    """True for a shell command that names one of Claude Code's settings files and can write. What such a command
    leaves in the file cannot be known beforehand, so it is refused. A command that only reads the file passes,
    and the Edit and Write tools are judged by what they would leave (strips_hooks). paths: the settings files
    the gate's hooks are in."""
    command = _command(tool_input)
    if command is None:
        return False
    low = command.casefold()
    named = "managed-settings.json" in low or any(isinstance(path, str) and path.casefold() in low for path in paths or []) \
        or ((".claude" in low or "claude_config_dir" in low) and _names_settings(low))
    return bool(named and WRITER.search(command))


def _hooks_off(text):
    """True when a settings text switches every hook off. The text is read as JSON, so the key is found however
    it is spelled ("disable\\u0041llHooks" is the same key); a text that is not valid JSON is searched as it is."""
    try:
        data = json.loads(text)
    except ValueError:
        return bool(HOOKS_OFF.search(text))
    return isinstance(data, dict) and data.get("disableAllHooks") is True


def strips_hooks(tool_name, tool_input, cwd, launcher, exact=None):
    """True when a Write or an Edit would switch the gate's hooks off: take them out of a settings file, change
    them so they no longer guard, break the file, or set disableAllHooks in one of Claude Code's settings files.
    exact: the hook lines as the gate wrote them (settings.lines); without them any line that names the gate's
    program counts as the gate's hook."""
    if tool_name not in ("Write", "Edit") or not isinstance(tool_input.get("file_path"), str):
        return False
    path = os.path.abspath(os.path.join(cwd if isinstance(cwd, str) else "", os.path.expanduser(tool_input["file_path"])))
    try:
        with open(path, encoding="utf-8") as f:
            current = f.read()
    except (OSError, ValueError):
        current = None
    if tool_name == "Write":
        after = tool_input.get("content") if isinstance(tool_input.get("content"), str) else ""
    else:
        old, new = tool_input.get("old_string"), tool_input.get("new_string")
        if current is None or not isinstance(old, str) or not isinstance(new, str) or not old:
            return False
        after = current.replace(old, new) if tool_input.get("replace_all") else current.replace(old, new, 1)
    if current is not None and settings.count(after, launcher, exact) < settings.count(current, launcher, exact):
        return True
    return bool(SETTINGS_FILE.search(path.replace(os.sep, "/")) and _hooks_off(after))
