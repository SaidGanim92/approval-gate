"""The owner's commands. Whatever changes the gate asks for the code first, and is meant for a terminal."""
import argparse
import getpass
import os
import re
import shutil
import subprocess
import sys
import time

from . import __version__, approve, hooks, rules, settings
from .store import DEFAULT_HOME, Store
from .text import DEFAULT_WORD, t

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the folder that holds gate.py


def default_home():
    """The home this copy of the gate belongs to: its own when it runs from <home>/app, else the usual one."""
    parent = os.path.dirname(SOURCE)
    if os.path.basename(SOURCE) == "app" and os.path.isfile(os.path.join(parent, "config.json")):
        return parent
    return DEFAULT_HOME


def stable_python():
    """The Python the hooks will run with: the python3 on the PATH, a name that survives upgrades, when it works;
    otherwise the one running now."""
    found = shutil.which("python3")
    if found:
        try:
            check = subprocess.run([found, "-c", "import sys; sys.exit(sys.version_info < (3, 9))"], timeout=20,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if check.returncode == 0:
                return os.path.abspath(found)
        except (OSError, subprocess.SubprocessError):
            pass
    return sys.executable


# ---- what the commands do, without the questions (the tests drive these) ----

def copy_app(store):
    """Put the gate's program in <home>/app, where the hooks run it from."""
    target = os.path.dirname(store.launcher)
    if os.path.abspath(SOURCE) == os.path.abspath(target):
        return
    os.makedirs(store.home, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(target, "approval_gate"), exist_ok=True)
    shutil.copyfile(os.path.join(SOURCE, "gate.py"), store.launcher)
    package = os.path.join(SOURCE, "approval_gate")
    for name in sorted(os.listdir(package)):
        if name.endswith(".py"):
            shutil.copyfile(os.path.join(package, name), os.path.join(target, "approval_gate", name))


def seal(store, config, seed):
    """Sign the owner's choices with the code and save them."""
    approve.sign_config(config, seed)
    store.save_config(config)


def apply(store, config, seed, python=None):
    """Write the program, the sealed config and the hooks. Returns the settings backup, when one was made.
    The config keeps which Python runs the hooks: with it the gate knows its two hook lines to the letter."""
    for path in config["settings"]:
        settings.load(path)   # a broken settings file stops everything before anything is written
    config["python"] = python or stable_python()
    copy_app(store)
    seal(store, config, seed)
    backup = None
    for path in config["settings"]:
        backup = settings.register(path, config["python"], store.launcher, store.home, approve.fingerprint(config["key"]))
    return backup


def setup(store, word, modes, code, settings_path=None, python=None):
    """A fresh install: a new key from the code, default-free rules, hooks in settings_path (None: no hooks)."""
    key = approve.new_key(code)
    config = {"v": 1, "word": word, "modes": dict(modes), "rules": [],
              "settings": [os.path.abspath(settings_path)] if settings_path else [], "key": key}
    store.save_state({})
    backup = apply(store, config, approve.check(code, key), python)
    store.log("installed")
    return backup


def change_code(store, config, code, python=None):
    """Replace the owner's key. Sessions that are already open keep the old fingerprint and stay locked."""
    config["key"] = approve.new_key(code)
    apply(store, config, approve.check(code, config["key"]), python)
    store.log("code_set")


def add_rule(store, config, seed, target, pattern, mode, label):
    re.compile(pattern)
    config["rules"].append({"target": target, "pattern": pattern, "mode": mode, "label": label or pattern})
    seal(store, config, seed)
    store.log("rules")


def remove_rule(store, config, seed, index):
    del config["rules"][index]
    seal(store, config, seed)
    store.log("rules")


def remove(store, config, seed, paths, purge=False):
    """Take the hooks out of the settings files. Returns [(path, backup)]."""
    done = [(path, settings.unregister(path, store.launcher)) for path in paths]
    if purge:
        shutil.rmtree(store.home, ignore_errors=True)
    else:
        if seed:
            config["settings"] = []
            seal(store, config, seed)
        store.log("uninstalled")
    return done


def revoke(store):
    """Cancel every approval that is still in force. Returns how many there were."""
    with store.locked():
        state = approve.prune(store.state(), time.time())
        count = len(approve.active(state, (store.config() or {}).get("key"), None, time.time()))
        state["approvals"], state["used"] = [], {}
        store.save_state(state)
    store.log("revoked", count=count)
    return count


def status_lines(store):
    config = store.config()
    if config is None:
        return [t("not_installed", home=store.home)]
    sealed = hooks.trusted(config, None)
    yes_no = lambda value: t("yes" if value else "no")
    lines = ["%s %s  (%s)" % (t("name"), __version__, store.home),
             t("status_seal", value=yes_no(sealed)),
             t("status_word", value=config.get("word", ""))]
    modes = config.get("modes") if isinstance(config.get("modes"), dict) else {}
    for name in rules.CATEGORIES:
        mode = modes.get(name, rules.DEFAULT_MODES[name])
        lines.append("  %s: %s" % (t("cat_" + name), t("mode_" + mode if mode in rules.MODES else "mode_off")))
    lines += rule_lines(config)
    for path in config.get("settings") if isinstance(config.get("settings"), list) else []:
        intact = settings.registered(path, store.launcher, hooks.hook_lines(store, config) if sealed else None)
        lines.append(t("status_hooks", settings=path, value=yes_no(intact)))
    now = time.time()
    with store.locked():
        state = approve.prune(store.state(), now)
    until = approve.locked_until(state, now)
    if until:
        lines.append(t("status_lock", time=hooks.clock(until)))
    lines.append(t("status_live", n=len(approve.active(state, config.get("key"), None, now))))
    lines.append(t("status_pending", n=sum(len(rows) for rows in state["pending"].values())))
    return lines


def rule_lines(config):
    own = config.get("rules") if isinstance(config.get("rules"), list) else []
    if not own:
        return [t("rules_none")]
    lines = [t("rules_title")]
    for number, rule in enumerate(own, 1):
        lines.append("  %d. [%s] %s /%s/  %s" % (number, t("mode_" + str(rule.get("mode"))), rule.get("target"),
                                                rule.get("pattern"), rule.get("label", "")))
    return lines


def log_lines(store, count):
    lines = []
    for row in store.log_rows(count):
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row.get("at", 0)))
        rest = "  ".join("%s=%s" % (k, v) for k, v in row.items() if k not in ("at", "event"))
        lines.append("%s  %s  %s" % (when, t("ev_" + str(row.get("event"))), rest))
    return lines or [t("log_empty")]


# ---- the questions ----

def _terminal():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit(t("tty"))


def _open(args, need_install=True):
    """(store, config, sealed) for a command."""
    store = Store(getattr(args, "home", None) or default_home())
    config = store.config()
    sealed = hooks.trusted(config, None)
    if need_install and not sealed:
        sys.exit(t("not_installed" if config is None else "unsealed", home=store.home, cmd=hooks.command_line(store)))
    return store, config, sealed


def _current_code(store, config):
    """Ask for the owner's code. Returns its seed, or ends the command. Wrong codes count toward the lockout."""
    code = getpass.getpass(t("ask_current"))
    now = time.time()
    with store.locked():
        state = approve.prune(store.state(), now)
        until = approve.locked_until(state, now)
        seed = None if until else approve.check(code, config["key"])
        if not seed and not until:
            approve.fail(state, now)
            store.save_state(state)
    if until:
        sys.exit(t("status_lock", time=hooks.clock(until)))
    if not seed:
        store.log("wrong_code", where="terminal")
        sys.exit(t("code_wrong"))
    return seed


def _new_code():
    while True:
        code = getpass.getpass(t("ask_code"))
        problem = approve.code_problem(code)
        if problem:
            print(t(problem))
        elif getpass.getpass(t("ask_again")) != code:
            print(t("code_differs"))
        else:
            if len(code) < 12:
                print(t("code_weak"))
            return code


def cmd_install(args):
    store = Store(getattr(args, "home", None) or default_home())
    config = store.config()
    sealed = hooks.trusted(config, None)
    _terminal()
    print(t("install_title"))
    print(t("install_intro"))
    seed = _current_code(store, config) if sealed else None

    print(t("modes_help"))
    current = config["modes"] if sealed else rules.DEFAULT_MODES
    modes = {}
    for name in rules.CATEGORIES:
        default = rules.MODES.index(current.get(name, rules.DEFAULT_MODES[name]))
        answer = None
        while answer not in ("", "0", "1", "2"):
            if answer is not None:   # these lines are visible, and a code typed into one is a code to throw away
                print(t("modes_bad"))
            answer = input("  %s [%d]: " % (t("cat_" + name), default)).strip()
        modes[name] = rules.MODES[int(answer or default)]

    default_word = config["word"] if sealed else DEFAULT_WORD
    while True:
        word = input(t("ask_word", default=default_word)).strip() or default_word
        if 2 <= len(word) <= 20 and not any(ch.isspace() for ch in word):
            break
        print(t("word_bad"))

    if args.no_hooks:
        paths = []
    else:
        paths = [os.path.abspath(os.path.expanduser(args.settings))] if args.settings else \
            (config["settings"] if sealed and config["settings"] else [settings.default_path()])
    try:
        settings.command(stable_python(), store.launcher, store.home, "")
    except ValueError:
        sys.exit(t("path_bad", path=store.home))
    try:
        for path in paths:
            settings.load(path)
    except ValueError:
        sys.exit(t("settings_bad", path=path))

    if sealed and input(t("ask_change_code")).strip().lower() not in ("y", "yes"):
        key = config["key"]
    else:
        code = _new_code()
        key = approve.new_key(code)
        seed = approve.check(code, key)
        print(t("code_saved"))
    before = config["settings"] if sealed else []
    new = {"v": 1, "word": word, "modes": modes, "rules": config["rules"] if sealed else [],
           "settings": paths, "key": key}
    if not sealed:
        store.save_state({})
    backup = apply(store, new, seed)
    for path in before:
        if path not in paths:
            settings.unregister(path, store.launcher)
    store.log("installed")
    if paths:
        print(t("installed", home=store.home, settings=paths[0], backup=backup or "-", word=word))
    else:
        print(t("installed_nohooks", home=store.home))
    return 0


def cmd_uninstall(args):
    store, config, sealed = _open(args, need_install=False)
    if config is None and not os.path.isdir(store.home):
        sys.exit(t("not_installed", home=store.home))
    _terminal()
    seed = _current_code(store, config) if sealed else None
    paths = list(config["settings"]) if sealed else []
    if args.settings:
        paths.append(os.path.abspath(os.path.expanduser(args.settings)))
    for path, backup in remove(store, config, seed, paths or [settings.default_path()], args.purge):
        print(t("uninstalled", settings=path, backup=backup or "-"))
    if args.purge:
        print(t("purged", home=store.home))
    print(t("restart"))
    return 0


def cmd_set_code(args):
    store, config, _ = _open(args)
    _terminal()
    _current_code(store, config)
    change_code(store, config, _new_code())
    print(t("code_saved"))
    print(t("restart"))
    return 0


def cmd_rule(args):
    store, config, _ = _open(args)
    if args.action == "list":
        print("\n".join(rule_lines(config)))
        return 0
    _terminal()
    if args.action == "add":
        try:
            re.compile(args.pattern)
        except re.error as error:
            sys.exit(t("rule_bad", error=error))
        add_rule(store, config, _current_code(store, config), args.target, args.pattern, args.mode, args.label)
        print(t("rule_added"))
    else:
        if not 1 <= args.number <= len(config["rules"]):
            sys.exit(t("rule_missing"))
        remove_rule(store, config, _current_code(store, config), args.number - 1)
        print(t("rule_removed"))
    return 0


def cmd_approve(args):
    store, config, _ = _open(args)
    _terminal()
    now = time.time()
    with store.locked():
        pending = approve.prune(store.state(), now)["pending"]
    sessions = sorted(pending)
    if not sessions:
        sys.exit(t("nothing_pending"))
    for number, session in enumerate(sessions, 1):
        print("%d. %s  %s" % (number, session[:8], " | ".join(row["what"] for row in pending[session])))
    pick = "1" if len(sessions) == 1 else input(t("pick_pending")).strip()
    if not pick.isdigit() or not 1 <= int(pick) <= len(sessions):
        sys.exit(t("rule_missing"))
    code = getpass.getpass(t("ask_current"))
    verdict, value, _ = hooks.decide(store, config, sessions[int(pick) - 1], [(code, args.n)], time.time())
    if verdict == "ok":
        print(hooks.granted_text(value, in_chat=False))
        return 0
    print(t("lockedout", time=hooks.clock(value)) if verdict == "shut" else t("wrong", n=value, max=approve.MAX_FAILS))
    return 1


def cmd_revoke(args):
    store, _, _ = _open(args)
    count = revoke(store)
    print(t("revoked", n=count) if count else t("revoked_none"))
    return 0


def cmd_status(args):
    store, config, _ = _open(args, need_install=False)
    print("\n".join(status_lines(store)))
    return 0 if config else 1


def cmd_log(args):
    store, _, _ = _open(args, need_install=False)
    print("\n".join(log_lines(store, args.n)))
    return 0


def cmd_version(args):
    print(__version__)
    return 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="gate.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Approval Gate: a word and a code before an AI agent may spend, buy, publish or delete.",
        epilog="To approve a stopped action, type in the Claude Code chat, as a message of its own:\n"
               "your approval word, a space, and your code. Add x5 to approve five actions.\n\n"
               "examples:\n"
               "  python3 gate.py install     asks what to gate, your word and your code\n"
               "  python3 gate.py status      what is gated, and whether the hooks are in place\n"
               "  python3 gate.py rule add --target bash --pattern 'npm run voice' --mode approve\n"
               "  python3 gate.py approve     approve from the terminal, with hidden typing\n\n"
               "Each command has its own help: python3 gate.py rule add --help")
    home = argparse.ArgumentParser(add_help=False)
    home.add_argument("--home", default=argparse.SUPPRESS, help="the gate's folder (default: ~/.approval-gate)")
    sub = parser.add_subparsers(dest="command")

    one = sub.add_parser("install", parents=[home], help="set the gate up, or change what it gates")
    one.add_argument("--settings", help="Claude Code settings file to put the hooks in (default: ~/.claude/settings.json)")
    one.add_argument("--no-hooks", action="store_true", help="do not touch any settings file")
    one.set_defaults(run=cmd_install)

    one = sub.add_parser("uninstall", parents=[home], help="take the hooks out of the settings")
    one.add_argument("--settings", help="one more settings file to clean")
    one.add_argument("--purge", action="store_true", help="also delete the gate's folder")
    one.set_defaults(run=cmd_uninstall)

    sub.add_parser("set-code", parents=[home], help="change your code").set_defaults(run=cmd_set_code)

    one = sub.add_parser("rule", parents=[home], help="your own rules")
    actions = one.add_subparsers(dest="action")
    actions.add_parser("list", parents=[home], help="show your rules")
    add = actions.add_parser("add", parents=[home], help="add a rule: --target, --pattern and --mode")
    add.add_argument("--target", choices=("tool", "bash", "click"), required=True,
                     help="tool: a tool's full name; bash: a shell command; click: what a browser click says it does")
    add.add_argument("--pattern", required=True, help="a regular expression (case is ignored)")
    add.add_argument("--mode", choices=("approve", "lock", "free"), required=True,
                     help="approve: word + code; lock: never from the chat; free: never stopped")
    add.add_argument("--label", default="", help="what to call it in messages")
    drop = actions.add_parser("remove", parents=[home], help="remove a rule by its number in the list")
    drop.add_argument("number", type=int)
    one.set_defaults(run=cmd_rule, action="list")

    one = sub.add_parser("approve", parents=[home], help="approve a stopped action from the terminal (leaves no copy of the code)")
    one.add_argument("-n", type=int, default=1, help="how many actions")
    one.set_defaults(run=cmd_approve)

    sub.add_parser("revoke", parents=[home], help="cancel approvals that are still in force").set_defaults(run=cmd_revoke)
    sub.add_parser("status", parents=[home], help="what is gated, and whether the hooks are in place").set_defaults(run=cmd_status)
    one = sub.add_parser("log", parents=[home], help="what the gate stopped and let through")
    one.add_argument("-n", type=int, default=30, help="how many lines (default: 30)")
    one.set_defaults(run=cmd_log)
    sub.add_parser("version", help="print the version").set_defaults(run=cmd_version)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 1
    return args.run(args) or 0
