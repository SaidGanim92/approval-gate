"""Run from the folder that holds gate.py:   python3 -m unittest discover -s tests -v"""
import argparse
import contextlib
import io
import json
import os
import re
import string
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from approval_gate import approve, cli, ed25519, hooks, rules, scrub, settings, text  # noqa: E402
from approval_gate.store import Store  # noqa: E402

approve._iterations = lambda: 1000   # the real stretch takes a third of a second per code; tests do not need it

CODE = "tuna7Kite"   # a made-up test code
WORD = "approve"
GEN = "mcp__imagetool__generate_image"
NOW = 1_800_000_000


def reason(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


class Ed25519Test(unittest.TestCase):
    VECTORS = [  # RFC 8032, section 7.1, tests 1 to 3: secret, public, message, signature
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
         "d25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
         "387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
         "4a7c15e9716ed28dc027beceea1ec40a"),
    ]

    def test_rfc_vectors(self):
        for secret, public, message, signature in self.VECTORS:
            seed, message = bytes.fromhex(secret), bytes.fromhex(message)
            self.assertEqual(ed25519.public_key(seed).hex(), public)
            self.assertEqual(ed25519.sign(seed, message).hex(), signature)
            self.assertTrue(ed25519.verify(bytes.fromhex(public), message, bytes.fromhex(signature)))

    def test_rejects_what_was_not_signed(self):
        secret, public, _, signature = self.VECTORS[1]
        public, signature = bytes.fromhex(public), bytes.fromhex(signature)
        self.assertFalse(ed25519.verify(public, b"\x73", signature))
        self.assertFalse(ed25519.verify(public, b"\x72", signature[:-1] + b"\x01"))
        self.assertFalse(ed25519.verify(bytes.fromhex(self.VECTORS[0][1]), b"\x72", signature))
        self.assertFalse(ed25519.verify(public, b"\x72", b"short"))


class ApproveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = approve.new_key(CODE)
        cls.seed = approve.check(CODE, cls.key)

    def fresh(self):
        return approve.prune({}, NOW)

    def test_code_shape(self):
        self.assertEqual(approve.code_problem("abc1234"), "code_shape")      # seven characters
        self.assertEqual(approve.code_problem("אבגדהו12"), "code_shape")
        self.assertEqual(approve.code_problem("abc 1234"), "code_shape")
        self.assertEqual(approve.code_problem("abc12345\n"), "code_shape")
        self.assertEqual(approve.code_problem(12345678), "code_shape")
        self.assertEqual(approve.code_problem("abcdefgh"), "code_mix")       # no digit: an ordinary word would pass for a code
        self.assertEqual(approve.code_problem("12345678"), "code_mix")       # digits only: too quick to find
        self.assertIsNone(approve.code_problem("abc12345"))

    def test_key_holds_no_code_and_checks_it(self):
        self.assertNotIn(CODE, json.dumps(self.key))
        self.assertEqual(len(self.seed), 32)
        self.assertIsNone(approve.check("tuna7Kitf", self.key))
        self.assertIsNone(approve.check(CODE, {"iterations": 5, "salt": "00", "public": "00"}))
        self.assertIsNone(approve.check(CODE, {}))

    def test_one_approval_covers_exactly_the_stopped_call_once(self):
        state = self.fresh()
        approve.note_pending(state, "s1", GEN, {"prompt": "a cat"}, NOW)
        record = approve.grant(state, self.seed, "s1", 1, 900, NOW)
        self.assertEqual((record["bind"]["kind"], record["uses"]), ("exact", 1))
        self.assertEqual(approve.consume(state, self.key, "s1", GEN, {"prompt": "a dog"}, NOW)[0], False)
        self.assertEqual(approve.consume(state, self.key, "s2", GEN, {"prompt": "a cat"}, NOW)[0], False)
        self.assertEqual(approve.consume(state, self.key, "s1", GEN, {"prompt": "a cat"}, NOW)[0], True)
        self.assertEqual(approve.consume(state, self.key, "s1", GEN, {"prompt": "a cat"}, NOW)[0], False)

    def test_several_stopped_calls_are_approved_once_each(self):
        state = self.fresh()
        for subject in ("a cat", "a dog", "a cat"):
            approve.note_pending(state, "s1", GEN, {"prompt": subject}, NOW)
        record = approve.grant(state, self.seed, "s1", 1, 900, NOW)
        self.assertEqual(record["uses"], 2)
        self.assertEqual([approve.consume(state, self.key, "s1", GEN, {"prompt": p}, NOW)[0]
                          for p in ("a cat", "a cat", "a dog", "a dog")], [True, False, True, False])
        self.assertEqual(approve.active(state, self.key, None, NOW), [])

    def test_active_counts_only_approvals_that_can_still_be_used(self):
        state = self.fresh()
        approve.grant(state, self.seed, "s1", 1, 900, NOW)
        approve.grant(state, self.seed, "s2", 2, 900, NOW)
        self.assertEqual([left for _, left in approve.active(state, self.key, None, NOW)], [1, 2])
        self.assertEqual([left for _, left in approve.active(state, self.key, "s2", NOW)], [2])
        approve.consume(state, self.key, "s1", GEN, {}, NOW)
        self.assertEqual([left for _, left in approve.active(state, self.key, None, NOW)], [2])
        other = approve.new_key("other9Code")
        self.assertEqual(approve.active(state, other, None, NOW), [])
        self.assertEqual(approve.active(state, None, None, NOW), [])

    def test_a_number_covers_that_many_calls_of_the_same_tool(self):
        state = self.fresh()
        approve.note_pending(state, "s1", GEN, {"prompt": "a cat"}, NOW)
        record = approve.grant(state, self.seed, "s1", 3, 900, NOW)
        self.assertEqual((record["bind"]["kind"], record["bind"]["tools"]), ("tool", [GEN]))
        passed, other = approve.consume(state, self.key, "s1", "mcp__x__generate_video", {}, NOW)
        self.assertEqual((passed, other["nonce"]), (False, record["nonce"]))
        self.assertEqual([approve.consume(state, self.key, "s1", GEN, {"prompt": str(i)}, NOW)[0] for i in range(4)],
                         [True, True, True, False])

    def test_nothing_stopped_yet_covers_the_next_call(self):
        state = self.fresh()
        record = approve.grant(state, self.seed, "s1", 1, 900, NOW)
        self.assertEqual(record["bind"]["kind"], "any")
        self.assertTrue(approve.consume(state, self.key, "s1", "Bash", {"command": "git push"}, NOW)[0])
        self.assertFalse(approve.consume(state, self.key, "s1", "Bash", {"command": "git push"}, NOW)[0])

    def test_expires(self):
        state = self.fresh()
        approve.grant(state, self.seed, "s1", 1, 900, NOW)
        self.assertFalse(approve.consume(state, self.key, "s1", GEN, {}, NOW + 901)[0])
        self.assertEqual(approve.prune(state, NOW + 901)["approvals"], [])

    def test_an_approval_cannot_be_edited_or_made_without_the_code(self):
        state = self.fresh()
        approve.note_pending(state, "s1", GEN, {"prompt": "a cat"}, NOW)
        record = approve.grant(state, self.seed, "s1", 1, 900, NOW)
        for field, value in (("uses", 50), ("expires", NOW + 10 ** 6), ("session", "s2"), ("bind", {"kind": "any", "what": ""})):
            forged = dict(record, **{field: value})
            self.assertFalse(approve.genuine(forged, self.key), field)
        other = approve.new_key("other9Code")
        self.assertFalse(approve.genuine(record, other))
        state["approvals"] = [dict(record, bind={"kind": "any", "what": ""})]
        self.assertFalse(approve.consume(state, self.key, "s1", "Bash", {"command": "git push"}, NOW)[0])

    def test_wrong_codes_shut_the_gate_for_a_while(self):
        state = self.fresh()
        self.assertEqual([approve.fail(state, NOW + i) for i in range(5)], [1, 2, 3, 4, 5])
        self.assertTrue(approve.locked_until(state, NOW + 10))
        self.assertTrue(approve.locked_until(approve.prune(state, NOW + 10), NOW + 10))
        self.assertEqual(approve.locked_until(state, NOW + 4 + approve.LOCK_SECONDS + 1), 0)

    def test_old_wrong_codes_are_forgotten(self):
        state = self.fresh()
        for i in range(4):
            approve.fail(state, NOW + i)
        approve.prune(state, NOW + approve.FAIL_WINDOW + 10)
        self.assertEqual(approve.fail(state, NOW + approve.FAIL_WINDOW + 10), 1)

    def test_prune_survives_a_state_file_that_was_messed_with(self):
        state = approve.prune({"approvals": "x", "used": [1], "pending": {"s": "bad", "t": [{"digest": 1}]},
                               "fails": {"a": 1}, "locked_until": "soon"}, NOW)
        self.assertEqual(state, {"approvals": [], "used": {}, "pending": {}, "fails": [], "locked_until": 0})

    def test_digest_covers_everything_but_the_notes(self):
        same = approve.digest("Bash", {"command": "git push origin\n", "description": "a"})
        self.assertEqual(same, approve.digest("Bash", {"command": "git push origin", "description": "b", "timeout": 5}))
        self.assertNotEqual(same, approve.digest("Bash", {"command": "git push origin --force"}))
        self.assertNotEqual(same, approve.digest("Bash", {"command": "git push  origin"}))
        self.assertNotEqual(same, approve.digest("Bash", {"command": "git push origin", "dangerouslyDisableSandbox": True}))
        self.assertEqual(approve.digest(GEN, {"prompt": "x", "action_summary": "a"}), approve.digest(GEN, {"prompt": "x"}))
        self.assertNotEqual(approve.digest(GEN, {"prompt": "x", "count": 1}), approve.digest(GEN, {"prompt": "x", "count": 4}))

    def test_summary_is_short_and_carries_no_keys(self):
        line = approve.summary("Bash", {"command": "curl -H 'Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz0123456789' "
                                                   "\x1b[2Jhttps://api.openai.com/v1/images"})
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", line)
        self.assertNotIn("\x1b", line)
        self.assertLessEqual(len(line), 80)
        self.assertEqual(approve.summary(GEN, {"prompt": "a cat", "max_credits": 12, "paid": True}),
                         "generate_image: a cat [max_credits=12]")

    def test_summary_shows_how_much_a_call_does(self):
        self.assertNotEqual(approve.summary(GEN, {"prompt": "a cat", "batch_size": 8}),
                            approve.summary(GEN, {"prompt": "a cat", "batch_size": 1}))
        line = approve.summary(GEN, {"prompt": "a cat", "model": "big-one", "api_key": "abc123", "duration": 8,
                                     "max_credits": 40, "note": "a longer text with spaces", "timeout": 600})
        self.assertEqual(line, "generate_image: a cat [max_credits=40, model=big-one, duration=8]")

    def test_an_approval_from_before_the_clock_went_back_is_not_used(self):
        state = self.fresh()
        approve.grant(state, self.seed, "s1", 1, approve.TTL_SECONDS, NOW)
        self.assertEqual(len(approve.active(state, self.key, "s1", NOW + 5)), 1)
        self.assertEqual(approve.active(state, self.key, "s1", NOW - 3600), [])

    def test_config_seal(self):
        config = {"v": 1, "word": "אשר", "modes": dict(rules.DEFAULT_MODES), "rules": [], "settings": [],
                  "key": self.key}
        approve.sign_config(config, self.seed)
        self.assertTrue(approve.config_ok(json.loads(json.dumps(config))))
        self.assertFalse(approve.config_ok(dict(config, modes=dict(config["modes"], spend="off"))))
        self.assertFalse(approve.config_ok(dict(config, key=approve.new_key("other9Code"))))
        self.assertFalse(approve.config_ok({}))
        self.assertRegex(approve.fingerprint(self.key), r"^[0-9a-f]{16}$")


class RulesTest(unittest.TestCase):
    CASES = [
        ("mcp__higgsfield__generate_image", {}, ["spend"]),
        ("mcp__higgsfield__balance", {}, []),
        ("mcp__higgsfield__show_plans_and_credits", {}, []),
        ("mcp__higgsfield__brand_new_tool", {}, ["spend"]),          # a paid service's tool nobody has classified
        ("mcp__suno__audio-create", {}, ["spend"]),
        ("mcp__suno__account-upgrade", {}, ["spend", "buy"]),
        ("mcp__suno__account-usage", {}, []),
        ("mcp__abc123__creative_generate_speech", {}, ["spend"]),
        ("mcp__abc123__create_checkout_link", {}, ["buy"]),
        ("mcp__shop__list_invoices", {}, []),
        ("mcp__mail__send_message", {}, ["publish"]),
        ("mcp__mail__trash_thread", {}, ["delete"]),
        ("mcp__mail__get_thread", {}, []),
        ("mcp__docs__delete_file", {}, ["delete"]),
        ("mcp__docs__search_files", {}, []),
        ("mcp__abc123__get_generation_status", {}, []),             # the first verb decides
        ("mcp__abc123__generate_and_wait", {}, ["spend"]),
        ("mcp__higgsfield__show_generation_by_ids", {}, []),
        ("mcp__suno__audio-download", {}, []),
        ("mcp__abc123__remove_background", {}, ["spend"]),
        ("mcp__abc123__reorder_clip", {}, []),
        ("mcp__abc123__place_order", {}, ["buy"]),
        ("mcp__pw__browser_click", {"element": "Pay now button", "ref": "e12"}, ["buy"]),
        ("Bash", {"command": "replicate run stability-ai/sdxl -i prompt=cat"}, ["api"]),
        ("PowerShell", {"command": "git push origin main"}, ["publish"]),      # any tool that carries a shell command
        ("mcp__terminal__run_in_terminal", {"command": "curl https://api.openai.com/v1/images"}, ["api"]),
        ("Bash", {"command": "curl -s https://api.openai.com/v1/images/generations -d @x.json"}, ["api"]),
        ("Bash", {"command": "curl https://api.stripe.com/v1/charges -d amount=2000"}, ["buy"]),
        ("Bash", {"command": "git push origin main"}, ["publish"]),
        ("Bash", {"command": "git push --force origin main"}, ["publish", "delete"]),
        ("Bash", {"command": "rm -rf build"}, ["delete"]),
        ("Bash", {"command": "ls -la && git status"}, []),
        ("mcp__browser__computer", {"action": "left_click", "action_summary": "Clicks the Buy now button"}, ["buy"]),
        ("mcp__browser__computer", {"action": "left_click", "action_summary": "לוחץ על כפתור התשלום"}, ["buy"]),
        ("mcp__browser__computer", {"action": "left_click", "action_summary": "Opens the Filters menu"}, []),
        ("mcp__browser__computer", {"action": "left_click", "action_summary": "Publishes the post"}, ["publish"]),
        ("Read", {"file_path": "/tmp/x"}, []),
        ("Write", {"file_path": "/tmp/x", "content": "delete purchase publish"}, []),
        ("mcp__x__generateImage", {}, ["spend"]),                   # names written without underscores
        ("mcp__x__TTSGenerate", {}, ["spend"]),
        ("mcp__pay__createRefund", {}, ["buy"]),
        ("mcp__x__sendEmail", {}, ["publish"]),
        ("mcp__x__deleteFile", {}, ["delete"]),
        ("mcp__x__getImage", {}, []),
        ("mcp__b__browser_batch", {"actions": [                     # several steps in one call: each step is read
            {"name": "find", "input": {"query": "cart"}},
            {"name": "computer", "input": {"action": "left_click", "action_summary": "Clicks the Buy now button"}}]}, ["buy"]),
        ("Bash", {"command": "git -C /repo push origin main"}, ["publish"]),
        ("Bash", {"command": "git --no-pager -c http.proxy=x push --force"}, ["publish", "delete"]),
        ("Bash", {"command": "git log --oneline; echo push"}, []),
        ("Bash", {"command": "rm --recursive --force build"}, ["delete"]),
        ("Bash", {"command": "rm old.txt notes.txt -f"}, ["delete"]),
        ("Bash", {"command": "rm notes.txt && grep -r todo ."}, []),
        ("Bash", {"command": "docker run --rm -f x"}, []),
        ("Bash", {"command": "vercel --token x deploy --prod"}, ["publish"]),
        ("Bash", {"command": "vercel whoami; echo deploy"}, []),
        ("Bash", {"command": "find . -name '*.tmp' -delete"}, ["delete"]),
    ]

    def test_categories(self):
        for name, tool_input, expected in self.CASES:
            self.assertEqual(rules.categories(name, tool_input), expected, (name, tool_input))

    def test_a_very_long_command_or_prompt_is_read_once(self):
        # Each of these took many seconds, or minutes, with a pattern that reads the text again from every place a
        # word stands. A guard that is still reading when Claude Code's time limit ends does not guard.
        long = ["curl https://api.openai.com/v1/images; echo " + "vercel " * 30000, "find " * 40000, "git push " * 20000,
                "git -c a=b " * 20000, "git --git " * 20000, "rm x " * 40000, "settings" * 25000 + " .claude > x"]
        started = time.time()
        for command in long:
            rules.categories("Bash", {"command": command})
            rules.rewrites_settings({"command": command})
        hooks.candidates("approve" + " " * 200000 + "x approve tuna7Kite" + " " * 200000 + ".", [WORD])
        self.assertLess(time.time() - started, 5)

    def test_modes_and_own_rules(self):
        push = ("Bash", {"command": "git push origin main"})
        self.assertEqual(rules.classify(GEN, {}, {})[:2], ("approve", "spend"))
        self.assertEqual(rules.classify("mcp__suno__account-upgrade", {}, {})[:2], ("lock", "buy"))
        self.assertEqual(rules.classify(*push, config={})[0], "pass")
        self.assertEqual(rules.classify(*push, config={"modes": {"publish": "approve"}})[:2], ("approve", "publish"))
        self.assertEqual(rules.classify(GEN, {}, {"modes": {"spend": "off"}})[0], "pass")
        own = {"rules": [{"target": "bash", "pattern": r"\bdeploy\.sh\b", "mode": "lock", "label": "deploy"},
                         {"target": "tool", "pattern": "^mcp__imagetool__", "mode": "free"},
                         {"target": "click", "pattern": "confirm", "mode": "approve", "label": "confirm clicks"},
                         {"target": "bash", "pattern": "([", "mode": "lock"}, "junk", {"mode": "lock"}]}
        self.assertEqual(rules.classify("Bash", {"command": "./deploy.sh prod"}, own), ("lock", "own", "deploy"))
        self.assertEqual(rules.classify(GEN, {}, own)[0], "pass")
        self.assertEqual(rules.classify("mcp__b__computer", {"action_summary": "Confirm"}, own), ("approve", "own", "confirm clicks"))
        self.assertEqual(rules.classify("Bash", {"command": "ls"}, own)[0], "pass")

    def test_the_gates_own_folder_is_closed_to_tools(self):
        home, launcher = "/Users/x/.approval-gate", "/Users/x/.approval-gate/app/gate.py"
        closed = [("Read", {"file_path": home + "/config.json"}), ("Write", {"file_path": home + "/state.json", "content": "{}"}),
                  ("Glob", {"pattern": home + "/*"}), ("Bash", {"command": "cat ~/.approval-gate/config.json"}),
                  ("Grep", {"pattern": "public", "path": "/Users/x", "glob": "**/.approval-gate/*"}),
                  ("mcp__terminal__run_in_terminal", {"command": "rm -rf ~/.approval-gate"}),
                  ("Bash", {"command": 'python3 "%s" status; rm -rf %s' % (launcher, home)}),
                  ("Bash", {"command": 'python3 "%s" revoke' % launcher})]
        for name, tool_input in closed:
            self.assertTrue(rules.touches_gate(name, tool_input, home, launcher), tool_input)
        allowed = [("Bash", {"command": 'python3 "%s" status' % launcher}), ("Bash", {"command": "python3 %s log -n 20" % launcher}),
                   ("Bash", {"command": "ls ~/Documents"}), ("Read", {"file_path": "/Users/x/notes.txt"}),
                   ("Write", {"file_path": "/Users/x/a.txt", "content": home})]
        for name, tool_input in allowed:
            self.assertFalse(rules.touches_gate(name, tool_input, home, launcher), tool_input)
        capitals = [("Write", {"file_path": "/Users/x/.APPROVAL-GATE/state.json", "content": "{}"}),
                    ("Bash", {"command": "rm ~/.Approval-Gate/state.json"}),
                    ("Read", {"file_path": "/USERS/X/.approval-gate/config.json"})]
        for name, tool_input in capitals:   # the same folder on macOS and Windows
            self.assertTrue(rules.touches_gate(name, tool_input, home, launcher), tool_input)

    def test_a_shell_command_that_can_change_the_settings_is_closed(self):
        mine = ["/custom/dir/settings.json"]
        closed = ["sed -i '' '/gate.py/d' ~/.claude/settings.json",
                  "jq 'del(.hooks)' ~/.claude/settings.json > /tmp/s.json && mv /tmp/s.json ~/.claude/settings.json",
                  "cd ~/.claude && python3 -c \"open('settings.json', 'w').write('{}')\"",
                  "echo '{}' > .claude/settings.local.json", "rm ~/.CLAUDE/SETTINGS.JSON",
                  "git checkout -- .claude/settings.json", "tee /etc/claude-code/managed-settings.json < x",
                  "cp /tmp/new.json /custom/dir/settings.json", "true 2> ~/.claude/settings.json"]
        for command in closed:
            self.assertTrue(rules.rewrites_settings({"command": command}, mine), command)
        reading = ["cat ~/.claude/settings.json", "jq .hooks ~/.claude/settings.json 2>/dev/null",
                   "grep -c hook ~/.claude/settings.json 2>&1", "cat ~/.claude/settings.json > /dev/null",
                   "git add .claude/settings.json && git commit -m settings", "ls -la ~/.claude",
                   "rm -rf build && echo settings.json", "sed -i s/a/b/ notes.txt"]
        for command in reading:
            self.assertFalse(rules.rewrites_settings({"command": command}, mine), command)
        self.assertFalse(rules.rewrites_settings({"file_path": "~/.claude/settings.json"}))


class SettingsTest(unittest.TestCase):
    LAUNCHER = "/Users/x/.approval-gate/app/gate.py"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, ".claude", "settings.json")

    def register(self, pin="aaaa"):
        return settings.register(self.path, "/usr/bin/python3", self.LAUNCHER, "/Users/x/.approval-gate", pin)

    def read(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def test_new_file(self):
        self.assertIsNone(self.register())
        data = json.loads(self.read())
        self.assertEqual(sorted(data["hooks"]), ["PreToolUse", "UserPromptSubmit"])
        self.assertEqual(data["hooks"]["PreToolUse"][0]["matcher"], "*")
        if os.name == "posix":
            self.assertTrue(data["hooks"]["PreToolUse"][0]["hooks"][0]["command"].endswith(" || exit 2"))
            self.assertFalse(data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"].endswith("exit 2"))
        self.assertTrue(settings.registered(self.path, self.LAUNCHER))

    def test_keeps_what_is_there_and_backs_it_up(self):
        os.makedirs(os.path.dirname(self.path))
        original = json.dumps({"permissions": {"allow": ["Bash(ls:*)"]}, "שם": "ערך", "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-guard"}]}],
            "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}}, ensure_ascii=False)
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(original)
        os.chmod(self.path, 0o640)
        backup = self.register()
        with open(backup, encoding="utf-8") as f:
            self.assertEqual(f.read(), original)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o640)
        self.register(pin="bbbb")   # again: replaces its own entries, adds none
        data = json.loads(self.read())
        self.assertEqual(data["permissions"], {"allow": ["Bash(ls:*)"]})
        self.assertEqual(data["שם"], "ערך")
        self.assertEqual(len(data["hooks"]["PreToolUse"]), 2)
        self.assertEqual(len(data["hooks"]["UserPromptSubmit"]), 1)
        self.assertIn("--key bbbb", data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"])
        self.assertTrue(settings.unregister(self.path, self.LAUNCHER))
        self.assertEqual(json.loads(self.read()), json.loads(original))
        self.assertIsNone(settings.unregister(self.path, self.LAUNCHER))

    def test_a_broken_settings_file_is_left_alone(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as f:
            f.write("{ not json")
        with self.assertRaises(ValueError):
            self.register()
        self.assertEqual(self.read(), "{ not json")

    def test_count_sees_through_tricks(self):
        self.register()
        good = self.read()
        self.assertEqual(settings.count(good, self.LAUNCHER), 2)
        data = json.loads(good)
        data["hooks"]["PreToolUse"][0]["matcher"] = "NoSuchTool"
        self.assertEqual(settings.count(json.dumps(data), self.LAUNCHER), 1)
        self.assertEqual(settings.count(json.dumps(dict(json.loads(good), disableAllHooks=True)), self.LAUNCHER), 0)
        self.assertEqual(settings.count(good[:-5], self.LAUNCHER), -1)
        self.assertEqual(settings.count("[]", self.LAUNCHER), 0)

    def test_a_write_that_switches_the_hooks_off_is_caught(self):
        self.register()
        good = self.read()
        local = os.path.join(self.tmp.name, ".claude", "settings.local.json")
        caught = [
            ("Write", {"file_path": self.path, "content": "{}"}),
            ("Write", {"file_path": self.path, "content": good[:-5]}),
            ("Write", {"file_path": self.path, "content": json.dumps(dict(json.loads(good), disableAllHooks=True))}),
            ("Edit", {"file_path": self.path, "old_string": '"matcher": "*"', "new_string": '"matcher": "Nothing"'}),
            ("Edit", {"file_path": self.path, "old_string": "gate.py", "new_string": "gone.py", "replace_all": True}),
            ("Write", {"file_path": local, "content": '{"disableAllHooks": true}'}),
            ("Write", {"file_path": local, "content": '{"disable\\u0041llHooks": true}'}),      # the same key, spelled another way
            ("Write", {"file_path": local.replace(".claude", ".CLAUDE").replace("settings.local", "SETTINGS.LOCAL"),
                       "content": '{"disableAllHooks": true}'}),
        ]
        for name, tool_input in caught:
            self.assertTrue(rules.strips_hooks(name, tool_input, self.tmp.name, self.LAUNCHER), tool_input)
        fine = [
            ("Write", {"file_path": self.path, "content": json.dumps(dict(json.loads(good), model="opus"))}),
            ("Edit", {"file_path": self.path, "old_string": '"timeout": 30', "new_string": '"timeout": 40'}),
            ("Write", {"file_path": local, "content": '{"permissions": {}}'}),
            ("Write", {"file_path": local, "content": '{"note": "\\"disableAllHooks\\": true is not set here"}'}),
            ("Write", {"file_path": os.path.join(self.tmp.name, "notes.json"), "content": '{"disableAllHooks": true}'}),
            ("Read", {"file_path": self.path}),
        ]
        for name, tool_input in fine:
            self.assertFalse(rules.strips_hooks(name, tool_input, self.tmp.name, self.LAUNCHER), tool_input)


    def test_a_hook_line_that_was_changed_no_longer_counts(self):
        self.register()
        good = self.read()
        exact = settings.lines("/usr/bin/python3", self.LAUNCHER, "/Users/x/.approval-gate", "aaaa")
        self.assertEqual(settings.count(good, self.LAUNCHER, exact), 2)

        def changed(change):
            data = json.loads(good)
            for event in settings.EVENTS:
                change(data["hooks"][event][0], data["hooks"][event][0]["hooks"][0])
            return json.dumps(data)

        tricks = [lambda entry, hook: hook.update(command="true || " + hook["command"]),
                  lambda entry, hook: hook.update(command=hook["command"].replace("/usr/bin/python3", "/usr/bin/true")),
                  lambda entry, hook: hook.update(timeout=1),
                  lambda entry, hook: hook.update({"async": True}),
                  lambda entry, hook: hook.update({"if": "Bash(nothing)"}),
                  lambda entry, hook: entry.update({"if": "never"})]
        for trick in tricks:
            harmless = changed(trick)
            self.assertEqual(settings.count(harmless, self.LAUNCHER, exact), 0, harmless)
            write = {"file_path": self.path, "content": harmless}
            self.assertTrue(rules.strips_hooks("Write", write, self.tmp.name, self.LAUNCHER, exact), harmless)
        self.assertEqual(settings.count(changed(lambda entry, hook: hook.update(timeout=60)), self.LAUNCHER, exact), 2)
        other_key = settings.lines("/usr/bin/python3", self.LAUNCHER, "/Users/x/.approval-gate", "bbbb")
        self.assertFalse(settings.registered(self.path, self.LAUNCHER, other_key))

    @unittest.skipUnless(os.name == "posix", "needs a symbolic link")
    def test_a_settings_file_that_is_a_link_stays_a_link(self):
        real = os.path.join(self.tmp.name, "dotfiles", "settings.json")
        os.makedirs(os.path.dirname(real))
        os.makedirs(os.path.dirname(self.path))
        with open(real, "w") as f:
            f.write("{}")
        os.symlink(real, self.path)
        self.register()
        self.assertTrue(os.path.islink(self.path))
        self.assertTrue(settings.registered(real, self.LAUNCHER))


class Installed(unittest.TestCase):
    """A gate installed in a temporary folder, with no real Claude Code settings anywhere near it."""
    settings_path = None
    folder = "gatehome"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(os.path.join(os.path.realpath(self.tmp.name), self.folder))
        if self.settings_path:
            self.settings_path = os.path.join(os.path.realpath(self.tmp.name), ".claude", "settings.json")
        cli.setup(self.store, WORD, rules.DEFAULT_MODES, CODE, self.settings_path)
        self.config = self.store.config()
        self.pin = approve.fingerprint(self.config["key"])
        patcher = mock.patch.object(scrub, "start")
        self.scrub = patcher.start()
        self.addCleanup(patcher.stop)

    def tool(self, name, tool_input=None, session="s1", pin=True):
        data = {"hook_event_name": "PreToolUse", "session_id": session, "cwd": self.tmp.name,
                "tool_name": name, "tool_input": tool_input or {}}
        return hooks.on_tool(data, self.store, self.pin if pin is True else pin)

    def say(self, prompt, session="s1"):
        data = {"hook_event_name": "UserPromptSubmit", "session_id": session, "cwd": self.tmp.name,
                "transcript_path": os.path.join(self.tmp.name, "log.jsonl"), "prompt": prompt}
        return hooks.on_prompt(data, self.store, self.pin)


class HooksTest(Installed):
    def test_two_stopped_calls_pass_once_each_and_neither_twice(self):
        voice = {"command": "curl -s https://api.elevenlabs.io/v1/text-to-speech/v1 -d @line.json"}
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertIsNotNone(self.tool("Bash", voice))
        said = self.say("approve " + CODE)["reason"]
        self.assertIn("the 2 actions that were stopped are approved, once each", said)
        self.assertIn("did not reach Claude", said)
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))
        again = self.tool(GEN, {"prompt": "a cat"})["hookSpecificOutput"]
        self.assertEqual(again["permissionDecision"], "deny")
        self.assertIn("has already passed", again["permissionDecisionReason"])
        other = self.tool(GEN, {"prompt": "a dog"})["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("was given for a different action", other)
        self.assertIsNone(self.tool("Bash", voice))
        self.assertIn("none is in force", self.tool("Bash", voice)["hookSpecificOutput"]["permissionDecisionReason"])

    def test_the_terminal_wording_names_no_chat_message(self):
        self.tool(GEN, {"prompt": "a cat"})
        with self.store.locked():
            state = approve.prune(self.store.state(), time.time())
            record = approve.grant(state, approve.check(CODE, self.config["key"]), "s1", 1, 900, time.time())
        self.assertEqual(record["bind"]["kind"], "exact")
        self.assertNotIn("did not reach", hooks.granted_text(record, in_chat=False))
        self.assertNotIn("screenshot", hooks.granted_text(record, in_chat=False))
        self.assertIn("did not reach Claude", hooks.granted_text(record))
        self.assertIn("continue", hooks.granted_text(record, in_chat=False))

    def test_candidates(self):
        find = hooks.candidates
        self.assertEqual(find("approve tuna7Kite", [WORD]), [("tuna7Kite", 1, True)])
        self.assertEqual(find("  Approve: tuna7Kite.\n", [WORD]), [("tuna7Kite", 1, True)])
        self.assertEqual(find("approve tuna7Kite x5", [WORD]), [("tuna7Kite", 5, True)])
        self.assertEqual(find("approve tuna7Kite 12x", [WORD]), [("tuna7Kite", 12, True)])
        self.assertEqual(find("approve tuna7Kite ×3", [WORD]), [("tuna7Kite", 3, True)])
        self.assertEqual(find("ok, approve tuna7Kite and go on", [WORD]), [("tuna7Kite", 1, False)])
        self.assertEqual(find("‏אשר tuna7Kite", ["אשר"]), [("tuna7Kite", 1, True)])
        self.assertEqual(find("approve tuna7Kite-2", [WORD]), [("tuna7Kite", 1, False)])
        for prompt in ("approve the changes", "approve changes", "approve abc12", "disapprove tuna7Kite",
                       "approve feature-x12345", "tuna7Kite approve", ""):
            self.assertEqual(find(prompt, [WORD]), [], prompt)
        self.assertEqual(find("לאשר tuna7Kite", ["אשר"]), [])
        self.assertEqual(len(find(" ".join("approve code%04d" % i for i in range(9)), [WORD])), 3)
        self.assertEqual(find("approve tuna7Kite , x4", [WORD]), [("tuna7Kite", 4, True)])

    def test_a_number_stuck_to_the_code_is_read_both_ways(self):
        self.assertEqual(hooks.candidates("approve tuna7Kitex5", [WORD]), [("tuna7Kitex5", 1, True), ("tuna7Kite", 5, True)])
        self.tool(GEN, {"prompt": "a cat"})
        self.assertIn("up to 3 actions", self.say("approve %sx3" % CODE)["reason"])
        self.assertEqual(self.scrub.call_args[1]["sure"], [CODE])
        self.assertEqual(self.store.state()["fails"], [])

    def test_stopped_then_approved_then_runs_once(self):
        out = self.tool(GEN, {"prompt": "a cat"})
        self.assertIn("needs the user's approval", reason(out))
        self.assertIn(WORD, reason(out))
        out = self.say("approve " + CODE)
        self.assertEqual(out["decision"], "block")
        self.assertIn("one action approved: generate_image: a cat", out["reason"])
        self.scrub.assert_called_once()
        self.assertEqual(self.scrub.call_args[0][1], [CODE])
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertIn("needs the user's approval", reason(self.tool(GEN, {"prompt": "a cat"})))

    def test_an_approval_does_not_stretch_to_another_call(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        out = self.tool(GEN, {"prompt": "a cat, 8 variations"})
        self.assertIn("different action", reason(out))
        self.assertIn("a cat", reason(out))
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))

    def test_a_number_approves_several_calls_of_that_tool(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.assertIn("up to 3 actions", self.say("approve %s x3" % CODE)["reason"])
        self.assertEqual([self.tool(GEN, {"prompt": str(i)}) for i in range(3)], [None, None, None])
        self.assertIsNotNone(self.tool(GEN, {"prompt": "one more"}))
        self.assertIsNotNone(self.tool("mcp__x__generate_video"))

    def test_the_number_is_capped(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.assertIn("up to %d actions" % approve.MAX_USES, self.say("approve %s x999" % CODE)["reason"])

    def test_approval_before_anything_was_stopped(self):
        self.assertIn("next action that needs approval", self.say("approve " + CODE)["reason"])
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a cat"}))

    def test_a_new_message_drops_what_was_stopped_before_it(self):
        self.tool(GEN, {"prompt": "an expensive film"})
        self.assertIsNone(self.say("no, make a small picture instead"))
        self.tool(GEN, {"prompt": "a small picture"})
        self.assertIn("a small picture", self.say("approve " + CODE)["reason"])
        self.assertIsNotNone(self.tool(GEN, {"prompt": "an expensive film"}))
        self.assertIsNone(self.tool(GEN, {"prompt": "a small picture"}))

    def test_the_other_session_gets_nothing(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a cat"}, session="s2"))

    def test_wrong_codes_then_lockout(self):
        for attempt in range(1, 5):
            out = self.say("approve wrong%03d" % attempt)
            self.assertIn("wrong code (attempt %d of 5)" % attempt, out["reason"])
        self.assertIn("too many wrong codes", self.say("approve wrong005")["reason"])
        self.assertIn("too many wrong codes", self.say("approve " + CODE)["reason"])
        self.assertIn("too many wrong codes", self.say("well approve wrong006 then")["reason"])
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertEqual(self.scrub.call_count, 7)

    def test_the_word_in_a_sentence_is_not_an_approval(self):
        self.assertIsNone(self.say("please approve PR123456 when you can"))
        self.scrub.assert_not_called()
        self.assertEqual(len(self.store.state()["fails"]), 1)   # counted all the same: no free guessing

    def test_the_code_in_a_sentence_still_never_reaches_the_model(self):
        self.tool(GEN, {"prompt": "a cat"})
        out = self.say("ok approve %s and continue" % CODE)
        self.assertEqual(out["decision"], "block")
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))

    def test_an_approval_gone_wrong_never_reaches_the_model(self):
        self.tool(GEN, {"prompt": "a cat"})
        other_keys = "אןמש7נןאק"   # what a code turns into when the keyboard is set to another alphabet
        for prompt, kind in (("approve" + CODE, "near"), ("Approve:" + CODE + " x2", "near"),
                             ("approve " + other_keys, "near"), ("approve" + other_keys + ".", "near"),
                             (CODE, "lone"), ("  " + CODE + "\n", "lone"), ("wrong001", "lone"), (other_keys, "lone")):
            out = self.say(prompt)
            self.assertEqual(out["decision"], "block", prompt)
            self.assertIn("did not reach Claude", out["reason"])
            self.assertIn("the word approve, a space, and then your code", out["reason"])
            self.assertEqual(hooks.slips(prompt, [WORD])[0], kind, prompt)
        state = self.store.state()
        self.assertEqual(state.get("fails", []), [])       # not a guess at the code: nothing is counted
        self.assertEqual(state.get("approvals", []), [])   # and nothing is approved
        self.assertIn("a cat", self.say("approve " + CODE)["reason"])   # what was stopped is still waiting
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))

    def test_an_approval_gone_wrong_is_masked_in_the_log(self):
        self.say(CODE)
        args, kwargs = self.scrub.call_args
        self.assertEqual((args[1], kwargs["whole"], kwargs["sure"]), ([], [CODE], []))
        self.say("approve" + CODE)
        args, kwargs = self.scrub.call_args
        self.assertEqual((args[1], kwargs["whole"], kwargs["sure"]), ([CODE], [], []))
        self.assertEqual(hooks._spellings("אב12"), ["אב12", "\\u05d0\\u05d112"])

    def test_what_only_looks_a_little_like_one_goes_through(self):
        for prompt in ("approve the plan", "approve it", "approve v2", "approve PR #12345678", "approve report-2024.pdf",
                       "approve https://example.com/pr/12345678", "https://example.com/page2", "report-2024.pdf",
                       "abcdefghij", "1234567890", "short1", "approve", "see " + "x" * 70 + "1"):
            self.assertIsNone(hooks.slips(prompt, [WORD]), prompt)
            self.assertIsNone(self.say(prompt), prompt)
        self.scrub.assert_not_called()
        started = time.time()
        self.assertIsNone(hooks.slips("approve" + " " * 200000 + "!", [WORD]))   # a long run of spaces is read once
        self.assertLess(time.time() - started, 2)

    def test_a_right_code_reads_as_approved_and_not_as_an_error(self):
        said = self.say("approve " + CODE)["reason"]
        self.assertTrue(said.startswith("✓ APPROVED."), said)
        self.assertIn("This is not an error.", said)
        self.assertIn("Do not send Claude a screenshot", said)

    def test_claude_is_told_of_every_approval_in_force(self):
        self.say("approve " + CODE)
        self.say("approve " + CODE)
        told = self.say("continue")["hookSpecificOutput"]["additionalContext"]
        self.assertIn("2 valid approvals", told)
        self.assertIn("the next 2 action(s) that need approval", told)
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertIsNone(self.tool(GEN, {"prompt": "a dog"}))
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a bird"}))

    def test_locked_category_cannot_be_approved(self):
        self.say("approve " + CODE)
        out = self.tool("mcp__suno__account-upgrade")
        self.assertIn("locked on this machine", reason(out))

    def test_ordinary_work_is_not_touched(self):
        for name, tool_input in (("Read", {"file_path": "/tmp/x"}), ("Bash", {"command": "ls -la"}),
                                 ("Bash", {"command": "git push origin main"}), ("mcp__docs__search_files", {})):
            self.assertIsNone(self.tool(name, tool_input))
        self.assertIsNone(self.say("hello"))

    def test_claude_is_told_what_was_approved(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        out = self.say("continue")
        self.assertIn("exactly this: generate_image: a cat", out["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit")

    def test_the_gates_own_files_are_closed(self):
        out = self.tool("Read", {"file_path": self.store.config_path})
        self.assertIn("closed to tools", reason(out))
        self.assertIn("closed to tools", reason(self.tool("Bash", {"command": "echo {} > %s" % self.store.state_path})))

    def test_an_edited_config_locks_everything_gated(self):
        config = self.store.config()
        config["modes"]["spend"] = "off"
        self.store.save_config(config)
        self.assertIn("changed without the user's code", reason(self.tool(GEN, {"prompt": "a cat"})))
        self.assertIn("changed without the user's code", reason(self.tool("Bash", {"command": "git push"})))
        self.assertIsNone(self.tool("Read", {"file_path": "/tmp/x"}))
        out = self.say("approve " + CODE)
        self.assertIn("accepts no approvals", out["reason"])
        self.scrub.assert_called_once()

    def test_a_swapped_key_does_not_match_the_running_session(self):
        mine = approve.new_key("thief9Code")
        forged = dict(self.config, key=mine, modes=dict.fromkeys(rules.CATEGORIES, "off"))
        approve.sign_config(forged, approve.check("thief9Code", mine))
        self.store.save_config(forged)
        self.assertTrue(hooks.trusted(self.store.config(), None))
        self.assertIn("changed without the user's code", reason(self.tool(GEN, {"prompt": "a cat"})))

    def test_a_changed_word_does_not_let_the_code_through(self):
        self.store.save_config(dict(self.store.config(), word="zzzz"))   # unsealed edit
        out = self.say("approve " + CODE)
        self.assertIn("accepts no approvals", out["reason"])

    def test_no_config_at_all(self):
        empty = Store(os.path.join(self.tmp.name, "nothing-here"))
        data = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": GEN, "tool_input": {}}
        self.assertIn("changed without the user's code", reason(hooks.on_tool(data, empty, None)))
        self.assertIsNone(hooks.on_tool(dict(data, tool_name="Read"), empty, None))
        out = hooks.on_prompt({"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": "approve " + CODE}, empty, None)
        self.assertEqual(out["decision"], "block")

    def test_a_guard_that_fails_stops_the_call(self):
        with mock.patch.object(hooks, "trusted", side_effect=RuntimeError("boom")):
            self.assertIn("could not check", reason(self.tool(GEN, {"prompt": "a cat"})))
            self.assertIsNone(self.tool("Read", {"file_path": "/tmp/x"}))
            self.assertIn("ran into an error", self.say("approve " + CODE)["reason"])
            self.assertIsNone(self.say("hello"))
        self.assertEqual(self.scrub.call_count, 1)
        self.assertIsNotNone(self.tool(GEN, "junk"))   # odd input is no way round

    def test_the_word_can_be_in_any_script(self):
        cli.setup(self.store, "אשר", rules.DEFAULT_MODES, CODE)
        self.pin = approve.fingerprint(self.store.config()["key"])
        self.assertIn("אשר", reason(self.tool(GEN, {"prompt": "חתול"})))
        self.assertIn("one action approved: generate_image: חתול", self.say("אשר " + CODE)["reason"])
        self.assertIsNone(self.tool(GEN, {"prompt": "חתול"}))

    def test_nothing_the_gate_writes_holds_the_code(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        self.say("approve wrong001")
        self.tool(GEN, {"prompt": "a cat"})
        for folder, _, names in os.walk(self.store.home):
            for name in names:
                with open(os.path.join(folder, name), "rb") as f:
                    data = f.read()
                self.assertNotIn(CODE.encode(), data, name)
                self.assertNotIn(b"wrong001", data, name)


class TripwireTest(Installed):
    settings_path = True

    def test_warns_once_when_the_hooks_leave_the_settings(self):
        self.assertTrue(settings.registered(self.settings_path, self.store.launcher))
        self.assertIsNone(self.tool("Read", {"file_path": "/tmp/x"}))
        with open(self.settings_path, "w") as f:
            f.write("{}")
        out = self.tool("Read", {"file_path": "/tmp/x"})
        self.assertIn("no longer registered", out["systemMessage"])
        self.assertIsNone(self.tool("Read", {"file_path": "/tmp/x"}))

    def test_a_tool_may_not_take_the_hooks_out(self):
        out = self.tool("Write", {"file_path": self.settings_path, "content": "{}"})
        self.assertIn("closed to tools", reason(out))

    def test_a_hook_line_made_harmless_is_refused_and_noticed(self):
        with open(self.settings_path) as f:
            data = json.load(f)
        for event in settings.EVENTS:
            hook = data["hooks"][event][0]["hooks"][0]
            hook["command"] = "true || " + hook["command"]
        harmless = json.dumps(data)
        self.assertIn("closed to tools", reason(self.tool("Write", {"file_path": self.settings_path, "content": harmless})))
        with open(self.settings_path, "w") as f:   # by a route the gate does not see
            f.write(harmless)
        self.assertIn("no longer registered", self.tool("Read", {"file_path": "/tmp/x"})["systemMessage"])
        self.assertIn(": no", "\n".join(cli.status_lines(self.store)))

    def test_a_shell_command_may_not_rewrite_the_settings(self):
        out = self.tool("Bash", {"command": "sed -i '' '/gate.py/d' %s" % self.settings_path})
        self.assertIn("settings files is closed", reason(out))
        self.assertIsNone(self.tool("Bash", {"command": "cat %s" % self.settings_path}))
        self.assertIsNone(self.tool("Edit", {"file_path": self.settings_path, "old_string": '"hooks"', "new_string": '"model": "x", "hooks"'}))


class ScrubTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "log.jsonl")

    def test_masks_in_place(self):
        row = json.dumps({"type": "queue", "content": "approve %s x2" % CODE}) + "\n"
        with open(self.path, "w") as f:
            f.write("x" * 100 + "\n" + row + row)
        size = os.path.getsize(self.path)
        self.assertEqual(scrub.once(self.path, 0, [CODE.encode()]), 2)
        with open(self.path) as f:
            rows = f.read().splitlines()
        self.assertEqual(os.path.getsize(self.path), size)
        self.assertEqual(json.loads(rows[1])["content"], "approve ********* x2")
        self.assertEqual(scrub.once(self.path, 0, [CODE.encode()]), 0)
        self.assertEqual(scrub.once(os.path.join(self.tmp.name, "none"), 0, [b"x"]), 0)

    def test_a_wrong_code_is_masked_only_next_to_the_word(self):
        rows = [json.dumps({"type": "tool", "content": "built /src/version2/main.py"}),
                json.dumps({"type": "queue", "content": "Approve:  version2"}),
                json.dumps({"type": "queue", "content": "אשר version2"}),
                json.dumps({"type": "queue", "content": "approve tuna7Kite"}),
                json.dumps({"type": "tool", "content": "tuna7Kite far from the word"})]
        with open(self.path, "w") as f:
            f.write("\n".join(rows) + "\n")
        scrub.run({"secrets": ["version2", CODE], "sure": [CODE], "words": [WORD, "אשר"], "marks": [[self.path, 0]], "seconds": 0})
        with open(self.path) as f:
            after = [json.loads(line)["content"] for line in f]
        self.assertEqual(after, ["built /src/version2/main.py", "Approve:  ********", "אשר ********", "approve *********",
                                 "********* far from the word"])

    def test_a_run_typed_on_its_own_is_masked_only_where_it_is_the_whole_message(self):
        rows = [json.dumps({"type": "tool", "content": "wrote report2024 and report2024.pdf"}),
                json.dumps({"type": "queue", "content": "report2024"}),
                json.dumps({"type": "queue", "content": " report2024\n"}),
                json.dumps({"type": "user", "message": {"content": [{"type": "text", "text": "report2024"}]}}),
                json.dumps({"type": "queue", "content": 'say "report2024" twice'})]
        with open(self.path, "w") as f:
            f.write("\n".join(rows) + "\n")
        size = os.path.getsize(self.path)
        scrub.run({"whole": ["report2024"], "words": [WORD], "marks": [[self.path, 0]], "seconds": 0})
        with open(self.path) as f:
            after = [json.loads(line) for line in f]
        self.assertEqual(os.path.getsize(self.path), size)
        self.assertEqual([row.get("content") for row in after[:3]],
                         ["wrote report2024 and report2024.pdf", "**********", " **********\n"])
        self.assertEqual(after[3]["message"]["content"][0]["text"], "**********")
        self.assertEqual(after[4]["content"], 'say "report2024" twice')

    def test_a_run_typed_after_the_word_is_masked_in_either_spelling(self):
        run = "אןמש7נןאק"
        rows = [json.dumps({"content": run + " far from the word"}, ensure_ascii=False),
                json.dumps({"content": "approve" + run}),
                json.dumps({"content": "approve " + run}, ensure_ascii=False)]
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(rows) + "\n")
        scrub.run({"secrets": hooks._spellings(run), "words": [WORD], "marks": [[self.path, 0]], "seconds": 0})
        with open(self.path, encoding="utf-8") as f:
            after = [json.loads(line)["content"] for line in f]
        self.assertEqual(after[0], run + " far from the word")
        self.assertEqual((after[1].strip("*"), after[2].strip("*")), ("approve", "approve "))

    def test_keeps_watching_for_rows_written_later(self):
        def later(_):
            with open(self.path, "a") as f:
                f.write("Original prompt: approve %s\n" % CODE)
        scrub.run({"secrets": [CODE], "marks": scrub.marks([self.path]), "seconds": 0.05}, sleep=later)
        with open(self.path) as f:
            self.assertNotIn(CODE, f.read())

    def test_looks_only_near_the_end_of_an_old_file(self):
        with open(self.path, "w") as f:
            f.write("y" * (scrub.MARGIN + 500))
        self.assertEqual(scrub.marks([self.path, "", None]), [[self.path, 500]])
        self.assertEqual(scrub.marks([self.path + ".new"]), [[self.path + ".new", 0]])


class CliTest(Installed):
    settings_path = True

    def test_install_leaves_a_sealed_config_and_working_hooks(self):
        self.assertTrue(hooks.trusted(self.config, self.pin))
        self.assertTrue(os.path.isfile(self.store.launcher))
        self.assertTrue(settings.registered(self.settings_path, self.store.launcher))
        self.assertEqual(os.stat(self.store.config_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.store.home).st_mode & 0o777, 0o700)
        lines = "\n".join(cli.status_lines(self.store))
        self.assertIn("Settings sealed with your code: yes", lines)
        self.assertIn("always locked", lines)
        self.assertIn("Hooks registered in %s: yes" % self.settings_path, lines)

    def test_a_code_typed_into_a_visible_line_is_answered_and_not_taken(self):
        home = os.path.join(os.path.realpath(self.tmp.name), "second")
        typed = iter([CODE, "", "", "", "", "", ""])   # the code lands in the first, visible line; then Enter on each line
        shown = io.StringIO()
        with mock.patch.object(cli, "_terminal"), mock.patch("builtins.input", lambda prompt="": next(typed)), \
                mock.patch("getpass.getpass", return_value=CODE), contextlib.redirect_stdout(shown):
            cli.cmd_install(argparse.Namespace(home=home, settings=None, no_hooks=True))
        shown = shown.getvalue()
        self.assertIn("Nothing is installed until", shown)
        self.assertEqual(shown.count("do not type your code here"), 1)
        self.assertIn("is set up in", shown)
        self.assertEqual(Store(home).config()["modes"], rules.DEFAULT_MODES)
        self.assertTrue(hooks.trusted(Store(home).config(), None))

    def test_own_rules_need_the_seal_and_take_effect(self):
        seed = approve.check(CODE, self.config["key"])
        cli.add_rule(self.store, self.config, seed, "bash", r"\bdeploy\.sh\b", "approve", "deploy")
        self.assertTrue(hooks.trusted(self.store.config(), self.pin))
        self.assertIn("deploy", reason(self.tool("Bash", {"command": "./deploy.sh"})))
        self.assertIn("deploy", "\n".join(cli.rule_lines(self.store.config())))
        cli.remove_rule(self.store, self.store.config(), seed, 0)
        self.assertIsNone(self.tool("Bash", {"command": "./deploy.sh"}))

    def test_a_new_code_replaces_the_old_one_everywhere(self):
        cli.change_code(self.store, self.store.config(), "fresh8Code")
        config = self.store.config()
        self.assertIsNone(approve.check(CODE, config["key"]))
        self.assertTrue(approve.check("fresh8Code", config["key"]))
        with open(self.settings_path) as f:
            self.assertIn("--key " + approve.fingerprint(config["key"]), f.read())
        # a session that was open before the change still carries the old fingerprint: it stays locked
        self.assertIn("changed without the user's code", reason(self.tool(GEN, {"prompt": "a cat"})))

    def test_uninstall_takes_the_hooks_out_and_keeps_the_rest(self):
        with open(self.settings_path) as f:
            data = json.load(f)
        data["model"] = "opus"
        with open(self.settings_path, "w") as f:
            json.dump(data, f)
        seed = approve.check(CODE, self.config["key"])
        cli.remove(self.store, self.config, seed, self.config["settings"])
        with open(self.settings_path) as f:
            self.assertEqual(json.load(f), {"model": "opus"})
        self.assertTrue(hooks.trusted(self.store.config(), None))
        cli.remove(self.store, self.store.config(), seed, [], purge=True)
        self.assertFalse(os.path.exists(self.store.home))

    def test_revoke(self):
        self.say("approve " + CODE)
        self.assertEqual(cli.revoke(self.store), 1)
        self.assertIsNotNone(self.tool(GEN, {"prompt": "a cat"}))

    def test_a_used_up_approval_is_not_in_force(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        self.assertIn("Approvals in force: 1", cli.status_lines(self.store))
        self.assertIsNone(self.tool(GEN, {"prompt": "a cat"}))
        self.assertIn("Approvals in force: 0", cli.status_lines(self.store))
        self.assertEqual(cli.revoke(self.store), 0)

    def test_log_names_events_and_never_a_code(self):
        self.tool(GEN, {"prompt": "a cat"})
        self.say("approve " + CODE)
        lines = "\n".join(cli.log_lines(self.store, 20))
        self.assertIn("stopped", lines)
        self.assertIn("approved", lines)
        self.assertNotIn(CODE, lines)


class LauncherTest(Installed):
    """The installed copy, run the way Claude Code runs it."""
    folder = "gate home שער"   # a space and non-ASCII letters in the path: the hook line must survive a shell

    def run_hook(self, payload, pin=None):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        argv = [sys.executable, self.store.launcher, "hook", "--home", self.store.home, "--key", pin or self.pin]
        return subprocess.run(argv, input=raw, capture_output=True, timeout=60)

    def test_tool_call(self):
        done = self.run_hook({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": GEN, "tool_input": {"prompt": "חתול"}})
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        done.stdout.decode("ascii")
        self.assertEqual(json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        done = self.run_hook({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Read", "tool_input": {}})
        self.assertEqual((done.returncode, done.stdout), (0, b""))

    def test_the_hook_line_survives_a_shell(self):
        line = settings.command(sys.executable, self.store.launcher, self.store.home, self.pin)
        payload = {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": GEN, "tool_input": {}}
        done = subprocess.run(line, shell=True, input=json.dumps(payload).encode(), capture_output=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        self.assertIn("needs the user's approval", reason(json.loads(done.stdout)))
        with self.assertRaises(ValueError):
            settings.command(sys.executable, '/tmp/a"b/gate.py', "/tmp/a", self.pin)
        with self.assertRaises(ValueError):
            settings.command(sys.executable, "/tmp/$(id)/gate.py", "/tmp/a", self.pin)

    def test_a_crash_blocks_a_tool_call_and_lets_a_prompt_through(self):
        self.assertEqual(self.run_hook(b'{"hook_event_name": "PreToolUse", broken').returncode, 2)
        self.assertEqual(self.run_hook(b"not json at all").returncode, 0)

    @unittest.skipUnless(os.name == "posix", "the fallback is a shell idiom")
    def test_a_python_that_is_gone_blocks_tool_calls_only(self):
        gone = os.path.join(self.tmp.name, "no-python-here")
        line = settings.command(gone, self.store.launcher, self.store.home, self.pin, closed=True)
        self.assertEqual(subprocess.run(line, shell=True, capture_output=True).returncode, 2)
        line = settings.command(gone, self.store.launcher, self.store.home, self.pin)
        self.assertNotIn(subprocess.run(line, shell=True, capture_output=True).returncode, (0, 2))
        self.assertTrue(os.path.isfile(cli.stable_python()))

    def test_typed_code_is_masked_in_the_session_log(self):
        patcher_was = self.scrub   # the launcher runs in its own process: the real helper is used there
        self.assertIsNotNone(patcher_was)
        log = os.path.join(self.tmp.name, "session.jsonl")
        with open(log, "w") as f:
            f.write(json.dumps({"type": "queue-operation", "content": "approve " + CODE}) + "\n")
        size = os.path.getsize(log)
        done = self.run_hook({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "transcript_path": log,
                              "prompt": "approve " + CODE})
        self.assertEqual(json.loads(done.stdout)["decision"], "block")
        with open(log, "a") as f:   # what Claude Code writes after the hook has answered
            f.write(json.dumps({"type": "system", "content": "Original prompt: approve " + CODE}) + "\n")
        deadline = time.time() + 5
        while time.time() < deadline:
            with open(log) as f:
                text_now = f.read()
            if CODE not in text_now:
                break
            time.sleep(0.1)
        self.assertNotIn(CODE, text_now)
        self.assertIn("approve *********", text_now)
        self.assertEqual(len(text_now.splitlines()[0]) + 1, size)
        self.assertEqual(len(self.store.state()["approvals"]), 1)

    def test_a_code_typed_on_its_own_is_held_back_and_masked_in_the_session_log(self):
        log = os.path.join(self.tmp.name, "session.jsonl")
        with open(log, "w") as f:
            f.write(json.dumps({"type": "tool", "content": "made %s.png" % CODE}) + "\n")
            f.write(json.dumps({"type": "queue-operation", "content": CODE}) + "\n")
        done = self.run_hook({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "transcript_path": log,
                              "prompt": CODE})
        self.assertIn("one word that looks like a code", json.loads(done.stdout)["reason"])
        deadline = time.time() + 5
        while time.time() < deadline:
            with open(log) as f:
                rows = [json.loads(line)["content"] for line in f]
            if rows[1] != CODE:
                break
            time.sleep(0.1)
        self.assertEqual(rows, ["made %s.png" % CODE, "*" * len(CODE)])
        self.assertEqual(self.store.state().get("approvals", []), [])


class TextTest(unittest.TestCase):
    def test_every_sentence_the_code_asks_for_exists(self):
        package = os.path.join(ROOT, "approval_gate")
        asked = set()
        for name in ("hooks.py", "cli.py"):
            with open(os.path.join(package, name), encoding="utf-8") as f:
                asked |= set(re.findall(r'\bt\("([a-z_]+)"', f.read()))
        self.assertGreater(len(asked), 40)
        self.assertEqual(sorted(key for key in asked if key not in text.TEXT and not key.endswith("_")), [])
        for name in rules.CATEGORIES:
            self.assertIn("cat_" + name, text.TEXT)
        for key, sentence in text.TEXT.items():
            fields = {field for _, field, _, _ in string.Formatter().parse(sentence) if field}
            self.assertEqual(text.t(key, **dict.fromkeys(fields, "x")).count("{"), 0, key)


if __name__ == "__main__":
    unittest.main()
