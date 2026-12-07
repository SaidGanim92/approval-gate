"""Every sentence the gate says."""

TEXT = {
    "name": "Approval Gate",
    "deny_need": "Approval Gate: this action ({label}) needs the user's approval and none is in force. Stop: do not retry and do not "
                 "look for another route. Tell the user exactly what you are about to run. When it costs money, also say what it "
                 "costs and what the balance is, if you can check them for free. Then ask them to type in the chat themselves, as "
                 "a message of its own, the word {word} followed by their personal code. Do not show an example of such a "
                 "message. If you are about to run several actions of this kind, say how many: they can add that number after "
                 "the code, written like x5. "
                 "You never see the code: do not ask them to give it to you, do not guess it and do not look for it.",
    "deny_mismatch": "Approval Gate: the approval in force was given for a different action ({approved}). This call is not that "
                     "action, so it is blocked. Stop, tell the user what changed, and ask for a new approval: {word} followed by "
                     "their personal code.",
    "deny_again": "Approval Gate: this exact action was approved once and has already passed. Running it again needs a new "
                  "approval. Stop, tell the user, and ask them to type in the chat themselves, as a message of its own: {word} "
                  "followed by their personal code.",
    "deny_locked": "Approval Gate: this action ({label}) is locked on this machine and cannot be approved from the chat. "
                   "Stop and tell the user that only they can do it themselves.",
    "deny_self": "Approval Gate: the gate's own files and settings are closed to tools. Stop.",
    "deny_settings": "Approval Gate: a shell command that can change one of Claude Code's settings files is closed to tools, "
                     "because such a change can switch the gate off. Stop: do not look for another route. A command that only "
                     "reads the file is allowed. To change a setting, use the Edit or Write tool: the gate checks that its "
                     "hooks stay in place.",
    "deny_tampered": "Approval Gate: the gate's own settings were changed without the user's code, or are missing. Every "
                     "sensitive action is therefore locked and cannot be approved from the chat. Stop and tell the user to "
                     "run in their own terminal: {cmd} install (if they changed the code themselves a moment ago, a new "
                     "session is enough).",
    "deny_error": "Approval Gate could not check this call, so it was blocked. Stop and tell the user.",
    "ok_exact": "✓ APPROVED. Approval Gate: one action approved: {what}",
    "ok_exact_many": "✓ APPROVED. Approval Gate: the {n} actions that were stopped are approved, once each: {what}",
    "ok_tool": "✓ APPROVED. Approval Gate: up to {n} actions approved for: {what}",
    "ok_any": "✓ APPROVED. Approval Gate: the next {n} actions that need approval are approved. Nothing had been stopped yet, so "
              "this approval is not tied to a specific action.",
    "ok_any_one": "✓ APPROVED. Approval Gate: the next action that needs approval is approved. Nothing had been stopped yet, so "
                  "this approval is not tied to a specific action.",
    "ok_until": "Valid until {time}.",
    "ok_unseen": "This is not an error. Your message was held back on purpose, and your code did not reach Claude.",
    "ok_next": "Now type in the chat: continue",
    "ok_next_any": "Now tell Claude in the chat what to do.",
    "ok_screen": "Your message may still be on your screen. Do not send Claude a screenshot that shows it.",
    "wrong": "✗ Approval Gate: wrong code (attempt {n} of {max}). The message did not reach Claude.",
    "slip_near": "✗ Approval Gate: this is not an approval, and it did not reach Claude. An approval is the word {word}, a space, "
                 "and then your code. Check that there is a space after the word and that the keyboard types English letters, "
                 "then type it again. This was not counted as a wrong code.",
    "slip_lone": "✗ Approval Gate: this message is one word that looks like a code, so it did not reach Claude. To approve, type "
                 "the word {word}, a space, and then your code. If it was an ordinary message, send it again with another word "
                 "next to it.",
    "lockedout": "✗ Approval Gate: too many wrong codes. The gate is shut until {time} and accepts no approval until then. "
                 "The message did not reach Claude.",
    "failed": "✗ Approval Gate ran into an error and did not check this message, so it was not sent to Claude. Try again.",
    "prompt_tampered": "✗ Approval Gate: the gate's settings were changed without your code, or are missing, so it accepts no "
                       "approvals. The message did not reach Claude.\nRun in your terminal: {cmd} install\n"
                       "If you changed the code yourself a moment ago, a new session is enough.",
    "context": "Approval Gate: the user typed a valid approval. Approved: {what}. Valid until {time}. "
               "Run exactly that, and nothing else that needs approval.",
    "context_many": "Approval Gate: the user typed {n} valid approvals. Approved in all: {what}. The first of them runs out at "
                    "{time}. Run exactly that, and nothing else that needs approval.",
    "what_exact": "exactly this: {what}",
    "what_tool": "up to {n} actions of {what}",
    "what_any": "the next {n} action(s) that need approval",
    "tamper": "⚠ Approval Gate: the gate's hooks are no longer registered in Claude Code's settings ({path}). New sessions will "
              "run without the gate. To put them back, run in your terminal: {cmd} install",
    "cat_spend": "Paid generation: images, video, voice and music that spend credits",
    "cat_buy": "Money: purchases, payments, subscriptions, upgrades and top-ups",
    "cat_api": "Paid AI services called from the shell",
    "cat_publish": "Publishing, uploading and sending",
    "cat_delete": "Deleting",
    "mode_off": "off",
    "mode_approve": "word + code",
    "mode_lock": "always locked",
    "mode_free": "exempt",
    "tty": "Run this command in your own terminal, not through Claude.",
    "install_title": "Approval Gate: install",
    "install_intro": "A few questions follow. Nothing is installed until this window shows the line: ✓ Approval Gate is installed.",
    "modes_help": "What should be gated? On each line: 1 = word + code, 2 = always locked, 0 = off. Enter keeps the value in brackets.",
    "modes_bad": "Type 0, 1 or 2, or press Enter. This line is visible: do not type your code here. If you just did, choose a "
                 "different code, and do not paste this window's text into a chat.",
    "ask_word": "Approval word (a plain word that Claude may see, not your code) [{default}]: ",
    "word_bad": "One word, no spaces, 2 to 20 characters.",
    "ask_code": "New personal code (8 to 64 English letters and digits, at least one of each; typing is hidden): ",
    "ask_again": "Again, to confirm: ",
    "ask_current": "Current code (typing is hidden): ",
    "code_shape": "The code needs 8 to 64 characters: English letters and digits only.",
    "code_mix": "The code needs at least one letter and at least one digit.",
    "code_differs": "The two entries differ.",
    "code_wrong": "Wrong code.",
    "code_weak": "Note: a program that can read the gate's files can try codes against them without the gate noticing. "
                 "A longer code takes longer to find: 12 characters or more is better. To change it later: set-code.",
    "code_saved": "✓ Code set. Only a key for checking it is stored, not the code.",
    "settings_bad": "The settings file {path} is not valid JSON. It was left untouched.",
    "path_bad": "Cannot install in {path}: the path holds a character that cannot be quoted safely (a quote, $ or `). Pick another folder with --home.",
    "installed": "✓ Approval Gate is installed.\n  Folder: {home}\n  Claude Code settings: {settings}\n  Settings backup: {backup}\n  Approval word: {word}\n"
                 "Open a new Claude Code session so the hooks load.\nTo approve an action, type in the chat, as a message of its own: "
                 "the word {word}, a space, and your code.\nClaude Code shows that message as blocked by a hook. When the line "
                 "under it starts with ✓, the approval worked.",
    "installed_nohooks": "✓ Approval Gate is set up in {home}. The hooks were not registered in Claude Code's settings.",
    "uninstalled": "✓ The hooks were removed from the settings ({settings}). Backup: {backup}",
    "purged": "✓ The folder {home} was deleted.",
    "not_installed": "Approval Gate is not installed in {home}.",
    "unsealed": "The gate's settings in {home} were changed without the code. To set it up again: {cmd} install",
    "restart": "Claude Code sessions that are already open keep the old settings. Close them and open new ones.",
    "ask_change_code": "Change the code? [y/N]: ",
    "revoked": "✓ {n} approval(s) that were in force are cancelled.",
    "revoked_none": "No approval is in force.",
    "status_seal": "Settings sealed with your code: {value}",
    "status_hooks": "Hooks registered in {settings}: {value}",
    "status_word": "Approval word: {value}",
    "status_lock": "The gate is shut until {time} after wrong codes.",
    "status_live": "Approvals in force: {n}",
    "status_pending": "Actions waiting for approval: {n}",
    "yes": "yes", "no": "no",
    "rules_title": "Your own rules:",
    "rules_none": "No rules of your own.",
    "rule_bad": "The pattern is not a valid regular expression: {error}",
    "rule_added": "✓ Rule added.",
    "rule_removed": "✓ Rule removed.",
    "rule_missing": "There is no rule with that number.",
    "nothing_pending": "No action is waiting for approval.",
    "pick_pending": "Which session to approve? Number: ",
    "log_empty": "The log is empty.",
    "ev_approved": "approved", "ev_used": "passed", "ev_blocked": "stopped", "ev_locked": "locked",
    "ev_wrong_code": "wrong code", "ev_locked_out": "lockout", "ev_self": "reached for the gate", "ev_tamper": "hooks removed",
    "ev_error": "error", "ev_installed": "installed", "ev_uninstalled": "uninstalled", "ev_code_set": "code set", "ev_rules": "rules changed",
    "ev_tampered": "settings changed without the code", "ev_revoked": "approvals cancelled", "ev_slip": "not an approval",
}

DEFAULT_WORD = "approve"


def t(key, **values):
    template = TEXT.get(key, key)
    return template.format(**values) if values else template
