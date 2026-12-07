# Changelog

## Unreleased

Found by installing 0.1.0 on a real machine and approving from the Claude Code desktop app.

- A right code is answered with `✓ APPROVED.` and a line saying that the held-back message is not an error. The desktop app shows the answer under the title "A hook blocked your prompt", which read as a failure.
- A message that is the approval word followed by something that is not a code (no space after the word, or a keyboard set to another alphabet) is held back and explained. Before, it went on to the model with the code in it. It is not counted as a wrong code, and what was stopped keeps waiting.
- A message that is a single run of 8 to 64 letters and digits is held back too, because it may be the code typed without the word. In the session log it is masked only where it is the whole message.
- With several approvals in force, the model is told about all of them, not only the last one.
- The answer to a right code warns against sending Claude a screenshot that shows the approval message.
- The installer says that nothing is installed until its last line, answers a wrong entry in a visible line with a warning not to type the code there, and says in its last lines what an approval looks like in Claude Code.
- README: what the gate's answer looks like, the screenshot warning, and a corrected note about sessions that were already open.

## 0.1.0

First version.

- Two Claude Code hooks: one decides on every tool call, one reads every typed message for an approval.
- Five built-in categories (`spend`, `buy`, `api`, `publish`, `delete`), each off, word + code, or always locked.
- The owner's own rules for tool names, shell commands and click descriptions.
- Approvals signed with a key made from the owner's code. The folder keeps the public half only.
- An approval covers the exact calls that were stopped, once each, for 15 minutes, in one session.
- The gate's folder and its hooks are closed to the agent's tools, and open sessions warn when the hooks leave the settings file.
- Terminal commands: `install`, `status`, `approve`, `revoke`, `rule`, `set-code`, `log`, `uninstall`.

### Found in review before release

Before release, a review pass had one job: get a gated call past the gate. It found the problems below. Each one is fixed and has a test in `tests/test_gate.py`.

Ways past a check:

- A hook line that was made harmless still counted as the gate's hook: `true || ` in front of it, another program in place of Python, a one-second timeout, an added `async` or `if` key. Hook lines are now compared with the exact lines the gate wrote.
- `disableAllHooks` written with an escaped letter (`"disableAllHooks"`) was not seen. The settings text is now read as JSON.
- A shell command could rewrite a settings file (`sed -i`, `mv`, a redirection). A shell command that names a Claude Code settings file and can write is now refused.
- The gate's folder and the settings path were compared with exact case, so `~/.APPROVAL-GATE` passed on macOS and Windows, where it is the same folder.
- Tool names written in camelCase (`generateImage`, `sendEmail`, `deleteFile`) matched no category.
- A batch tool that carries several clicks was read only at its top level, so a "Buy now" click inside it passed.
- `git -C dir push`, `git -c name=value push`, `rm --recursive --force` and `rm file -f` matched no category.
- A very long command (about 180 KB) kept two patterns busy for longer than Claude Code's 30-second hook limit, after which the call went on. Every pattern now reads its input once, and the same commands take a fraction of a second.

Approvals:

- The line shown for approval left out small values such as `batch_size`, so a request for eight images read the same as a request for one. Numbers and short values are now shown.
- For a shell command, only the command text counted as part of the approved call. Other fields could change, and runs of spaces were treated as one. Every field now counts, except the description and the timeout.
- A clock set back kept an approval alive past its 15 minutes. An approval dated in the future is now ignored.
- `approve <code>x5`, with the count stuck to the code, was read as a wrong code.

The code:

- A six-character code was accepted, digits only included. The public key in the gate's folder lets a program test codes on its own, where the wrong-code lock does not count them, and a code that short can be found by trying every combination. A code is now 8 to 64 letters and digits with at least one of each, and the installer recommends 12 or more.
- After an approval message, every occurrence of the typed code was masked in the session log. A wrong code that was also an ordinary word or number elsewhere in the log was masked there too, which could break the file. A wrong code is now masked only where it follows the approval word.

Other:

- Writing the hooks through a symlinked `settings.json` replaced the link with a regular file. The file the link points to is now written.
- Python 3.8 was listed as supported and had never been run. The floor is now 3.9, the oldest version the tests run on.
