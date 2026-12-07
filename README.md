# Approval Gate

A word and a code before your AI agent may spend, buy, publish or delete.

Approval Gate is a guard for [Claude Code](https://claude.com/claude-code). It stops the tool calls you choose: paid generation, purchases, paid APIs called from the shell, publishing, deleting. A stopped call runs only after you type your approval word and your personal code in the chat. The gate takes that message out before the model receives it. It never stores the code: it keeps a public key that can check an approval and cannot make one.

It is one Python program with no packages to install. You choose what it stops, and you set your own word and your own code.

![A paid call is stopped, approved with a word and a code, and runs once](docs/flow.svg)

[Try it first](#try-it-first) · [Install](#install) · [Questions](#questions) · [Limits and threat model](SECURITY.md) · [The lessons behind it](LESSONS.md)

## What it looks like

The picture is a shortened example. The tool name, the numbers and the code `tuna7Kite42x` are made up. Step by step:

1. Claude tries a call you gated. The gate stops it and tells Claude to say what it is about to run and what it costs.
2. You type your word and your code.
3. The gate answers with the action it approved. Claude Code drops your message, so Claude never receives it.
4. You type `continue`. Claude has received nothing since the stop and needs a message to go on. Any message will do.
5. The call runs, once.

The approval covers the call that was stopped. If Claude changes the request afterwards (a longer video, eight variations instead of one), the gate stops it again.

## How it differs from Claude Code's permission prompt

Claude Code already asks before a tool runs. The gate is for the calls where one key press is too little.

| | Claude Code's permission prompt | Approval Gate |
| --- | --- | --- |
| Opens with | one key press | your word and a code that only you know |
| "Don't ask again" | offered on the prompt, and then covers a tool or a command pattern | there is none: an approval covers one exact call, once, within 15 minutes |
| Changing what is asked | an allow rule or a permission mode | needs the code |
| Purchases | asked like any other call | locked by default: nothing typed in the chat opens them |

The two work together. The gate decides first, and a call it lets through still meets Claude Code's own prompt.

## Try it first

You can try the gate in a folder of its own, without touching your Claude Code settings.

```bash
python3 gate.py install --home ~/gate-trial --settings ~/gate-trial/settings.json
```

Answer the questions (Enter keeps a default) and choose a code. Then start Claude Code with the trial settings:

```bash
claude --settings ~/gate-trial/settings.json
```

In that session, ask Claude to run a command that only prints text:

```text
Run this shell command: echo api.openai.com
```

The gate stops it, because the command names a paid API. Type your word and your code, then `continue`, and the command runs. Nothing is sent anywhere and nothing is charged.

When you are done:

```bash
python3 ~/gate-trial/app/gate.py uninstall --purge
```

It asks for your code and deletes `~/gate-trial`. Everything the gate wrote was in that folder.

## Install

You need Python 3.9 or newer and Claude Code. Clone or download this repository, then, in its folder:

```bash
python3 gate.py install
```

The installer asks three things:

- **What to gate.** Each category can be off, word + code, or always locked. The table below lists them.
- **Your approval word.** One word of 2 to 20 characters, in any language. It marks a message as an approval. Claude sees the word, so it protects nothing by itself. The default is `approve`.
- **Your code**, typed twice with hidden typing: 8 to 64 English letters and digits, with at least one letter and one digit. The code is the secret. Use 12 characters or more, and not a password you use elsewhere. [SECURITY.md](SECURITY.md#guessing-the-code) explains why.

The first two answers are typed in visible lines. Type your code only where the line says that the typing is hidden. Nothing is installed until the last line reads `✓ Approval Gate is installed.`

Then it:

- copies the program to `~/.approval-gate/app`,
- saves a backup of `~/.claude/settings.json` next to it and adds two hooks to the file,
- prints where everything is.

Open a new Claude Code session afterwards. A session that was already open keeps running without the gate until it restarts. The desktop app can restart a session between two messages, so an open session there may start being gated without you doing anything.

## What you choose

| Category | What it catches | Default |
| --- | --- | --- |
| `spend` | Paid generation: tools that generate, render, upscale, clone or transcribe, and every tool of a known paid generation service that is not a lookup | word + code |
| `buy` | Purchases, payments, subscriptions, upgrades, top-ups and rentals; payment APIs called from the shell; "Buy" and "Pay" clicks in a browser tool | always locked |
| `api` | Paid AI APIs called from the shell, for example `curl` to an image or speech API | word + code |
| `publish` | Publishing, posting, sending, uploading, `git push`, deploys | off |
| `delete` | Delete, remove and trash tools, `rm -r`, `git reset --hard`, `drop table` | off |

Each category has one of three modes:

- **off**: the gate does not look at it.
- **word + code**: stopped until you approve.
- **always locked**: nothing typed in the chat opens it. You do that action yourself.

Run `python3 ~/.approval-gate/app/gate.py install` again to change the modes or the word. It asks for your code first.

### What the built-in lists know

- **Paid generation services**, matched in the name of the MCP server: Higgsfield, ElevenLabs, Suno, HeyGen, Runway, Replicate, Stability, Midjourney, Leonardo, Ideogram, Recraft, MiniMax, Synthesia, PlayHT, Murf, OpenAI, fal, Luma, Pika, Veo, Sora, Udio, Kling.
- **Paid AI APIs in a shell command**: OpenAI, Anthropic, ElevenLabs, Replicate, fal, Stability, Runway, Luma, HeyGen, D-ID, MiniMax, Together, Groq, Mistral, Cohere, OpenRouter, Google Gemini and Vertex AI, Deepgram, AssemblyAI, xAI, Perplexity, DeepSeek, Higgsfield, Suno, Amazon Bedrock.
- **Payment APIs in a shell command**: Stripe, PayPal, Square, Wise, Coinbase, Binance.

Tool names are read in `snake_case`, `kebab-case` and `camelCase`. The lists are in `approval_gate/rules.py`. A service that is missing takes one rule of your own, or a pull request.

### Your own rules

The built-in categories are patterns over tool names, shell commands and click descriptions. They cannot see what a script does inside. If `npm run voice` calls a paid service on your machine, add a rule for that command:

```bash
python3 ~/.approval-gate/app/gate.py rule add --target bash --pattern 'npm run (voice|music)' --mode approve --label "voice and music scripts"
```

```bash
python3 ~/.approval-gate/app/gate.py rule add --target tool --pattern '^mcp__billing__send_invoice$' --mode lock --label "invoices"
```

```bash
python3 ~/.approval-gate/app/gate.py rule add --target tool --pattern '^mcp__paidservice__transactions$' --mode free
```

- `--target tool` matches a tool's full name. `bash` matches the shell command a tool is about to run. `click` matches what a browser tool says it is about to click.
- `--mode free` exempts a call. A `free` rule wins over everything. After it, `lock` wins over `approve`.
- A pattern is a regular expression. Upper and lower case are treated alike.
- `rule list` shows your rules, `rule remove 2` deletes the second one.

## Approving

Type the approval as a message of its own:

| You type | What it covers |
| --- | --- |
| `approve <code>` | Exactly the calls that were stopped since your last message, once each |
| `approve <code> x5` | Up to five calls of the tools that were stopped (the most is 20) |
| `approve <code>` with nothing stopped yet | The next call that needs approval, whatever it is (`x3`: the next three) |

- An approval is valid for 15 minutes, in the session where you typed it. It also covers a subagent that session starts.
- An approval is used up when the gate lets its call through. To run the same call twice, approve it twice or add `x2`. If something else then stops the call (Claude Code's own permission prompt, another hook), the approval is still spent.
- With nothing stopped yet, you approve a call you have not seen. Approving after a stop is the safer habit.
- The gate answers with what was approved. Read that line: it is the record of what you allowed.
- Five wrong codes within 15 minutes shut the gate for 15 minutes.
- `python3 ~/.approval-gate/app/gate.py revoke` cancels the approvals that are still in force.

### What the answer looks like

The gate holds your approval message back, so Claude Code reports it as stopped by a hook. The desktop app shows a card titled "A hook blocked your prompt" for a right code as well as for a wrong one. Read the line under the title:

| The line starts with | What it means |
| --- | --- |
| `✓ APPROVED.` | The approval is in force. Tell Claude to continue. |
| `✗ Approval Gate: wrong code` | The code was not yours. Five of these within 15 minutes shut the gate for 15 minutes. |
| `✗ Approval Gate: this is not an approval` | The word was followed by something that is not a code: no space after the word, or a keyboard set to another alphabet. The message is held back and is not counted as a wrong code. |
| `✗ Approval Gate: this message is one word that looks like a code` | The message was a single run of 8 to 64 letters and digits. It may be your code without the word, so it is held back too. If it was an ordinary message, send it again with another word next to it. |

The last two rows apply to a message that is that and nothing else. Your code inside a longer sentence, without the approval word in front of it, still reaches Claude.

### What happens to the message with your code

The gate reads the message before the model does and blocks it, so Claude never receives it. Claude Code still prints the blocked message back on screen and writes it into the session's log file. Right after the message the gate overwrites the code in that log with asterisks. A mistyped code is masked too, where it follows your approval word, and so is a run that was held back on its own, where it is the whole message. The copy on screen stays until you clear or close the window. A screenshot of the chat shows it too: do not send Claude one that includes your approval message.

To leave no copy at all, approve from a terminal:

```bash
python3 ~/.approval-gate/app/gate.py approve
```

It lists what is waiting, asks for the code with hidden typing, and answers with what was approved.

## What is stored

Everything is in `~/.approval-gate`:

- `config.json`: your choices and a public key, sealed with a signature made from your code. An edit made without the code no longer verifies, and the gate then locks every gated action.
- `state.json`: the approvals in force (each one is signed), the calls waiting for approval, and the wrong-code counter.
- `log.jsonl`: what was stopped and what passed. Never a prompt, never a code.
- `app/`: the program.

Your code is stretched with PBKDF2-HMAC-SHA256 (tuned to about a third of a second on your machine, at least 600,000 rounds) into an Ed25519 signing key. Only the public half is kept. Files on disk can check an approval. They cannot make one.

## Commands

All of them are `python3 ~/.approval-gate/app/gate.py <command>`.

| Command | What it does |
| --- | --- |
| `install` | Set the gate up, or change what it gates, the word or the code. `--settings FILE` puts the hooks in another settings file |
| `status` | What is gated, whether the hooks are in place, approvals in force |
| `approve [-n 5]` | Approve a stopped action from the terminal |
| `revoke` | Cancel approvals that are still in force |
| `rule list`, `rule add`, `rule remove N` | Your own rules. `rule add` takes `--target`, `--pattern`, `--mode` and `--label` |
| `set-code` | Change your code |
| `log [-n 30]` | What the gate stopped and let through |
| `uninstall [--purge]` | Take the hooks out of the settings; `--purge` also deletes the folder |
| `version` | Print the version |

Commands that change the gate ask for your code and are meant for a terminal of your own. A gate installed in another folder (`install --home FOLDER`) is run through the copy in that folder: `python3 FOLDER/app/gate.py status`.

`status` after a fresh install:

```text
Approval Gate 0.1.0  (/Users/you/.approval-gate)
Settings sealed with your code: yes
Approval word: approve
  Paid generation: images, video, voice and music that spend credits: word + code
  Money: purchases, payments, subscriptions, upgrades and top-ups: always locked
  Paid AI services called from the shell: word + code
  Publishing, uploading and sending: off
  Deleting: off
No rules of your own.
Hooks registered in /Users/you/.claude/settings.json: yes
Approvals in force: 0
Actions waiting for approval: 0
```

`log` after the example at the top, a longer video that was stopped, and an attempt to buy credits (session ids shortened here):

```text
2026-12-07 00:27:32  stopped  session=4f1c  tool=mcp__videotool__generate_video  what=generate_video: a red bicycle on a beach [duration=8]  category=spend
2026-12-07 00:27:33  approved  session=4f1c  kind=exact  uses=1  what=generate_video: a red bicycle on a beach [duration=8]
2026-12-07 00:27:33  passed  session=4f1c  tool=mcp__videotool__generate_video  what=generate_video: a red bicycle on a beach [duration=8]  category=spend
2026-12-07 00:27:33  stopped  session=4f1c  tool=mcp__videotool__generate_video  what=generate_video: a red bicycle on a beach [duration=16]  category=spend
2026-12-07 00:27:33  locked  session=4f1c  tool=mcp__shop__purchase_credits  what=purchase_credits [amount=100]  category=buy
```

## Questions

**I forgot my code.** There is no way to recover it, because it is not stored. Remove the gate by hand and install it again: open `~/.claude/settings.json`, delete the two hook entries whose command runs `gate.py hook`, delete the folder `~/.approval-gate`, and run `install`.

**Where does it work?** It was run with Claude Code in the terminal, in non-interactive mode (`claude -p`), and in the desktop app on macOS. Claude Code's documentation says hook events fire the same way in the interactive terminal and the IDE extensions. The gate was not run there yet, so how each of them shows a blocked approval message is not known. Cloud sessions (Claude Code on the web) do not read `~/.claude/settings.json`, and the gate does not cover them.

**Does it cover subagents?** Yes. In a live session a subagent's call was stopped like any other. After an approval typed in the main chat, the same call from a new subagent ran.

**What about bypass mode (`--dangerously-skip-permissions`)?** Not tested. Claude Code's permissions page says a hook's block comes before the permission rules are evaluated. It does not say so for bypass mode in particular.

**And `claude -p` in a script, with nobody at the keyboard?** The hooks run there. A gated call is stopped, and the run reports the stop. Nobody can approve inside a one-shot run.

**Claude says it can no longer change my settings file from the shell.** That is the gate. A shell command that names a Claude Code settings file and can write is refused, because the gate cannot know what the command leaves in the file. This includes a command that reads the file and redirects its output elsewhere. The Edit and Write tools still work on the file, and the gate checks that its hooks stay in place.

**Does it slow Claude down?** Each tool call starts one short Python process. On the test machine that takes about 40 milliseconds.

**Does it send anything anywhere?** No. The program opens no network connection, and the tests pass with the network blocked.

**Can Claude switch it off?** The ordinary routes are refused: the gate's folder, its hooks in the settings file, shell commands that rewrite that file. An agent that sets out to remove the gate with a script of its own can do it, because it runs with your account. Sessions that are open when the hooks change show a warning. [SECURITY.md](SECURITY.md) has the full list.

**How much code is it?** About 2,000 lines of Python in `approval_gate/`, standard library only, and about 950 lines of tests.

## Limits

The full list is in [SECURITY.md](SECURITY.md). The short version:

- **It is a seatbelt.** The agent runs with your user account, so an agent that sets out to remove the gate can do it, for example with a script that rewrites the gate's files. The gate makes the ordinary routes fail and makes tampering visible. It does not make tampering impossible.
- **It sees names and commands.** A paid call made from inside a script is invisible until you add a rule for the command that starts the script.
- **Browser clicks** are caught only when the tool describes the click in words. The built-in words are English and Hebrew. For another language, add a `click` rule.
- **A short or guessable code can be found** by a program that reads the gate's folder and tries codes on its own. Use 12 characters or more.
- **The copy on screen** of a typed code is outside the gate's reach.
- **Claude Code only.** Other agents need their own hooks.

## Uninstall

```bash
python3 ~/.approval-gate/app/gate.py uninstall
```

It asks for your code, removes its two hooks from the settings file, and keeps a backup of the file as it was. Add `--purge` to delete `~/.approval-gate` as well. Close open Claude Code sessions afterwards: they still carry the old hooks.

If the folder was deleted by hand and Claude Code now blocks every tool call, open `~/.claude/settings.json` and delete the two hook entries whose command runs `gate.py hook`.

## Tests

```bash
python3 -m unittest discover -s tests
```

[CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs. [CHANGELOG.md](CHANGELOG.md) lists what a review found before release.

## Status

Version 0.1.0 (first release).

- Tested on macOS with Python 3.9, 3.11 and 3.15, and Claude Code 2.1.337.
- Run in live Claude Code sessions, in non-interactive mode (`claude -p`, several messages in a row):
  - A stand-in paid tool that costs nothing. The agent's call was stopped and the tool did not run. The approval message was blocked and recorded, and the code was masked in the session log. The same call then ran once. A further call was stopped again.
  - The trial route above, from the interactive installer to `uninstall --purge`.
  - A subagent's call. It was stopped, and after an approval typed in the main chat the same call from a new subagent ran.
- Run in the Claude Code desktop app on macOS, with version 0.1.0: a gated shell command was stopped, a wrong code was refused, each right code let one call through, and the next call was stopped again. The changes that came out of that run are in the changelog. They are covered by the unit tests and were not yet run in the app.
- Not yet tested: the interactive terminal and the IDE extensions, including how each shows a blocked approval message. Bypass mode.
- Linux should work and was not tested. Windows was not tested.

## License

MIT. See [LICENSE](LICENSE).
