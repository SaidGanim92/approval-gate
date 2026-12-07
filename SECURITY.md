# Limits and threat model

This page says what Approval Gate protects against, what it relies on, and where it stops.

## What it is for

An AI agent that spends, buys, publishes or deletes without asking. The usual causes:

- the agent wants to finish its task and takes a step you did not ask for;
- the agent reads an "approval" in a file, a web page or another agent's message and treats it as yours;
- the agent repeats a paid call, or widens it, after you approved a smaller one.

## What it relies on

1. **Your code.** The gate never stores it. It keeps a public key made from the code, so the gate is as strong as the code is hard to guess. See [Guessing the code](#guessing-the-code).
2. **Claude Code's copy of its settings.** Claude Code reads its hooks when a session starts and keeps that copy for the whole session. The gate's hook line carries a fingerprint of your key, so the fingerprint a running session uses is the one from the moment the session started.

## What holds while the gate's files are intact

- A gated call runs only with a signed approval. The signature needs the code. The files on disk hold a public key, which can check a signature and cannot make one.
- An approval is tied to a session, a time limit of 15 minutes, a number of uses, and either the exact stopped calls or the tools they used.
- An approval that was edited (more uses, a later time, another session) no longer verifies.
- The settings in `config.json` are sealed with the code. After an edit made without the code, every gated category is locked and no approval is accepted.
- A swapped key is noticed by every session that was already open: its fingerprint no longer matches.
- Five wrong codes within 15 minutes shut the gate for 15 minutes. During that time a correct code is refused too, so the answer tells a guesser nothing.
- The model does not receive the approval message.
- A guard that cannot run blocks the tool call. If Python itself is gone, the hook line blocks the call as well (macOS and Linux).

## How the gate protects itself

- Tool calls that reach into `~/.approval-gate` are refused. Reading the status and the log through the gate's own command is allowed. Paths are compared without regard to upper and lower case, because macOS and Windows disks usually treat them as the same.
- A `Write` or an `Edit` that would take the hooks out of a settings file, change a hook line, break the file, or set `disableAllHooks` is refused. A hook line counts only when it is exactly the line the gate wrote. `true ||` in front of it, another program in place of Python, a timeout under ten seconds or an added key all make it a different line.
- A shell command that names one of Claude Code's settings files and can write is refused: an editor, `sed -i`, `mv`, `cp`, `rm`, `git checkout`, a redirection. The gate cannot know what such a command leaves in the file. A command that only reads the file passes.
- When the hooks disappear from the settings file or are changed there, sessions that are still open warn you, at most once in five minutes.

## Where it stops

### The agent runs as you

Everything the gate owns is a file your user account can write. The checks above catch the direct routes: the file tools, and shell commands that name the gate's folder or a settings file. They do not catch every route. An agent that sets out to defeat the gate can:

1. run a script that changes the settings file or the gate's files without naming them in the command, for example with a path put together inside the script;
2. replace the gate's program, which the hook line runs as it is;
3. erase the record of what already passed in `state.json` and use a still-valid approval again within its 15 minutes;
4. write a "stopped call" into `state.json`, so that your next approval covers a call you never saw. The confirmation line shows what was approved. Read it;
5. after changing the settings file, wait for a new session, which starts without the gate. The session that was open when the file changed shows the warning.

A real lock needs files the agent's user cannot write: the program and its settings owned by another account, and the hooks placed in Claude Code's managed settings. This version does not do that.

### Guessing the code

The gate's folder holds a public key and a salt. A program that can read them can test codes on its own, without the gate. Each test costs about a third of a second on one processor core of the machine the gate was installed on, and graphics hardware is much faster. The five-wrong-codes lock counts only codes typed through the gate, so it does not slow this down.

Claude's tools are refused when they reach into the folder. A script the agent writes and runs is not.

What this means for your code:

- Twelve or more random letters and digits cannot be found this way.
- A dictionary word with a digit after it can be found within a day on an ordinary laptop.
- Do not use a password you use elsewhere. A found code would then be a found password.

A found code opens everything: with it a program can sign an approval or reseal the settings. `set-code` changes the code.

### It sees names, commands and click descriptions

- A paid call made from inside a script is invisible. Add a rule for the command that starts the script.
- A paid tool with an unusual name can be missed. A harmless tool of a paid service can be stopped. Both are fixed with your own rules.
- A browser click is caught only when the tool describes it in words such as "Clicks the Buy button". The built-in words are English and Hebrew. A click made by a script that runs in the page carries no description.

### Copies of a typed code

- Claude Code prints a blocked message back on screen. The gate cannot remove that.
- During the six seconds after an approval message the gate masks the code in the session log and, when the file is there, in Claude Code's prompt history. A copy that another program keeps elsewhere is out of reach.
- `gate.py approve` in a terminal leaves no copy.
- Never pass the code on a command line. It would show in the process list and in the shell history.

### Sessions on other machines

A session that runs somewhere else does not read this machine's `~/.claude/settings.json`: a cloud session (Claude Code on the web), a remote runner. The gate is not in it. If a local session can start such a session, what is done there is not gated.

### Claude Code mods

Claude Code's permissions page says that in a setup without managed settings and without a Team or Enterprise login, an installed mod can approve a call that a `PreToolUse` hook blocked. The gate's stop is such a block. This was not tested. If you install mods, check what each one does with tool calls.

### Other limits

- Hooks are a Claude Code feature. Another agent on the same machine is not covered.
- The gate decides before Claude Code's own permission prompt. Letting a call through does not skip that prompt.
- Bypass mode (`--dangerously-skip-permissions`) was not tested. Claude Code's permissions page says a hook's block comes before the permission rules are evaluated. It does not say so for bypass mode in particular.
- Claude Code cancels a hook that runs past its 30-second limit, and the call may then go on. The gate answers in about 40 milliseconds on the test machine, and its patterns read a command once however long it is.
- An approval is spent when the gate lets the call through, whether or not the call then runs.
- The log file grows without a limit. It holds one short line for each stopped or approved action.

## Reporting a problem

Please report a way past the gate privately. On the repository page, open Security and choose "Report a vulnerability". If that button is not there, open an issue that asks for a private contact and leave the details out. Describe the route, and wait for a fix before publishing a working exploit.

A missed call or a call stopped by mistake is an ordinary issue. [CONTRIBUTING.md](CONTRIBUTING.md) says what to include.
