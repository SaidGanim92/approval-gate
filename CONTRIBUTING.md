# Contributing

## Run the tests

```bash
python3 -m unittest discover -s tests
```

They need no network and no Claude Code. They take a few seconds.

## What a change needs

- **Standard library only.** The gate has no packages to install, and that stays. Python 3.9 is the oldest supported version.
- **A test for every rule.** A new pattern, category or check comes with a test in `tests/test_gate.py` that fails without it. For a pattern, add both sides: a call it must catch and a similar call it must leave alone.
- **Patterns read their input once.** A pattern of the form "word, anything, word" is read again from every place the first word stands, and a long command can then outlast Claude Code's 30-second hook limit. `test_a_very_long_command_or_prompt_is_read_once` shows how to check.
- **Messages live in `approval_gate/text.py`.** Plain English, written for the person or the agent who reads them. A message to the agent says what to do next.
- **When in doubt, block.** A guard that lets a call through after an error is worse than one that stops it.

## Reporting a missed or wrongly stopped call

Open an issue with the tool's full name or the shell command, and what you expected. Leave out prompts, keys and anything private. Until it is fixed, a rule of your own covers the case (see "Your own rules" in the README).

## Security problems

See [SECURITY.md](SECURITY.md). Please report a way past the gate privately.
