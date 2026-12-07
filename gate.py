#!/usr/bin/env python3
"""Approval Gate: a word and a code before an AI agent may spend, buy, publish or delete.

    python3 gate.py install      set it up: what to gate, your word, your code
    python3 gate.py status       what is gated, and whether the hooks are in place
    python3 gate.py approve      approve a stopped action from the terminal
    python3 gate.py --help       everything else

Python 3.9 or newer, standard library only.
"""
import sys

if sys.version_info < (3, 9):
    sys.exit("Approval Gate needs Python 3.9 or newer.")


def _hook():
    raw = sys.stdin.buffer.read()
    try:
        from approval_gate import hooks
        return hooks.main(raw, sys.argv[2:])
    except Exception:
        # A guard that cannot run must not wave a tool call through. A prompt is let pass: it spends nothing.
        if b"PreToolUse" in raw:
            sys.stderr.write("Approval Gate could not run, so this tool call was blocked. Stop and tell the user.\n")
            return 2
        return 0


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "hook":
        return _hook()
    if command == "scrub":
        import json
        from approval_gate import scrub
        scrub.run(json.loads(sys.stdin.buffer.read().decode("utf-8")))
        return 0
    from approval_gate import cli
    return cli.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
