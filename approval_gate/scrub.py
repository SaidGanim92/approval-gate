"""Hide a typed code in the session log.

Claude Code writes a stopped prompt into the session's log file (and prints it back on screen), so an
approval typed in the chat would stay on disk in plain text. Right after an approval the gate starts a
short-lived helper that masks the code in the rows written around that moment. The mask has the same
length as the code, so nothing else in the file moves.

Known limit: other copies (the screen, an app's own history) are out of reach. `gate.py approve` in a
terminal leaves no copy at all.
"""
import json
import os
import re
import subprocess
import sys
import time

MARGIN = 65536   # how far before the prompt's hook the helper looks (the queued prompt is written first)
SECONDS = 6.0    # how long it keeps watching for the rows that are written after the hook returns
NEAR = 96        # an approval is the word, a separator and the code: how far before a code the word is looked for
OPENS = re.compile(rb'(?<!\\)"(?: |\\[nrt])*$')   # a quoted string starts right before, give or take blanks typed first
CLOSES = re.compile(rb'(?: |\\[nrt])*"')          # and ends right after


def marks(paths):
    """[path, offset] for each file: where the helper starts reading. A file that does not exist yet
    (the first prompt of a session) is read from its start once it appears."""
    found = []
    for path in paths:
        if isinstance(path, str) and path:
            size = os.path.getsize(path) if os.path.isfile(path) else 0
            found.append([path, max(0, size - MARGIN)])
    return found


def spellings(words):
    """An approval word the ways a log file may hold it: as typed, or with its letters written as \\uXXXX."""
    found = []
    for word in words:
        if isinstance(word, str) and word:
            found += [word.lower().encode("utf-8"), json.dumps(word.lower())[1:-1].encode("ascii")]
    return list(dict.fromkeys(found))


def once(path, start, needles, words=None, alone=False):
    """Mask the needles found from start to the end of the file. Returns how many were masked.
    words (see spellings): mask a needle only where one of these stands shortly before it. A typed code that
    was wrong may be an ordinary word, and the rest of the log has to stay as it was.
    alone: mask a needle only where it is all that a quoted string holds: a message that was nothing but it."""
    masked = 0
    try:
        with open(path, "r+b") as f:
            f.seek(start)
            data = f.read()
            for needle in sorted(needles, key=len, reverse=True):
                at = data.find(needle)
                while at != -1:
                    before = data[max(0, at - NEAR):at].lower()
                    if alone:
                        fits = OPENS.search(before) and CLOSES.match(data, at + len(needle))
                    else:
                        fits = words is None or any(word in before for word in words)
                    if fits:
                        f.seek(start + at)
                        f.write(b"*" * len(needle))
                        masked += 1
                    at = data.find(needle, at + len(needle))
    except OSError:
        pass
    return masked


def run(payload, sleep=time.sleep):
    """secrets: the typed codes. sure: those among them that are the owner's code, masked wherever they stand.
    words: the approval words; with them, the other codes are masked only where they follow one.
    whole: what was typed as a message of its own and may be the code, masked only where it is a whole message."""
    codes = [s for s in payload.get("secrets", []) if isinstance(s, str) and s]
    sure = [s for s in payload.get("sure", []) if isinstance(s, str) and s]
    words = spellings(payload.get("words") or []) or None
    anywhere = [s.encode("utf-8") for s in codes if words is None or s in sure]
    near = [s.encode("utf-8") for s in codes if words is not None and s not in sure]
    whole = [s.encode("utf-8") for s in payload.get("whole", []) if isinstance(s, str) and s]
    targets = [m for m in payload.get("marks", []) if isinstance(m, list) and len(m) == 2]
    deadline = time.time() + float(payload.get("seconds", SECONDS))
    while (codes or whole) and targets:
        for path, start in targets:
            once(path, start, anywhere)
            once(path, start, near, words)
            once(path, start, whole, alone=True)
        if time.time() >= deadline:
            break
        sleep(0.25)


def start(launcher, secrets_list, paths, seconds=SECONDS, words=None, sure=(), whole=()):
    """Start the helper in the background. The codes travel on its stdin, never on a command line."""
    targets = marks(paths)
    if not targets or not (secrets_list or whole):
        return False
    options = {"stdin": subprocess.PIPE, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "posix":
        options["start_new_session"] = True
    else:  # Windows: a process of its own, with no console
        options["creationflags"] = 0x00000008 | 0x00000200
    try:
        child = subprocess.Popen([sys.executable, launcher, "scrub"], **options)
        child.stdin.write(json.dumps({"secrets": secrets_list, "sure": list(sure), "words": list(words or []),
                                      "whole": list(whole), "marks": targets, "seconds": seconds}).encode("utf-8"))
        child.stdin.close()
    except OSError:
        return False
    return True
