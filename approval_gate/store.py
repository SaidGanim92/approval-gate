"""The gate's files: config (the owner's choices and the public key), state (approvals and counters), log."""
import contextlib
import json
import os
import time

DEFAULT_HOME = os.path.join(os.path.expanduser("~"), ".approval-gate")


class Store:
    def __init__(self, home=None):
        self.home = os.path.abspath(home or DEFAULT_HOME)
        self.config_path = os.path.join(self.home, "config.json")
        self.state_path = os.path.join(self.home, "state.json")
        self.log_path = os.path.join(self.home, "log.jsonl")
        self.launcher = os.path.join(self.home, "app", "gate.py")

    def _read(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write(self, path, data):
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def config(self):
        """The owner's config, or None when it is missing or unreadable."""
        return self._read(self.config_path)

    def save_config(self, data):
        self._write(self.config_path, data)

    def state(self):
        return self._read(self.state_path) or {}

    def save_state(self, data):
        self._write(self.state_path, data)

    @contextlib.contextmanager
    def locked(self):
        """One hook at a time reads and writes the state (tool calls can run in parallel)."""
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        path = os.path.join(self.home, "lock")
        try:
            import fcntl
        except ImportError:  # Windows: an exclusive file stands in for flock
            fcntl = None
        if fcntl:
            with open(path, "a") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)
            return
        deadline = time.time() + 10
        while True:
            try:
                handle = os.open(path + ".x", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                if time.time() > deadline:  # a holder that died: take over
                    with contextlib.suppress(OSError):
                        os.remove(path + ".x")
                    deadline = time.time() + 10
                time.sleep(0.05)
        try:
            yield
        finally:
            os.close(handle)
            with contextlib.suppress(OSError):
                os.remove(path + ".x")

    def log(self, event, **fields):
        """One line per event. Never holds a prompt or a code."""
        row = {"at": int(time.time()), "event": event}
        row.update({k: v for k, v in fields.items() if v not in (None, "")})
        try:
            os.makedirs(self.home, mode=0o700, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def log_rows(self, count):
        try:
            with open(self.log_path, encoding="utf-8") as f:
                lines = f.readlines()[-count:]
        except OSError:
            return []
        rows = []
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append(row)
        return rows
