# building the audit engine

import hashlib
import json
import os
import threading

from datetime import datetime, timezone
from pathlib import Path


class AuditLogger:

    def __init__(self, path):

        self.path = Path(path)

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.lock = threading.Lock()

        self.path.touch(exist_ok=True)

        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def log(self, event):

        with self.lock:

            previous_hash = "GENESIS"

            if self.path.stat().st_size > 0:

                with self.path.open("rb") as file:

                    file.seek(0, os.SEEK_END)

                    position = file.tell() - 1

                    while position >= 0:

                        file.seek(position)

                        if file.read(1) == b"\n":
                            break

                        position -= 1

                    if position >= 0:

                        file.seek(position + 1)

                    else:

                        file.seek(0)

                    last_line = file.read().strip()

                    if last_line:

                        previous_hash = json.loads(
                            last_line
                        )["hash"]

            record = {
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),

                "event": event,

                "previous_hash": previous_hash
            }

            canonical = json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":")
            )

            record["hash"] = hashlib.sha256(
                canonical.encode()
            ).hexdigest()

            with self.path.open("a") as file:

                file.write(
                    json.dumps(record) + "\n"
                )

                file.flush()

                os.fsync(file.fileno())

    def verify(self):

        previous_hash = "GENESIS"

        with self.path.open() as file:

            for line_number, line in enumerate(file, 1):

                record = json.loads(line)

                stored_hash = record.pop("hash")

                if record["previous_hash"] != previous_hash:

                    return False, f"Broken chain at line {line_number}"

                canonical = json.dumps(
                    record,
                    sort_keys=True,
                    separators=(",", ":")
                )

                expected_hash = hashlib.sha256(
                    canonical.encode()
                ).hexdigest()

                if stored_hash != expected_hash:

                    return False, f"Modified record at line {line_number}"

                previous_hash = stored_hash

        return True, "Audit chain verified"