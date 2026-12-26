# test audit system

import json

from sentinel.audit import AuditLogger


def test_audit_chain(tmp_path):

    path = tmp_path / "audit.jsonl"

    audit = AuditLogger(path)

    audit.log({
        "event": "TOKENIZED",
        "pii_count": 2
    })

    audit.log({
        "event": "INFERENCE_COMPLETED",
        "pii_count": 2
    })

    valid, message = audit.verify()

    assert valid
    assert message == "Audit chain verified"


def test_tampering_detected(tmp_path):

    path = tmp_path / "audit.jsonl"

    audit = AuditLogger(path)

    audit.log({
        "event": "TOKENIZED"
    })

    audit.log({
        "event": "INFERENCE_COMPLETED"
    })

    records = path.read_text().splitlines()

    record = json.loads(records[0])

    record["event"] = "MODIFIED"

    records[0] = json.dumps(record)

    path.write_text("\n".join(records) + "\n")

    valid, message = audit.verify()

    assert not valid
    assert "Modified record" in message or "Broken chain" in message