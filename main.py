# app entry point

import os

import uvicorn

from cryptography.fernet import Fernet

from sentinel.vault import TokenVault
from sentinel.tokenizer import PIITokenizer
from sentinel.audit import AuditLogger
from sentinel.proxy import create_app


encryption_key = os.environ.get(
    "PII_VAULT_KEY"
)

token_key = os.environ.get(
    "PII_TOKEN_KEY"
)

if not encryption_key or not token_key:

    raise RuntimeError(
        "PII_VAULT_KEY and PII_TOKEN_KEY "
        "must be configured."
    )

try:

    Fernet(encryption_key.encode())

    token_key_bytes = bytes.fromhex(token_key)

    if len(token_key_bytes) < 32:
        raise ValueError("Token key must be at least 32 bytes.")

except Exception as error:

    raise RuntimeError(
        "Invalid cryptographic configuration."
    ) from error


vault = TokenVault(
    "pii_vault.db",
    encryption_key.encode()
)

tokenizer = PIITokenizer(
    vault,
    token_key_bytes
)

audit = AuditLogger(
    "reports/audit.jsonl"
)

app = create_app(
    tokenizer,
    audit
)


if __name__ == "__main__":

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8000
    )