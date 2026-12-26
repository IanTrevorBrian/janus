# Janus
### Deterministic PII Tokenization & Unmasking Proxy

Janus is a Python-based privacy middleware designed to protect sensitive personal and financial information before it reaches an AI inference service.

It replaces detected personally identifiable information (PII) with deterministic UUID-based tokens, maintains encrypted reversible mappings, and restores authorized tokens in generated responses.

## Core Features

- SSN detection and tokenization.
- Credit card detection using the Luhn algorithm.
- Deterministic HMAC-SHA256 token generation.
- Tenant-scoped tokenization.
- UUID-based replacement tokens.
- Encrypted SQLite token vault.
- Response detokenization.
- Hash-chained audit logging.
- Audit integrity verification.

## Architecture

User → PII Detection → Tokenization → Encrypted Vault → AI Inference → Detokenization → User

## Technology Stack

- Python
- FastAPI
- SQLite
- Cryptography / Fernet
- HMAC-SHA256
- Pytest

## Installation

```bash
git clone hhttps://github.com/IanTrevorBrian/janus.git

cd janus

python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt
```

## Configuration

Configure the following environment variables:

- `PII_VAULT_KEY`
- `PII_TOKEN_KEY`

Generate a Fernet key:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Generate an HMAC key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## Running

```bash
python main.py
```

The API runs locally on port 8000.

## API Endpoint

`POST /chat`

Accepts a prompt, protects sensitive information, simulates inference and restores authorized tokens.

## Testing

```bash
pytest -v
```
or

```bash
python -m pytest -v
```

## Security Design

The project uses deterministic, tenant-scoped tokenization, encrypted token storage and hash-chained audit records.

Raw PII is excluded from audit events.

## Current Limitations

- Limited PII detection coverage.
- Simulated rather than commercial LLM inference.
- Local SQLite vault.
- Local hash-chained audit storage.
- Demo tenant identification.
- No production key management or rotation.

## Future Development

- Real LLM provider integrations.
- Expanded international PII detection.
- Production-grade secrets management.
- WORM audit storage.
- Token expiration and lifecycle management.
- Secure multi-tenant deployment.
- Compliance-oriented reporting.
- Privacy performance benchmarks.

## Security Scope

This is an educational and research MVP. It does not independently establish GDPR, PCI DSS or other regulatory compliance.

## Author

Brian

## License

MIT License