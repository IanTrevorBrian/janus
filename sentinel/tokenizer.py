# building the deterministic tokenizer

import hashlib
import hmac
import uuid

from sentinel.detector import detect_pii


class PIITokenizer:

    def __init__(self, vault, token_key):

        self.vault = vault

        self.token_key = token_key

    def generate_token(self, tenant, pii_type, value):

        normalized = value.replace("-", "").replace(" ", "")

        message = (
            tenant + "|" +
            pii_type + "|" +
            normalized
        ).encode()

        digest = hmac.new(
            self.token_key,
            message,
            hashlib.sha256
        ).digest()

        identifier = uuid.UUID(
            bytes=digest[:16],
            version=4
        )

        return f"<PII:{pii_type}:{identifier}>"

    def protect(self, text, tenant):

        findings = detect_pii(text)

        protected = text

        for finding in reversed(findings):

            token = self.generate_token(
                tenant,
                finding["type"],
                finding["value"]
            )

            self.vault.save(
                token,
                tenant,
                finding["type"],
                finding["value"]
            )

            protected = (
                protected[:finding["start"]]
                + token
                + protected[finding["end"]:]
            )

        return protected, [
            {
                "type": finding["type"],
                "token": self.generate_token(
                    tenant,
                    finding["type"],
                    finding["value"]
                )
            }
            for finding in findings
        ]

    def restore(self, text, tenant):

        import re

        pattern = re.compile(
            r"<PII:(SSN|CARD):"
            r"([0-9a-f-]{36})>"
        )

        def replace(match):

            token = match.group()

            original = self.vault.retrieve(
                token,
                tenant
            )

            if original is None:
                return match.group()

            return original

        return pattern.sub(replace, text)