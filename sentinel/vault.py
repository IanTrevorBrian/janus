# Build encrypted token vault

import sqlite3

from cryptography.fernet import Fernet


class TokenVault:

    def __init__(self, db_path, encryption_key):

        self.db_path = db_path

        self.cipher = Fernet(encryption_key)

        self.initialize()

    def connect(self):

        return sqlite3.connect(self.db_path)

    def initialize(self):

        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS tokens (

                    token TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    pii_type TEXT NOT NULL,
                    encrypted_value BLOB NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP

                )
            """)

    def save(self, token, tenant, pii_type, value):

        encrypted = self.cipher.encrypt(
            value.encode()
        )

        with self.connect() as conn:

            conn.execute("""
                INSERT OR IGNORE INTO tokens
                (token, tenant, pii_type, encrypted_value)
                VALUES (?, ?, ?, ?)
            """, (
                token,
                tenant,
                pii_type,
                encrypted
            ))

    def retrieve(self, token, tenant):

        with self.connect() as conn:

            row = conn.execute("""
                SELECT encrypted_value
                FROM tokens
                WHERE token = ? AND tenant = ?
            """, (
                token,
                tenant
            )).fetchone()

        if row is None:
            return None

        return self.cipher.decrypt(
            row[0]
        ).decode()