# text tokenizer engine

from cryptography.fernet import Fernet

from sentinel.vault import TokenVault
from sentinel.tokenizer import PIITokenizer


def create_tokenizer(tmp_path):

    key = Fernet.generate_key()

    vault = TokenVault(
        str(tmp_path / "test.db"),
        key
    )

    return PIITokenizer(
        vault,
        b"A" * 32
    )


def test_ssn_tokenization(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    original = "Customer SSN: 123-45-6789"

    protected, findings = tokenizer.protect(
        original,
        "tenant_a"
    )

    assert "123-45-6789" not in protected

    assert "<PII:SSN:" in protected

    assert len(findings) == 1


def test_deterministic_tokenization(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    first, _ = tokenizer.protect(
        "SSN: 123-45-6789",
        "tenant_a"
    )

    second, _ = tokenizer.protect(
        "SSN: 123-45-6789",
        "tenant_a"
    )

    assert first == second


def test_tenant_isolation(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    first, _ = tokenizer.protect(
        "SSN: 123-45-6789",
        "tenant_a"
    )

    second, _ = tokenizer.protect(
        "SSN: 123-45-6789",
        "tenant_b"
    )

    assert first != second


def test_credit_card_tokenization(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    original = "Card: 4111 1111 1111 1111"

    protected, findings = tokenizer.protect(
        original,
        "tenant_a"
    )

    assert "4111 1111 1111 1111" not in protected

    assert "<PII:CARD:" in protected


def test_detokenization(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    original = "Customer SSN: 123-45-6789"

    protected, _ = tokenizer.protect(
        original,
        "tenant_a"
    )

    restored = tokenizer.restore(
        protected,
        "tenant_a"
    )

    assert restored == original


def test_wrong_tenant_cannot_restore(tmp_path):

    tokenizer = create_tokenizer(tmp_path)

    protected, _ = tokenizer.protect(
        "SSN: 123-45-6789",
        "tenant_a"
    )

    restored = tokenizer.restore(
        protected,
        "tenant_b"
    )

    assert restored == protected