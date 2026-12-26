# Detecting the PII

import re


SSN_PATTERN = re.compile(
    r"(?<!\d)"
    r"(?!000|666|9\d\d)"
    r"\d{3}-?"
    r"(?!00)\d{2}-?"
    r"(?!0000)\d{4}"
    r"(?!\d)"
)

CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
)


def luhn_check(number):

    digits = [int(char) for char in number]

    checksum = 0

    for index, digit in enumerate(reversed(digits)):

        if index % 2 == 1:

            digit *= 2

            if digit > 9:
                digit -= 9

        checksum += digit

    return checksum % 10 == 0


def detect_pii(text):

    findings = []

    # Detect SSNs first.

    for match in SSN_PATTERN.finditer(text):

        findings.append({
            "type": "SSN",
            "value": match.group(),
            "start": match.start(),
            "end": match.end()
        })

    # Detect potential credit card numbers.

    for match in CARD_PATTERN.finditer(text):

        digits = re.sub(r"\D", "", match.group())

        if 13 <= len(digits) <= 19 and luhn_check(digits):

            findings.append({
                "type": "CARD",
                "value": digits,
                "start": match.start(),
                "end": match.end()
            })

    # Remove overlapping detections.

    findings.sort(key=lambda item: item["start"])

    filtered = []

    for finding in findings:

        if not filtered or finding["start"] >= filtered[-1]["end"]:

            filtered.append(finding)

    return filtered
