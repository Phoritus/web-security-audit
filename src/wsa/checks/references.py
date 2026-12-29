"""Links to the current OWASP pages, checked on 2026-12-29."""

TOP_10 = "https://top10.owasp.org/2025/"
WSTG = "https://wstg.owasp.org/latest/"

ACCESS_CONTROL = f"{TOP_10}A01_2025-Broken_Access_Control/"
MISCONFIGURATION = f"{TOP_10}A02_2025-Security_Misconfiguration/"
SUPPLY_CHAIN = f"{TOP_10}A03_2025-Software_Supply_Chain_Failures/"
CRYPTOGRAPHY = f"{TOP_10}A04_2025-Cryptographic_Failures/"
INJECTION = f"{TOP_10}A05_2025-Injection/"
INTEGRITY = f"{TOP_10}A08_2025-Software_or_Data_Integrity_Failures/"
ERROR_HANDLING = f"{TOP_10}A10_2025-Mishandling_of_Exceptional_Conditions/"


def wstg(page: str) -> str:
    return f"{WSTG}{page}"
