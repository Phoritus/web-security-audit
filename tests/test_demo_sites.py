"""Scans both demo sites and compares every status with the planted problems."""

import importlib.util
import threading
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import trustme

from wsa.config import Config
from wsa.scan import scan
from wsa.scope import Target

DEMO = Path(__file__).parents[1] / "demo"

VULNERABLE = {
    "TLS-01": "NOT TESTED",  # The demo uses a custom port
    "TLS-02": "FAIL",
    "TLS-03": "FAIL",
    "HDR-01": "FAIL",
    "HDR-02": "FAIL",
    "HDR-03": "FAIL",
    "CKE-01": "FAIL",
    "COR-01": "FAIL",
    "INF-01": "FAIL",
    "INF-02": "FAIL",
    "CNT-01": "FAIL",
    "CNT-02": "NEEDS REVIEW",
    "LIB-01": "FAIL",
}
FIXED = dict.fromkeys(VULNERABLE, "PASS") | {"TLS-01": "NOT TESTED"}


@pytest.mark.parametrize(
    ("folder", "days_left", "expected"),
    [("vulnerable-site", 1, VULNERABLE), ("fixed-site", 90, FIXED)],
)
def test_demo_scan_matches_the_planted_problems(
    test_ca: trustme.CA, tmp_path: Path, folder: str, days_left: int, expected: dict[str, str]
) -> None:
    ca_file, certificate, key = (tmp_path / name for name in ("ca.pem", "site.pem", "key.pem"))
    now = datetime.now(UTC)
    issued = test_ca.issue_cert(
        "localhost", not_before=now - timedelta(days=80), not_after=now + timedelta(days=days_left)
    )
    test_ca.cert_pem.write_to_path(ca_file)
    issued.cert_chain_pems[0].write_to_path(certificate)
    issued.private_key_pem.write_to_path(key)

    spec = importlib.util.spec_from_file_location("demo_server", DEMO / folder / "server.py")
    assert spec and spec.loader
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        server = demo.create_server(("127.0.0.1", 0), str(certificate), str(key))
    server.handle_error = lambda *args: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        target = Target.parse(f"https://localhost:{server.server_address[1]}")
        result = scan(target, Config(requests_per_second=10), ca_file=ca_file)
    finally:
        server.shutdown()
        server.server_close()

    assert {finding.id: str(finding.status) for finding in result.findings} == expected
