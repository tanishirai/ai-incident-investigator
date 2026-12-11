"""Network failure handling: certificate problems are retried safely and reported clearly."""
from __future__ import annotations

import ssl
import urllib.error

import pytest

from backend.database import Database
from backend.monitoring import MonitoringService


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return b"[]"


def _cert_error():
    return urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get issuer certificate"))


def test_certificate_failure_is_retried_once_with_the_certifi_bundle(tmp_path, monkeypatch):
    contexts = []

    def fake(request, timeout=None, context=None):
        contexts.append(context)
        if context is None:
            raise _cert_error()
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", fake)
    monitor = MonitoringService(Database(tmp_path / "n.db"))
    assert monitor._github_json("owner/repo", "commits") == []
    assert contexts[0] is None and isinstance(contexts[1], ssl.SSLContext)
    assert contexts[1].verify_mode == ssl.CERT_REQUIRED  # verification stays ON


def test_persistent_certificate_failure_gives_a_clear_message(tmp_path, monkeypatch):
    def always_bad(request, timeout=None, context=None):
        raise _cert_error()

    monkeypatch.setattr("urllib.request.urlopen", always_bad)
    monitor = MonitoringService(Database(tmp_path / "n.db"))
    with pytest.raises(ValueError, match="security certificate"):
        monitor._github_json("owner/repo", "commits")


def test_ordinary_network_errors_are_not_retried_and_show_the_reason(tmp_path, monkeypatch):
    calls = []

    def dns_failure(request, timeout=None, context=None):
        calls.append(context)
        raise urllib.error.URLError(OSError("Name or service not known"))

    monkeypatch.setattr("urllib.request.urlopen", dns_failure)
    monitor = MonitoringService(Database(tmp_path / "n.db"))
    with pytest.raises(ValueError, match="Name or service not known"):
        monitor._github_json("owner/repo", "commits")
    assert len(calls) == 1