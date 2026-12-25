"""The daily digest stamps its day only after the flush succeeds, so a failed send is retried."""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import api  # noqa: E402


def _setup(monkeypatch, tmp_path, rc):
    calls = []
    monkeypatch.setattr(api, "DIGEST_HOUR", 0)
    monkeypatch.setattr(api, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(api, "NOTIFY_SH", __file__)   # any existing file
    def run(*a, **k):
        calls.append(a)
        if isinstance(rc, Exception):
            raise rc
        return subprocess.CompletedProcess(a, rc)
    monkeypatch.setattr(api.subprocess, "run", run)
    return calls, tmp_path / "digest-last-flush"


def test_failed_send_is_not_stamped_and_is_retried(monkeypatch, tmp_path):
    calls, stamp = _setup(monkeypatch, tmp_path, 1)
    api._digest_flush_once()
    assert not stamp.exists()
    api._digest_flush_once()
    assert len(calls) == 2


def test_timeout_is_not_stamped(monkeypatch, tmp_path):
    calls, stamp = _setup(monkeypatch, tmp_path, subprocess.TimeoutExpired("x", 60))
    api._digest_flush_once()
    assert not stamp.exists()


def test_successful_send_is_stamped_once(monkeypatch, tmp_path):
    calls, stamp = _setup(monkeypatch, tmp_path, 0)
    api._digest_flush_once()
    api._digest_flush_once()
    assert stamp.read_text() == time.strftime("%Y-%m-%d")
    assert len(calls) == 1
