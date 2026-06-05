from __future__ import annotations

import smtplib

import pytest

import app.core.email as email_mod
from app.config import get_settings

_real_send = email_mod.send_message

class _FakeServer:
    last: "_FakeServer | None" = None

    def __init__(self, host=None, port=None, context=None, timeout=None):
        self.host, self.port = host, port
        self.calls: list = []
        _FakeServer.last = self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.calls.append(("starttls",))

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, msg):
        self.calls.append(("send", msg["To"], msg["From"]))

def _configure(monkeypatch, port):
    s = get_settings()
    monkeypatch.setattr(s, "smtp_user", "sender@example.com")
    monkeypatch.setattr(s, "smtp_password", "app-password")
    monkeypatch.setattr(s, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(s, "smtp_port", port)

def test_send_message_ssl_465(monkeypatch):
    _configure(monkeypatch, 465)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _FakeServer)
    _real_send("to@example.com", "Subject", "text body", "<b>html</b>")
    srv = _FakeServer.last
    assert srv.port == 465
    assert ("login", "sender@example.com", "app-password") in srv.calls
    assert ("send", "to@example.com", "sender@example.com") in srv.calls

def test_send_message_starttls_587(monkeypatch):
    _configure(monkeypatch, 587)
    monkeypatch.setattr(smtplib, "SMTP", _FakeServer)
    _real_send("to@example.com", "Subject", "text only")
    srv = _FakeServer.last
    assert ("starttls",) in srv.calls
    assert ("login", "sender@example.com", "app-password") in srv.calls

def test_send_message_not_configured(monkeypatch):
    monkeypatch.setattr(get_settings(), "smtp_user", "")
    with pytest.raises(email_mod.EmailError):
        _real_send("to@example.com", "Subject", "body")

def test_send_message_failure_wrapped(monkeypatch):
    _configure(monkeypatch, 465)

    class _Boom(_FakeServer):
        def login(self, *a):
            raise OSError("connection refused")

    monkeypatch.setattr(smtplib, "SMTP_SSL", _Boom)
    with pytest.raises(email_mod.EmailError):
        _real_send("to@example.com", "Subject", "body")
