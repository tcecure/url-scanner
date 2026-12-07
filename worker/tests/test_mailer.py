"""Outbox flush, against the dict rows the worker's connections return."""

from __future__ import annotations

from tcescan import mailer
from tcescan.config import Config


class FakeCursor:
    def __init__(self, rows, executed):
        self._rows = rows
        self._executed = executed

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        self._executed.append((" ".join(sql.split()), params))

    def fetchall(self):
        return self._rows


class FakeConn:
    def __init__(self, rows):
        self.rows = rows
        self.executed: list[tuple[str, object]] = []
        self._served = False

    def cursor(self):
        rows, self.rows = ([] if self._served else self.rows), []
        self._served = True
        return FakeCursor(rows, self.executed)


def config(**overrides) -> Config:
    return Config(database_url="postgres://localhost/none", mail_transport="log", **overrides)


def test_logged_transport_marks_each_row_by_id():
    conn = FakeConn([
        {
            "id": 7,
            "to_address": "owner@example.com",
            "subject": "Confirm your request",
            "body_text": "text",
            "body_html": None,
        }
    ])

    handled = mailer.flush_pending(conn, config())

    assert handled == 1
    updates = [params for sql, params in conn.executed if sql.startswith("UPDATE email_outbox")]
    assert updates == [("logged", None, 7)]


def test_a_delivered_body_is_not_left_in_the_table(monkeypatch):
    """The body carries a private link; after delivery the copy is only a risk."""
    sent: list[str] = []
    monkeypatch.setattr(mailer, "_smtp_send", lambda cfg, **kw: sent.append(kw["to_address"]))
    conn = FakeConn([
        {
            "id": 9,
            "to_address": "owner@example.com",
            "subject": "Your snapshot",
            "body_text": "https://scan.tcecure.com/r/secret-token",
            "body_html": None,
        }
    ])

    smtp = Config(database_url="postgres://localhost/none", mail_transport="smtp")
    handled = mailer.flush_pending(conn, smtp)

    assert handled == 1 and sent == ["owner@example.com"]
    redactions = [params for sql, params in conn.executed if "body_text = %s" in sql]
    assert redactions and "secret-token" not in str(redactions)
