"""Streamlit smoke test: the resolved lifecycle is visible, and AI/fallback results are labelled."""
from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

APP = str(Path(__file__).resolve().parents[1] / "app.py")


@pytest.fixture
def app_on_rig(rig, monkeypatch):
    import streamlit as st
    import backend.config as config
    st.cache_resource.clear()
    monkeypatch.setattr(config, "settings", dataclasses.replace(config.settings, database_url=f"sqlite:///{(rig.tmp / 'rig.db').as_posix()}",
                                                                gemini_api_key=""))
    yield rig
    st.cache_resource.clear()


def _text(at) -> str:
    parts = [m.value for m in at.markdown] + [s.value for s in at.success] + [i.value for i in at.info] + [w.value for w in at.warning]
    parts += [c.value for c in at.caption] + [m.value for m in at.metric] + [str(t.value) for t in at.subheader]
    return "\n".join(str(p) for p in parts)


def test_pages_show_resolution_and_honest_labels(app_on_rig):
    from streamlit.testing.v1 import AppTest
    rig = app_on_rig
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.recover()
    rig.monitor.poll_once()
    assert rig.db.list_incidents()[0]["status"] == "RESOLVED"

    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert "Recently resolved" in _text(at) and "Service health" in _text(at)

    at.session_state["workspace_page"] = "Incidents"
    at.run()
    assert not at.exception
    body = _text(at)
    assert "Resolved automatically" in body and "Reopen incident" in [b.label for b in at.button]

    at.session_state["workspace_page"] = "AI Findings"
    at.run()
    assert not at.exception
    body = _text(at)
    assert "Rule-based fallback" in body and "NOT an AI result" in body and "Why the AI did not run" in body
    assert "AI confidence estimate" not in body  # a rule-based score must not be presented as AI confidence

    at.session_state["workspace_page"] = "Review"
    at.run()
    assert not at.exception and "optional" in " ".join(str(h.value) for h in at.caption).lower() + _text(at).lower()

    at.session_state["workspace_page"] = "Connections"
    at.run()
    assert not at.exception
    assert "http_service" in [t.key for t in at.text_input]


def test_manual_resolve_button_works(app_on_rig):
    from streamlit.testing.v1 import AppTest
    rig = app_on_rig
    rig.shop.fail()
    rig.monitor.poll_once()
    inc = rig.db.list_incidents()[0]
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.session_state["workspace_page"] = "Incidents"
    at.run()
    button = next(b for b in at.button if b.label == "Mark as resolved")
    button.click().run()
    got = rig.db.get_incident(inc["id"])
    assert got["status"] == "RESOLVED" and got["resolution_method"] == "manual" and got["resolved_at"]
