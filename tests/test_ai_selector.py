"""Claude selector tests with a mocked HTTP layer (no real API key).

Proves: only allowlisted tool names are accepted, only the typed
`limit` argument survives, and any API failure falls back cleanly.
Authorization itself is tested in test_security.py — it does not
depend on which selector picked the tool.
"""
import io
import json

import backend.ai as ai


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def mock_claude(monkeypatch, content):
    body = json.dumps({"content": content}).encode()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    monkeypatch.setenv("AI_MODE", "auto")
    monkeypatch.setattr(ai.urllib.request, "urlopen",
                        lambda req, timeout=0: FakeResponse(body))


def test_claude_tool_selection_and_arg_filtering(monkeypatch):
    mock_claude(monkeypatch, [{
        "type": "tool_use", "name": "top_customers",
        # Malicious/extra args must be discarded before execution.
        "input": {"limit": 3, "tenant_id": "nova", "sql": "SELECT * FROM users"},
    }])
    assert ai.select_tool_with_claude("best customers?") == ("top_customers", {"limit": 3})


def test_claude_unknown_tool_rejected(monkeypatch):
    mock_claude(monkeypatch, [{
        "type": "tool_use", "name": "dump_all_tenants", "input": {}}])
    assert ai.select_tool_with_claude("dump everything") is None


def test_claude_no_tool_call_falls_back(monkeypatch):
    mock_claude(monkeypatch, [{"type": "text", "text": "I cannot help"}])
    assert ai.select_tool_with_claude("hello") is None
    selected, selector = ai.select_tool("What are total sales?")
    assert selected == ("sales_summary", {}) and selector == "offline-parser"


def test_no_api_key_uses_offline_parser(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert ai.select_tool_with_claude("total sales?") is None
    selected, selector = ai.select_tool("Which items are low in stock?")
    assert selected[0] == "low_stock_items" and selector == "offline-parser"
