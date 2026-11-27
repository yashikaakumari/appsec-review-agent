import pytest

from appsec_agent.knowledge import KnowledgeBase
from appsec_agent.scanner import RULES

EXPECTED = {
    "PY001": "injection",
    "PY002": "injection",
    "PY003": "injection",
    "PY004": "deserialization",
    "PY005": "crypto",
    "PY006": "crypto",
    "PY007": "misconfiguration",
    "SEC001": "secrets",
}


@pytest.mark.parametrize("rule_id, document", EXPECTED.items())
def test_retrieves_right_note(rule_id, document):
    title, _, owasp = RULES[rule_id]
    results = KnowledgeBase().search(f"{title} {owasp}")
    assert results[0][0] == document


def test_unrelated_query_returns_nothing():
    assert KnowledgeBase().search("zzzz qqqq") == []
