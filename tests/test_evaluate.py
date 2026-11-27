from appsec_agent.evaluate import evaluate


def test_scanner_quality_does_not_drop():
    result = evaluate()
    assert result["precision"] >= 0.9
    assert result["recall"] >= 0.75
