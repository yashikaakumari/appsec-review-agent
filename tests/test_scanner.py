import pytest

from appsec_agent.scanner import scan_path, scan_source


def rule_ids(source):
    return [finding.rule_id for finding in scan_source(source)]


@pytest.mark.parametrize("source, rule_id", [
    ("eval(data)", "PY001"),
    ("os.system(cmd)", "PY002"),
    ("subprocess.run(cmd, shell=True)", "PY002"),
    ("db.execute(f'SELECT * FROM t WHERE id = {x}')", "PY003"),
    ("pickle.loads(blob)", "PY004"),
    ("yaml.load(text)", "PY004"),
    ("hashlib.md5(b'a')", "PY005"),
    ("requests.get(url, verify=False)", "PY006"),
    ("app.run(debug=True)", "PY007"),
    ("password = 'hunter2hunter2'", "SEC001"),
])
def test_detects_issue(source, rule_id):
    assert rule_id in rule_ids(source)


@pytest.mark.parametrize("source", [
    "db.execute('SELECT * FROM t WHERE id = ?', (x,))",
    "subprocess.run(['ls', '-l'])",
    "yaml.load(text, Loader=yaml.SafeLoader)",
    "hashlib.sha256(b'a')",
    "password = os.environ['PASSWORD']",
])
def test_ignores_safe_code(source):
    assert rule_ids(source) == []


def test_secret_is_masked():
    finding = scan_source("api_key = 'abcdef123456'")[0]
    assert "abcdef123456" not in finding.snippet


def test_missing_path_raises():
    with pytest.raises(FileNotFoundError):
        scan_path("does_not_exist")
