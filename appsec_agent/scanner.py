"""A small static analysis (SAST) scanner for Python files."""
import ast
import re
from pathlib import Path

from appsec_agent.models import Finding

RULES = {
    "PY001": ("Use of eval or exec", "HIGH", "Injection"),
    "PY002": ("OS command run through a shell", "HIGH", "Injection"),
    "PY003": ("SQL query built from strings", "HIGH", "Injection"),
    "PY004": ("Unsafe deserialization", "HIGH", "Software and Data Integrity Failures"),
    "PY005": ("Weak hash function", "MEDIUM", "Cryptographic Failures"),
    "PY006": ("TLS certificate check disabled", "HIGH", "Cryptographic Failures"),
    "PY007": ("Debug mode enabled", "MEDIUM", "Security Misconfiguration"),
    "SEC001": ("Hardcoded secret", "HIGH", "Authentication Failures"),
}

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(password|secret|api_key|token)\w*\s*=\s*[\"'][^\"']{6,}[\"']"),
]


def call_name(node):
    """Return the dotted name of a call, for example 'os.system'."""
    parts = []
    target = node.func
    while isinstance(target, ast.Attribute):
        parts.append(target.attr)
        target = target.value
    if isinstance(target, ast.Name):
        parts.append(target.id)
    return ".".join(reversed(parts))


def has_keyword(node, name, value):
    for keyword in node.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            if keyword.value.value is value:
                return True
    return False


def is_built_string(node):
    """True for f-strings, string concatenation, % formatting and .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call):
        return isinstance(node.func, ast.Attribute) and node.func.attr == "format"
    return False


def check_call(node):
    """Return the rule ids that match one function call."""
    name = call_name(node)
    matches = []
    if name in ("eval", "exec"):
        matches.append("PY001")
    if name in ("os.system", "os.popen"):
        matches.append("PY002")
    if name.startswith("subprocess.") and has_keyword(node, "shell", True):
        matches.append("PY002")
    if name.endswith(".execute") and node.args and is_built_string(node.args[0]):
        matches.append("PY003")
    if name in ("pickle.load", "pickle.loads"):
        matches.append("PY004")
    if name == "yaml.load" and not any(k.arg == "Loader" for k in node.keywords) and len(node.args) < 2:
        matches.append("PY004")
    if name in ("hashlib.md5", "hashlib.sha1"):
        matches.append("PY005")
    if name.startswith("requests.") and has_keyword(node, "verify", False):
        matches.append("PY006")
    if name.endswith(".run") and has_keyword(node, "debug", True):
        matches.append("PY007")
    return matches


def mask_secrets(text):
    """Hide secret values so they never reach a report or a language model."""
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[SECRET REMOVED]", text)
    return text


def make_finding(rule_id, path, line_number, line):
    title, severity, owasp = RULES[rule_id]
    snippet = mask_secrets(line.strip())
    return Finding(rule_id, title, severity, owasp, str(path), line_number, snippet)


def scan_source(source, path="<string>"):
    lines = source.split("\n")
    findings = []
    for number, line in enumerate(lines, start=1):
        if any(pattern.search(line) for pattern in SECRET_PATTERNS):
            findings.append(make_finding("SEC001", path, number, line))

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for rule_id in check_call(node):
                findings.append(make_finding(rule_id, path, node.lineno, lines[node.lineno - 1]))

    findings.sort(key=lambda finding: (finding.line, finding.rule_id))
    return findings


def scan_path(target):
    target = Path(target)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")
    files = [target] if target.is_file() else sorted(target.rglob("*.py"))
    findings = []
    for file in files:
        if "venv" in file.parts:
            continue
        source = file.read_text(encoding="utf-8", errors="ignore")
        findings.extend(scan_source(source, file))
    return findings
