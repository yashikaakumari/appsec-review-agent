from dataclasses import dataclass


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    owasp: str
    path: str
    line: int
    snippet: str
