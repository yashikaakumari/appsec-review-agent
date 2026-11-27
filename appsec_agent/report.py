from collections import Counter


def build_report(findings, explanations):
    """Create a Markdown report from findings and their explanations."""
    lines = ["# Security Review Report", ""]
    if not findings:
        lines.append("No issues found by the current rules.")
        return "\n".join(lines) + "\n"

    counts = Counter(finding.severity for finding in findings)
    summary = ", ".join(f"{severity}: {count}" for severity, count in sorted(counts.items()))
    lines += [f"Total findings: {len(findings)} ({summary})", ""]

    for number, (finding, explanation) in enumerate(zip(findings, explanations), start=1):
        lines += [
            f"## {number}. {finding.title}",
            "",
            f"* Rule: {finding.rule_id}",
            f"* Severity: {finding.severity}",
            f"* OWASP category: {finding.owasp}",
            f"* Location: {finding.path}:{finding.line}",
            "",
            f"    {finding.snippet}",
            "",
            explanation,
            "",
        ]
    return "\n".join(lines)
