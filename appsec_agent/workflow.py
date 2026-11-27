"""LangGraph workflow: scan, retrieve notes, explain findings, write the report."""
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from appsec_agent.knowledge import KnowledgeBase
from appsec_agent.llm import SYSTEM_PROMPT, build_prompt
from appsec_agent.report import build_report
from appsec_agent.scanner import scan_path


class ReviewState(TypedDict, total=False):
    target: str
    findings: list
    notes: list
    explanations: list
    report: str


def fix_from_notes(notes):
    for paragraph in notes.split("\n\n"):
        if paragraph.startswith("Fix:"):
            return paragraph
    return "No guidance found. Review this finding manually."


def build_graph(llm_client=None, knowledge_base=None):
    knowledge_base = knowledge_base or KnowledgeBase()

    def scan(state):
        return {"findings": scan_path(state["target"])}

    def retrieve(state):
        notes = []
        for finding in state["findings"]:
            results = knowledge_base.search(f"{finding.title} {finding.owasp}")
            notes.append(results[0][1] if results else "")
        return {"notes": notes}

    def explain(state):
        explanations = []
        for finding, notes in zip(state["findings"], state["notes"]):
            text = fix_from_notes(notes)
            if llm_client is not None:
                try:
                    text = llm_client.complete(SYSTEM_PROMPT, build_prompt(finding, notes))
                except (OSError, KeyError, ValueError) as error:
                    text += f"\n\n(Model call failed: {type(error).__name__}. Showing local notes.)"
            explanations.append(text)
        return {"explanations": explanations}

    def report(state):
        return {"report": build_report(state["findings"], state.get("explanations", []))}

    def route(state):
        return "retrieve" if state["findings"] else "report"

    graph = StateGraph(ReviewState)
    graph.add_node("scan", scan)
    graph.add_node("retrieve", retrieve)
    graph.add_node("explain", explain)
    graph.add_node("report", report)
    graph.add_edge(START, "scan")
    graph.add_conditional_edges("scan", route, ["retrieve", "report"])
    graph.add_edge("retrieve", "explain")
    graph.add_edge("explain", "report")
    graph.add_edge("report", END)
    return graph.compile()
