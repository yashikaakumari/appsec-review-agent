import argparse
import sys
from pathlib import Path

from appsec_agent.llm import client_from_env
from appsec_agent.workflow import build_graph


def review(args):
    client = client_from_env() if args.use_llm else None
    if args.use_llm and client is None:
        print("Azure OpenAI settings not found, using local notes.", file=sys.stderr)
    result = build_graph(client).invoke({"target": args.path})

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(result["report"], encoding="utf-8")
    print(f"{len(result['findings'])} findings. Report saved to {output}")

    high = any(finding.severity == "HIGH" for finding in result["findings"])
    return 1 if args.fail_on_high and high else 0


def build_parser():
    parser = argparse.ArgumentParser(prog="appsec_agent")
    commands = parser.add_subparsers(dest="command", required=True)

    review_parser = commands.add_parser("review", help="scan Python code and write a report")
    review_parser.add_argument("path")
    review_parser.add_argument("--output", default="reports/review.md")
    review_parser.add_argument("--use-llm", action="store_true")
    review_parser.add_argument("--fail-on-high", action="store_true")
    review_parser.set_defaults(handler=review)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        return 2
