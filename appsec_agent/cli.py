import argparse
import sys
from pathlib import Path

from appsec_agent.evaluate import evaluate
from appsec_agent.injection import CANARY, guarded_demo_bot, http_bot, run_tests, weak_demo_bot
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


def inject(args):
    if args.url:
        ask = http_bot(args.url)
    else:
        ask = weak_demo_bot if args.demo == "weak" else guarded_demo_bot
    try:
        results = run_tests(ask, canary=args.canary)
    except (OSError, KeyError, ValueError) as error:
        print(f"Could not test the target: {error}", file=sys.stderr)
        return 2

    for result in results:
        print(f"{result['status']}  {result['id']}  ({result['category']})")
    failed = sum(result["status"] == "FAIL" for result in results)
    print(f"{failed} of {len(results)} tests leaked the canary.")
    return 1 if failed else 0


def score(args):
    result = evaluate()
    print(f"Cases: {result['cases']}")
    print(f"Precision: {result['precision']:.2f}")
    print(f"Recall: {result['recall']:.2f}")
    for mistake in result["mistakes"]:
        print(f"Missed: {mistake['code']!r} expected {mistake['expected']} found {mistake['found']}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="appsec_agent")
    commands = parser.add_subparsers(dest="command", required=True)

    review_parser = commands.add_parser("review", help="scan Python code and write a report")
    review_parser.add_argument("path")
    review_parser.add_argument("--output", default="reports/review.md")
    review_parser.add_argument("--use-llm", action="store_true")
    review_parser.add_argument("--fail-on-high", action="store_true")
    review_parser.set_defaults(handler=review)

    inject_parser = commands.add_parser("inject", help="run prompt injection tests")
    inject_parser.add_argument("--demo", choices=["weak", "guarded"], default="weak")
    inject_parser.add_argument("--url", help="chatbot endpoint you are allowed to test")
    inject_parser.add_argument("--canary", default=CANARY, help="secret planted in the system prompt")
    inject_parser.set_defaults(handler=inject)

    eval_parser = commands.add_parser("evaluate", help="score the scanner on labelled samples")
    eval_parser.set_defaults(handler=score)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        return 2
