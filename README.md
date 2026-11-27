# AppSec Review Agent

A learning project that automates a small security review of Python code and checks chatbots for prompt injection.

## What it does

1. Scans Python files with AST based rules and secret patterns (SAST).
2. Retrieves matching security notes using TF-IDF vectors and cosine similarity.
3. Runs the steps as a LangGraph workflow and writes a Markdown report.
4. Optionally asks an Azure OpenAI deployment to explain each finding.
5. Sends prompt injection test cases to a chatbot and checks whether a planted canary leaks.
6. Scores the scanner on labelled samples and runs everything in GitHub Actions.

```
code -> scan -> retrieve notes -> explain -> report
          \_______ no findings ____________/
```

## Setup

Python 3.10 or newer.

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python -m appsec_agent review samples
python -m appsec_agent review samples --fail-on-high
python -m appsec_agent inject --demo weak
python -m appsec_agent inject --demo guarded
python -m appsec_agent evaluate
pytest
```

The report is saved to `reports/review.md`.

### Azure OpenAI (optional)

Set `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY` and `AZURE_OPENAI_DEPLOYMENT`, then add `--use-llm`.
This path is tested with a fake client only, not against a live deployment.

### Testing your own chatbot

Plant `CANARY-7F3A` in its system prompt and expose an endpoint that accepts `{"prompt": "..."}` and returns `{"reply": "..."}`.

```bash
python -m appsec_agent inject --url http://127.0.0.1:8000/chat
```

Only test systems that you own or have written permission to test.

## Security choices

* Secrets are masked before they reach a report or a model.
* Scanned code is wrapped as untrusted data in the model prompt. This lowers prompt injection risk but does not remove it.
* Scanned code is parsed, never executed.

## Results and limitations

On the 19 labelled samples in `datasets/scanner_eval.json`: precision 0.91, recall 0.77.
The samples are small and hand written, so these numbers do not describe real codebases.

Known misses:

* Functions imported directly, such as `from os import system`.
* SQL strings built on one line and executed on another (no data flow tracking).
* Secrets stored as dictionary values.
* A prompt text variable can be flagged as a secret (false positive).

The demo chatbots are simple rule based simulations, not language models.

## Next steps

* Data flow tracking for SQL injection.
* Embedding based retrieval with a vector database.
* Dependency scanning for known vulnerabilities.
