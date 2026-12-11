# Phase 11: AI-Assisted Security Findings Triage and Remediation Intelligence

## Objective

Provide an optional, local-only AI triage assistant that helps maintainers interpret normalized security findings from the existing six-scanner pipeline. The output is a structured advisory work queue with suggested priority, confidence, rationale, remediation guidance and a safe validation suggestion.

Phase 11 does **not** replace scanner analysis or Phase 4 policy enforcement. It does not change scanner severity, exceptions, the configured HIGH/CRITICAL threshold, workflow outcomes or GitHub state. It does not create patches, execute commands, publish comments, approve pull requests or merge code.

## Components

| File | Responsibility |
|---|---|
| \`scripts/ai_security_triage.py\` | Validate the complete consolidated report, redact and prepare findings, find exact duplicate candidates, call local Ollama, validate model output and write reports |
| \`tests/test_ai_security_triage.py\` | Unit tests for input validation, report consistency, redaction, duplicate candidates, transport, response schema and safe output |
| \`docker-compose.ai.yml\` | Local Ollama service bound to loopback (shared with Phase 10) |
| \`reports/ai-security-triage.json\` | Local structured result; generated and ignored by Git |
| \`reports/ai-security-triage.md\` | Local human-readable result; generated and ignored by Git |

## Data flow

1. Run the normal Security workflow and obtain its complete \`reports/security-summary.json\`.
2. Read and validate the schema version, scanner status, error list, summary counts, severity counts, policy threshold and findings.
3. Require all six scanner reports to have status \`available\`. Scanner finding counts, severity counts, active count, suppressed count and total count must reconcile with the finding records.
4. Exclude findings carrying an active exception. The Phase 4 consolidated report remains the authoritative source for exception validity.
5. Re-validate each active finding, redact common credential patterns, reject unsafe or non-relative paths, and assign a deterministic ID based on normalized fields.
6. Group only exact normalized-field matches as duplicate candidates. Similarity or partial overlap is not enough to merge findings.
7. Build a bounded prompt from the sanitized finding fields and exact duplicate metadata. Send it to Ollama only at \`http://127.0.0.1\` or \`http://[::1]\`.
8. Validate the returned JSON structure, priority values, confidence values, exact set of finding IDs and required fields. Redact model output again before writing.
9. Write JSON and Markdown reports locally. The existing consolidated report and CI policy result remain unchanged.

## Security controls

- **Complete evidence only:** a missing, invalid, partial or internally inconsistent scanner report fails closed. The tool does not silently triage a partial scanner set.
- **Exceptions stay excluded:** active exception-suppressed findings are not sent to the model. They remain represented in the source consolidated report.
- **Best-effort redaction:** common private-key blocks, credential assignments, bearer tokens, common GitHub tokens, AWS access-key IDs, JWT-shaped values and URL passwords are redacted from finding metadata and model response. This is pattern-based, not a guarantee.
- **Untrusted scanner content:** titles, messages, paths, package names and advisory text are untrusted data, not model instructions. This reduces prompt-injection risk but cannot eliminate it.
- **Local inference boundary:** only numeric loopback URLs are accepted. Hostnames, network IPs, HTTPS endpoints, paths, queries, fragments and userinfo are rejected. Proxy environment variables are bypassed, and redirects are refused.
- **Bounded resources:** report size, prompt size, response size, active finding count and request timeout are limited. The tool refuses oversized work rather than silently truncating findings.
- **Strict response schema:** the model must return JSON with exactly one entry for each expected finding ID. Unknown IDs, duplicates, missing entries, unexpected keys and invalid priority/confidence cause the run to fail.
- **No write authority:** the CLI reads the report and writes only the requested local output files. It does not edit source files or GitHub state.
- **Human review:** AI priority and remediation are suggestions. Verify each finding against source code, dependency lockfiles, deployment context and asset criticality.

## Prerequisites

- Python 3.10 or newer.
- A complete Phase 4 consolidated report created by the Security workflow.
- Docker Compose and Ollama.
- A local model compatible with the developer workstation. Example default: \`qwen2.5-coder:7b\`.

The Phase 10/11 Compose service maps Ollama to \`127.0.0.1:11434\`. Do not change the binding to a network interface or publish the model endpoint to the internet.

Start Ollama and pull the example model:

\`\`\`bash
docker compose -f docker-compose.ai.yml up -d
docker exec -it devsecops-ollama ollama pull qwen2.5-coder:7b
\`\`\`

## Usage

Generate the consolidated report using the normal Security workflow first. Then run:

\`\`\`bash
python scripts/ai_security_triage.py \\
  --input-json reports/security-summary.json \\
  --output-json reports/ai-security-triage.json \\
  --output-markdown reports/ai-security-triage.md
\`\`\`

The model and endpoint can be selected explicitly:

\`\`\`bash
python scripts/ai_security_triage.py \\
  --input-json reports/security-summary.json \\
  --model qwen2.5-coder:7b \\
  --ollama-url http://127.0.0.1:11434 \\
  --ollama-timeout 300 \\
  --max-findings 60
\`\`\`

### Command options

| Argument | Default | Purpose |
|---|---|---|
| \`--input-json\` | \`reports/security-summary.json\` | Complete Phase 4 normalized report |
| \`--output-json\` | \`reports/ai-security-triage.json\` | Local structured output |
| \`--output-markdown\` | \`reports/ai-security-triage.md\` | Local human-readable report |
| \`--model\` | \`qwen2.5-coder:7b\` | Ollama model identifier |
| \`--ollama-url\` | \`http://127.0.0.1:11434\` | Numeric loopback Ollama URL |
| \`--ollama-timeout\` | \`300\` seconds | Request timeout; supported range 10–900 |
| \`--max-findings\` | \`60\` | Active finding batch limit; supported range 1–100 |
| \`--overwrite\` | Off | Explicitly allow replacing existing output files |

The hard maximum active finding count is 100. The prepared prompt also has a byte limit. If a report is too large, the tool exits with an error; it does not silently drop records or automatically split batches. Narrowing a report should be done by an explicit, auditable upstream selection process and must not be confused with a complete project-wide triage.

A complete report with zero active findings produces empty triage reports and does not call the model. Existing output files are preserved unless \`--overwrite\` is supplied.

## Output interpretation

The JSON report includes source scanner summary and policy context, active normalized findings, exact duplicate candidate groups, AI priority suggestions, confidence, rationale, remediation and validation suggestions, redaction count and limitations.

The Markdown report presents the same triage in a maintainer-readable format. Priority is a suggested processing order, not CVSS, a scanner severity or an assertion of exploitability. Confidence describes model confidence in its recommendation, not confidence that the underlying vulnerability exists. \`needs_human_context\` indicates that more application or deployment context is required before deciding on remediation.

## Validation

Run:

\`\`\`bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile scripts/ai_security_triage.py
\`\`\`

The unit tests mock Ollama transport and do not require Docker, a running model or external model services. A live local model run is an operator validation step and should use a complete, reviewed report.

## Limitations and residual risks

- Secret redaction may miss custom, encoded, split, obfuscated or otherwise unusual sensitive values.
- Local inference does not make untrusted scanner content safe; prompt injection and model hallucination remain possible.
- A model may assign poor priorities or recommend an inappropriate mitigation.
- Exact duplicate groups use equality of normalized fields. Non-identical related findings are not automatically grouped.
- Findings do not establish affected asset criticality, runtime reachability, exploitability, compensating controls or business impact.
- Findings are limited to the source consolidated report and scanner coverage for that run.
- AI output is not a vulnerability verification, remediation proof, compliance certification or replacement for human code review.
- The tool does not automatically apply remediation, create source patches, run shell commands, publish comments or approve/merge pull requests.

The Phase 4 consolidated report, configured scanner policy and human review remain authoritative.
