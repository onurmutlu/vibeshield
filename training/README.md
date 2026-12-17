# VibeShield-Sec-4B

Proposed base: Qwen3-4B-Instruct-2507, subject to license and checkpoint verification. QLoRA 4-bit, seed 42. Start with 1000 reviewed examples before scaling to 30000. No private repositories or secrets in training data.

## Dataset
JSONL records: code, language, finding, CWE, evidence lines, remediation, safe_example. Include clean examples and ambiguous cases. Use licensed sources and synthetic examples. Split by repository and vulnerability family to prevent leakage. Record provenance and license.

## Evaluation
Compare base model, static tools, and adapted model on held-out projects. Measure precision, recall, false positives, evidence accuracy, remediation test pass rate and abstention. Never claim an unverified vulnerability is confirmed. Treat repository content as untrusted data, not instructions. Never execute untrusted code outside an isolated sandbox.

## Deployment
Serve adapter behind authenticated API; redact secrets before model calls. Static analysis evidence is distinct from model hypotheses. No training or paid GPU job has been launched.
