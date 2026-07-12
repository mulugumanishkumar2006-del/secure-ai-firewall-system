# Secure AI Firewall System

A defense-in-depth security framework for LLM applications, implementing a 
4-stage pipeline that intercepts and inspects both inputs and outputs, 
mapped explicitly to the OWASP Top 10 LLM Security Risks.

## Status
🚧 Built and tested locally (unit tests passing). Not yet deployed.

## Architecture
1. **LLM Gateway (pre-process)** — PII detection, prompt injection scanning, 
   policy engine, threat classification
2. **Secure Wrapped Agent** — XML tag framing and sandwich-prompt context 
   shielding around the LLM call
3. **Sandboxed Tool Executor** — command injection checks, path traversal 
   protection, strict tool allowlisting
4. **Gateway Filter (post-process)** — PII leakage redaction, exfiltration 
   blocking, system prompt leak detection

## OWASP LLM Top 10 Coverage
- LLM01 (Prompt Injection), LLM02 (Insecure Output Handling), 
  LLM06 (Sensitive Data Exfiltration), LLM08 (Excessive Agency)

## How it was built
Built solo with AI-assisted development, then reviewed and tested against 
a 15-case adversarial/benign evaluation suite plus a red-team/blue-team 
simulation mode. I can walk through every design decision below.

## Run it
- `python main.py --mode interactive` — live chat with real-time security logs
- `python main.py --mode evaluate` — runs the compliance evaluation suite
- `python main.py --mode simulation` — red team vs. blue team attack simulation
- `pytest tests/` — unit test suite

## Tech Stack
Python 3.12
