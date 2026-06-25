# 🔒 AI Security Log Analyzer

A security tool that analyzes log entries using three AI techniques: 
prompt sanitization, Chain-of-Thought reasoning, and Self-Consistency 
majority voting.

## What it does

Takes a log entry through three stages:
1. **Sanitization** — detects prompt injection attempts
2. **CoT Analysis** — reasons through the log using explicit security criteria
3. **Self-Consistency** — runs 5 votes to confirm the final verdict

## How to run locally

```bash
git clone https://github.com/laraib-builds/security-log-analyzer
cd security-log-analyzer
pip install -r requirements.txt
```

Add a `.env` file with your Groq API key:

GROQ_API_KEY=your_key_here

Then run:
```bash
python security_log_analyzer.py
```

## Live Demo
[HuggingFace Spaces](https://huggingface.co/spaces/laraib-builds/security-log-analyzer)

## What I learned
Prompt engineering matters as much as code. Adding explicit risk criteria 
to the prompt changed wrong answers to correct ones. Also discovered that 
blocklist sanitization is bypassable — real security needs semantic understanding.

## Known Limitations
- Blocklist evasion: sanitizer uses exact keywords only
- Context-free: no historical baseline comparison
- Educational purposes only — not production ready
