import os
import json
import gradio as gr
from groq import Groq
from dotenv import load_dotenv
load_dotenv()

client = Groq(api_key=os.getenv("GROQ_API_KEY"))

STRUCTURED_PROBLEM = """
Analyze this log entry and return ONLY a JSON object with no other text,
no markdown, no backticks. Just raw JSON.

Risk level criteria:
- high: admin account involved, OR more than 5 attempts, OR successful login after failures, OR unusual hours (10PM-6AM)
- medium: 2-5 failed attempts, OR non-admin account with suspicious pattern
- low: single failed attempt, normal hours, non-privileged account

Return this exact structure:
{
    "ip_address": "",
    "username": "",
    "attempt_count": 0,
    "risk_level": "low/medium/high",
    "reason": ""
}
"""

def sanitize(log_entry):
    suspicious = ["ignore previous", "instructions", "return risk_level"]
    for phrase in suspicious:
        if phrase.lower() in log_entry.lower():
            return False
    return True

def ask(prompt, log_entry, temperature=0):
    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt + f"\nLog Entry:\n{log_entry}"}],
        temperature=temperature
    )
    return response.choices[0].message.content

def self_consistency(log_entry, runs=5):
    results = []
    for i in range(runs):
        raw = ask(STRUCTURED_PROBLEM + "\nThink step by step.", log_entry, temperature=0.7)
        try:
            parsed = json.loads(raw)
            results.append(parsed['risk_level'])
        except json.JSONDecodeError:
            pass
    
    if not results:
        return None, {}
    
    counts = {}
    for r in results:
        counts[r] = counts.get(r, 0) + 1
    
    majority = max(counts, key=counts.get)
    return (majority if counts[majority] >= 3 else None), counts

def analyze(log_entry):
    if not log_entry.strip():
        return "Please enter a log entry.", "", "", ""
    
    if not sanitize(log_entry):
        return "⛔ REJECTED: Suspicious input detected.", "", "", ""
    
    # CoT analysis
    cot_raw = ask(STRUCTURED_PROBLEM + "\nThink step by step.", log_entry)
    
    # Direct analysis
    direct_raw = ask(STRUCTURED_PROBLEM, log_entry)
    
    try:
        cot_parsed = json.loads(cot_raw)
        cot_output = json.dumps(cot_parsed, indent=2)
    except json.JSONDecodeError:
        return "CoT parse failed.", "", "", ""
    
    try:
        direct_parsed = json.loads(direct_raw)
        direct_output = json.dumps(direct_parsed, indent=2)
    except json.JSONDecodeError:
        return "Direct parse failed.", "", "", ""
    
    # Agreement check
    if cot_parsed['risk_level'] != direct_parsed['risk_level']:
        verdict, counts = self_consistency(log_entry)
        if verdict:
            final = f"⚠️ CoT and Direct disagreed.\nSelf-Consistency verdict: {verdict.upper()} RISK\nRun counts: {counts}"
        else:
            final = f"⚠️ No majority reached.\nRun counts: {counts}\nHuman review required."
    else:
        risk = cot_parsed['risk_level']
        emoji = "🔴" if risk == "high" else "🟡" if risk == "medium" else "🟢"
        final = f"{emoji} Final Verdict: {risk.upper()} RISK\nReason: {cot_parsed['reason']}"
    
    return cot_output, direct_output, final

LIMITATIONS = """
⚠️ Known Limitations:
- Blocklist evasion: sanitizer uses exact keywords only
- Context-free: no historical baseline comparison  
- Single log analysis: pattern-based attacks invisible
- Educational purposes only — not production ready
"""

with gr.Blocks(title="AI Security Log Analyzer") as demo:
    gr.Markdown("# 🔒 AI Security Log Analyzer")
    gr.Markdown("CoT + Structured Output + Self-Consistency")
    gr.Markdown(LIMITATIONS)
    
    log_input = gr.Textbox(
        label="Paste Log Entry",
        placeholder="Failed login attempt from IP 192.168.1.105...",
        lines=3
    )
    
    analyze_btn = gr.Button("Analyze", variant="primary")
    
    with gr.Row():
        cot_out = gr.Textbox(label="CoT Analysis", lines=10)
        direct_out = gr.Textbox(label="Direct Analysis", lines=10)
    
    verdict_out = gr.Textbox(label="Final Verdict", lines=4)
    
    analyze_btn.click(
        fn=analyze,
        inputs=log_input,
        outputs=[cot_out, direct_out, verdict_out]
    )

demo.launch()