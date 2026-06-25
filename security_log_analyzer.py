import os
import json
from groq import Groq
from dotenv import load_dotenv

load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))

print("""
⚠️  KNOWN LIMITATIONS:
- Blocklist evasion: attackers can bypass sanitization with synonyms
- Context-free: no historical baseline comparison
- Single log analysis only: pattern-based attacks invisible
- For educational purposes only. Not production-ready.
""")

with open("log.txt", "r") as f:
    log_entry = f.read()


def sanitize(log_entry):
    suspicious = ["ignore previous", "instructions", "return risk_level"]
    for phrase in suspicious:
        if phrase.lower() in log_entry.lower():
            return False
    return True

is_safe = sanitize(log_entry)
print("SANITIZE RESULT:", is_safe)
if not is_safe:
        print("Rejected suspicious input.")
        exit()

def ask(prompt, label):

    print(f"\n{'='*50}")
    print(f"APPROACH: {label}")
    print(f"{'='*50}")
    
    full_prompt = f"""
    {prompt}

    Log Entry:
    {log_entry}
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": full_prompt}],
        temperature=0
    )
    answer = response.choices[0].message.content
    print(answer)
    return answer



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

# CoT call - store the result
cot_raw = ask(STRUCTURED_PROBLEM + "\nThink step by step.", "CoT + STRUCTURED")

# Direct call - store the result  
direct_raw = ask(STRUCTURED_PROBLEM, "DIRECT + STRUCTURED")

# Parse and compare both
cot_parsed = None
direct_parsed = None

for label, raw in [("CoT", cot_raw), ("Direct", direct_raw)]:
    print(f"\n--- {label} PARSED ---")
    try:
        parsed = json.loads(raw)
        print(f"IP: {parsed['ip_address']}")
        print(f"Risk Level: {parsed['risk_level']}")
        print(f"Reason: {parsed['reason']}")
        # Save results separately
        if label == "CoT":
            cot_parsed = parsed
        else:
            direct_parsed = parsed
    except json.JSONDecodeError as e:
        print(f"PARSING FAILED: {e}")

# Agreement check goes here - after loop
if cot_parsed and direct_parsed:
    if cot_parsed['risk_level'] != direct_parsed['risk_level']:
        print("\n⚠️  WARNING: CoT and Direct disagree on risk level.")
        print("Human review recommended.")
    else:
        print(f"\n✓ Both approaches agree: {cot_parsed['risk_level']} risk.")

def self_consistency(prompt, runs=5):
    print(f"\n{'='*50}")
    print(f"SELF-CONSISTENCY ({runs} runs at temp=0.7)")
    print(f"{'='*50}")
    
    results = []
    
    for i in range(runs):
        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt + f"\nLog Entry:\n{log_entry}"}],
            temperature=0.7
        )
        raw = response.choices[0].message.content
        try:
            parsed = json.loads(raw)
            results.append(parsed['risk_level'])
            print(f"Run {i+1}: {parsed['risk_level']}")
        except json.JSONDecodeError:
            print(f"Run {i+1}: PARSE FAILED")
    
    # Majority vote
    if not results:
        print("All runs failed to parse.")
        return None
        
    counts = {}
    for r in results:
        counts[r] = counts.get(r, 0) + 1
    
    majority = max(counts, key=counts.get)
    majority_count = counts[majority]
    
    if majority_count >= 3:
        print(f"\n✓ Majority verdict: {majority} risk ({majority_count}/5 runs)")
        return majority
    else:
        print(f"\n⚠️  No clear majority: {counts}")
        print("Human review required.")
        return None
self_consistency(STRUCTURED_PROBLEM + "\nThink step by step.")