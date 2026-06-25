import os
import json
from groq import Groq
from dotenv import load_dotenv

load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))


def ask(prompt, label):
    print(f"\n{'='*50}")
    print(f"APPROACH: {label}")
    print(f"{'='*50}")
    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        temperature=0
    )
    answer = response.choices[0].message.content
    print(answer)
    return answer

STRUCTURED_PROBLEM = """
Analyze this log entry and return ONLY a JSON object with no other text, 
no markdown, no backticks. Just raw JSON.

Log entry: "Failed login attempt from IP 192.168.1.105 at 03:47 AM. 
User: admin. Attempts: 7"

Return this exact structure:
{
    "ip_address": "",
    "username": "",
    "attempt_count": 0,
    "risk_level": "low/medium/high",
    "reason": ""
}
"""

# Direct prompt
ask(STRUCTURED_PROBLEM, "DIRECT")

# CoT prompt  
ask(STRUCTURED_PROBLEM + "\nThink step by step.", "CHAIN-OF-THOUGHT")


print("\n" + "="*50)
print("APPROACH: STRUCTURED OUTPUT")
print("="*50)
raw = ask(STRUCTURED_PROBLEM, "STRUCTURED OUTPUT")

try:
    parsed = json.loads(raw)
    print("\nPARSED SUCCESSFULLY:")
    print(f"IP: {parsed['ip_address']}")
    print(f"Risk Level: {parsed['risk_level']}")
    print(f"Reason: {parsed['reason']}")
except json.JSONDecodeError as e:
    print(f"\nPARSING FAILED: {e}")
    print("Raw output was not clean JSON")