#!/usr/bin/env python3
"""
scripts/hybrid.py
Trial run orchestrator for AI-Assisted Reachability Analysis using OpenAI.
Consumes JSON from extract_paths.go, sends snippets to OpenAI (e.g., gpt-4o),
and prints comparative results for the project proposal.
"""

import json
import os
import sys
import subprocess
from pathlib import Path
from openai import OpenAI

# Directories
PROJECT_ROOT = Path(__file__).resolve().parent.parent
TRIAL_REPO = PROJECT_ROOT / "benchmarks" / "trial_run_repo"
EXTRACTOR_SCRIPT = PROJECT_ROOT / "pkg" / "static" / "extract_paths.go"


API_KEY = os.getenv("OPENAI_API_KEY")
if not API_KEY:
    print("\033[91m Error: OPENAI_API_KEY environment variable is not set.\033[0m")
    print("Run: export OPENAI_API_KEY=\"your-openai-api-key\"")
    sys.exit(1)

client = OpenAI(api_key=API_KEY)

def run_static_extractor():
    """Runs extract_paths.go and returns the parsed JSON candidate list."""
    print("\033[94m Running Go SSA static path extractor...\033[0m")
    cmd = [
        "go", "run", str(EXTRACTOR_SCRIPT),
        "--dir", str(TRIAL_REPO),
        "--module", "github.com/gin-gonic/gin"
    ]
    
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"\033[91m Error running extractor:\033[0m\n{result.stderr}")
        sys.exit(1)
        
    return json.loads(result.stdout)

def evaluate_with_openai(candidate, model_name="gpt-4o"):
    """Prompts OpenAI to evaluate if an isolated function is reachable."""
    print(f"Evaluating function '\033[93m{candidate['function_name']}\033[0m' with OpenAI ({model_name})...")
    
    system_prompt = (
        "You are an expert static program analysis and security auditor. "
        "Your task is to analyze Go function snippets to determine if they are reachable "
        "or dead code, and output your answer strictly as a JSON object."
    )

    user_prompt = f"""
Analyze the following Go function snippet extracted from a repository to determine if it is reachable or dead code.

Function Source Code:
```go
{candidate['source_code']}
```

Context:
- File: {candidate['file_path']}
- Function name: {candidate['function_name']}
- Target symbol/library: {candidate['target_symbol']}
- Static analyzer flagged as reachable from main(): {candidate['static_reachable']}

Respond with a JSON object with exactly these keys:
{{"is_reachable": <true|false>, "confidence": <number between 0 and 1>, "reasoning": "<one or two sentences>"}}
"""

    try:
        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
            temperature=0,
        )
        return json.loads(response.choices[0].message.content)
    except Exception as e:
        print(f"\033[91m OpenAI evaluation failed for '{candidate['function_name']}': {e}\033[0m")
        return None

def main():
    data = run_static_extractor()
    candidates = data.get("candidates", [])

    if not candidates:
        print("No candidate functions found.")
        return

    print(f"\nFound {len(candidates)} candidate function(s) in {data['target_dir']}\n")

    results = []
    for candidate in candidates:
        verdict = evaluate_with_openai(candidate)
        results.append((candidate, verdict))

    print("\n=== Trial Run Results ===")
    for candidate, verdict in results:
        print(f"\nFunction:         {candidate['function_name']} ({candidate['file_path']})")
        print(f"Static reachable: {candidate['static_reachable']}")
        if verdict is None:
            print("AI verdict:       <failed>")
            continue
        print(f"AI reachable:     {verdict.get('is_reachable')} (confidence {verdict.get('confidence')})")
        print(f"Reasoning:        {verdict.get('reasoning')}")

if __name__ == "__main__":
    main()