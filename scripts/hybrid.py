import argparse
import json
import os
import sys
from openai import OpenAI
from anthropic import Anthropic
from google import genai

def load_prompts(prompts_path="prompts/prompts.json"):
    if not os.path.exists(prompts_path):
        print(f"Prompts file not found at: {prompts_path}")
        sys.exit(1)
    with open(prompts_path, "r", encoding="utf-8") as f:
        return json.load(f)

def build_messages(finding: dict, mode: str = "zero") -> list:
    prompts = load_prompts()
    messages = [{"role": "system", "content": prompts.get("system_prompt", "")}]
    
    if mode == "one":
        messages.extend(prompts.get("one_shot", []))
    elif mode == "few":
        messages.extend(prompts.get("few_shot", []))
    
    user_prompt = f"""You are an expert Application Security and Static Analysis Engineer.
Your task is to eliminate False Positives by semantically validating whether a discovered code path actually triggers a known vulnerability.

VULNERABILITY DETAILS:
- ID: {finding['vulnerability_id']}
- Package: {finding['package_name']} (Installed Version: {finding['installed_version']})
- Summary: {finding['summary']}

DISCOVERED CODE CONTEXT:
- Function: {finding['candidate_function']['function_name']}
- Location: {finding['candidate_function']['file_path']}:{finding['candidate_function']['line_number']}
- Source Snippet / Reference:
{finding['candidate_function']['source_code']}

ANALYSIS INSTRUCTIONS:
1. Determine if the code snippet actually invokes the vulnerable flow or vulnerable function parameters described in the OSV summary.
2. Consider whether defensive checks, sanitization, or wrapper logic render this call path safe.
3. Respond ONLY in valid JSON format with the following keys:
   - "is_true_positive": true or false,
   - "reasoning": "Brief technical explanation of why it is a true or false positive."
"""
    messages.append({"role": "user", "content": user_prompt})
    return messages

def evaluate_with_provider(finding: dict, provider: str, model: str, mode: str) -> dict:
    messages = build_messages(finding, mode=mode)
    
    try:
        # 1. Local Ollama or OpenAI (OpenAI-compatible endpoints)
        if provider in ["openai", "ollama"]:
            base_url = "http://localhost:11434/v1" if provider == "ollama" else None
            api_key = "ollama" if provider == "ollama" else os.environ.get("OPENAI_API_KEY")
            
            client = OpenAI(api_key=api_key, base_url=base_url)
            response = client.chat.completions.create(
                model=model,
                messages=messages,
                response_format={"type": "json_object"}
            )
            return json.loads(response.choices[0].message.content)

        # 2. Anthropic Claude
        elif provider == "anthropic":
            client = Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
            # Extract system prompt for Anthropic's top-level parameter
            system_content = messages[0]["content"] if messages[0]["role"] == "system" else ""
            chat_messages = [m for m in messages if m["role"] != "system"]
            
            response = client.messages.create(
                model=model,
                max_tokens=1024,
                system=system_content,
                messages=chat_messages
            )
            return json.loads(response.content[0].text)

        # 3. Google Gemini
        elif provider == "gemini":
            client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))
            # Combine system instruction and messages for Gemini config
            system_content = messages[0]["content"] if messages[0]["role"] == "system" else ""
            
            # Format chat history for Gemini SDK
            contents = "\n\n".join([f"{m['role'].upper()}: {m['content']}" for m in messages if m["role"] != "system"])
            
            response = client.models.generate_content(
                model=model,
                contents=contents,
                config={
                    "system_instruction": system_content,
                    "response_mime_type": "application/json"
                }
            )
            return json.loads(response.text)
            
        else:
            raise ValueError(f"Unsupported provider: {provider}")

    except Exception as e:
        print(f"LLM evaluation failed for {finding['vulnerability_id']} using {provider}: {e}")
        return {"is_true_positive": False, "reasoning": f"Error during {provider} invocation: {e}"}

def main():
    parser = argparse.ArgumentParser(description="Hybrid AI Reachability Analyzer with Multi-Provider Support")
    parser.add_argument("findings_file", help="Path to input findings JSON")
    parser.add_argument("--prompt-mode", choices=["zero", "one", "few"], default="zero", help="Prompting tier toggle")
    parser.add_argument("--provider", choices=["openai", "ollama", "anthropic", "gemini"], default="openai", help="LLM backend provider")
    parser.add_argument("--model", default="gpt-4o", help="Model name (e.g., gpt-4o, claude-3-5-sonnet-20241022, gemini-2.5-flash, llama3)")
    args = parser.parse_args()

    if not os.path.exists(args.findings_file):
        print(f"Findings file not found at: {args.findings_file}")
        sys.exit(1)

    with open(args.findings_file, "r") as f:
        findings = json.load(f)

    print(f"Loaded {len(findings)} total findings. Provider: {args.provider.upper()} | Model: {args.model} | Mode: {args.prompt_mode.upper()}")
    
    triage_queue = [f for f in findings if f.get("needs_llm_triage", False)]
    print(f"Filtered down to {len(triage_queue)} candidates requiring LLM semantic triage.\n")

    results = []
    for idx, finding in enumerate(triage_queue, 1):
        print(f"[{idx}/{len(triage_queue)}] Evaluating {finding['vulnerability_id']} via {args.provider}...")
        
        assessment = evaluate_with_provider(finding, provider=args.provider, model=args.model, mode=args.prompt_mode)
        
        finding["llm_assessment"] = assessment
        results.append(finding)
        
        status = "TRUE POSITIVE" if assessment.get("is_true_positive") else "FALSE POSITIVE (Mitigated)"
        print(f"   -> Verdict: {status}")
        print(f"   -> Reasoning: {assessment.get('reasoning')}\n")

    output_report = f"hybrid_evaluation_report_{args.provider}.json"
    with open(output_report, "w") as f:
        json.dump(results, f, indent=2)
        
    print(f"Triage complete. Report saved to {output_report}")

if __name__ == "__main__":
    main()