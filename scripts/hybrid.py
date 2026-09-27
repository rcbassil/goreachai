#!/usr/bin/env python3
"""
scripts/hybrid.py
Trial run orchestrator for AI-Assisted Reachability Analysis using OpenAI.
Consumes JSON from extract_paths.go, sends snippets to OpenAI (e.g., gpt-4o),
and prints comparative results for the project proposal.
"""

import json
import os
import re
import shutil
import sys
import subprocess
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from openai import OpenAI

# Directories
PROJECT_ROOT = Path(__file__).resolve().parent.parent
TRIAL_REPO = PROJECT_ROOT / "benchmarks" / "trial_run_repo"
EXTRACTOR_SCRIPT = PROJECT_ROOT / "pkg" / "static" / "extract_paths.go"
OUTPUT_FILE = PROJECT_ROOT / "outputs" / "hybrid-results.json"

# Context gathering limits
MAX_FILE_CHARS = 12000      # send the whole file if it fits, otherwise a window
WINDOW_LINES = 40           # lines kept on each side of the function in a large file
MAX_HEADER_LINES = 60       # package clause + imports kept for a large file
REFERENCE_CONTEXT_LINES = 2      # lines shown on each side of a reference
MAX_REFERENCES = 10

TOP_LEVEL_DECL_RE = re.compile(r"^(func|type|var|const)\b")
FUNC_DECL_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)")


API_KEY = os.getenv("OPENAI_API_KEY")
if not API_KEY:
    print("\033[91m Error: OPENAI_API_KEY environment variable is not set.\033[0m")
    print("Run: export OPENAI_API_KEY=\"your-openai-api-key\"")
    sys.exit(1)

client = OpenAI(api_key=API_KEY)

# Vulnerable packages the extractor checks candidate functions against. Each one here
# has a known CVE in benchmarks/trial_run_repo/go.mod; adding a package here only makes
# the extractor look for references to it, it does not by itself add any test cases for
# it (see benchmarks/trial_run_repo/main.go's FP9-FP12 for the current ones).
TARGET_MODULES = [
    "github.com/gin-gonic/gin",
    "golang.org/x/net/html",
    "golang.org/x/crypto/ssh",
    "golang.org/x/text/unicode/norm",
    "google.golang.org/protobuf/encoding/protojson",
]

def run_static_extractor():
    """Runs extract_paths.go and returns the parsed JSON candidate list."""
    print("\033[94m Running Go SSA static path extractor...\033[0m")
    cmd = [
        "go", "run", str(EXTRACTOR_SCRIPT),
        "--dir", str(TRIAL_REPO),
        "--module", ",".join(TARGET_MODULES),
    ]
    
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"\033[91m Error running extractor:\033[0m\n{result.stderr}")
        sys.exit(1)
        
    return json.loads(result.stdout)

def read_lines(path):
    """Returns the file's lines, or None if it cannot be read."""
    try:
        return Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None

def get_file_context(candidate):
    """
    Returns the source of the file containing the candidate.
    Small files are returned whole. For large files, returns the package/imports
    header plus a window of lines around the function.
    """
    lines = read_lines(candidate["file_path"])
    if lines is None:
        return None

    text = "\n".join(lines)
    if len(text) <= MAX_FILE_CHARS:
        return text

    header = []
    for line in lines[:MAX_HEADER_LINES]:
        if TOP_LEVEL_DECL_RE.match(line):
            break
        header.append(line)

    offset = text.find(candidate["source_code"])
    if offset < 0:
        return "\n".join(header)

    start_line = text[:offset].count("\n")
    end_line = start_line + candidate["source_code"].count("\n")
    window_start = max(len(header), start_line - WINDOW_LINES)
    window_end = min(len(lines), end_line + WINDOW_LINES + 1)

    parts = header + ["// ... (lines omitted) ..."] + lines[window_start:window_end]
    if window_end < len(lines):
        parts.append("// ... (lines omitted) ...")
    return "\n".join(parts)

def find_references(candidate, repo_root):
    """
    Searches every .go file under repo_root for references to the candidate by name:
    direct calls, but also uses as a value (map entries, callbacks, reflection targets).
    Returns a list of dicts with the file, line, enclosing function and a code snippet.
    This is a textual search: it can miss references built dynamically (for example
    from a string) and can match unrelated identifiers that share the same name.
    """
    name = candidate["function_name"]
    ref_re = re.compile(rf"\b{re.escape(name)}\b")
    sites = []

    for go_file in sorted(Path(repo_root).rglob("*.go")):
        if "vendor" in go_file.parts:
            continue
        lines = read_lines(go_file)
        if lines is None:
            continue

        enclosing = None
        for i, line in enumerate(lines):
            decl = FUNC_DECL_RE.match(line)
            if decl:
                enclosing = decl.group(1)
                continue  # skips the definition line itself
            if line.lstrip().startswith("//") or not ref_re.search(line):
                continue

            lo = max(0, i - REFERENCE_CONTEXT_LINES)
            hi = min(len(lines), i + REFERENCE_CONTEXT_LINES + 1)
            sites.append({
                "file": str(go_file),
                "line": i + 1,
                "enclosing_function": enclosing,
                "snippet": "\n".join(lines[lo:hi]),
            })
            if len(sites) >= MAX_REFERENCES:
                return sites
    return sites

def format_references(sites):
    if not sites:
        return "No references to this function were found in the repository."
    blocks = []
    for site in sites:
        where = site["enclosing_function"] or "package level"
        blocks.append(
            f"{site['file']}:{site['line']} (inside {where})\n```go\n{site['snippet']}\n```"
        )
    return "\n\n".join(blocks)

def evaluate_with_openai(candidate, repo_root, model_name="gpt-4o"):
    """Prompts OpenAI to evaluate a function's reachability using its surrounding context."""
    print(f"Evaluating function '\033[93m{candidate['function_name']}\033[0m' with OpenAI ({model_name})...")

    file_context = get_file_context(candidate)
    if file_context is None:
        file_context = "(the containing file could not be read)"
    references = format_references(find_references(candidate, repo_root))

    system_prompt = (
        "You are an expert static program analysis and security auditor. "
        "Your task is to perform semantic reachability analysis on Go codebases to identify true vulnerability exposure vs. static analysis false positives."
        "Rules for Evaluation:"
        "1. Trace call paths starting from entry points (e.g., main(), init(), exported API handlers)."
        "2. Do NOT mark a vulnerable package call as reachable simply because its parent function is invoked."
        "3. Perform control-flow evaluation: examine boolean flags, return values of preceding functions, struct type assertions, and guard clauses."
        "4. If a call path is logically or structurally impossible to execute at runtime, classify it as unreachable and cite the exact guard condition blocking execution."
    )

    user_prompt = f"""
Analyze the following Go codebase for reachability of calls into the vulnerable package `{candidate['target_symbol']}`.
Do not just check if a function is invoked from main().
For every call path starting from main(), 
evaluate the logical conditions (e.g., constant expressions, return values of preceding functions, struct implementations) to verify if the code block containing the vulnerable call can actually execute at runtime.
If a path is blocked by a runtime impossibility, mark it as UNREACHABLE and state the exact line/condition causing the block.

Target function:
```go
{candidate['source_code']}
```

Containing file ({candidate['file_path']}):
```go
{file_context}
```

References to `{candidate['function_name']}` found in the repository (textual search; includes
direct calls and uses as a value, such as map entries, callbacks or reflection targets):
{references}

Additional context:
- Function name: {candidate['function_name']}
- Target symbol/library: {candidate['target_symbol']}
- Static analyzer flagged as reachable from main(): {candidate['static_reachable']}

A function is reachable if there is a chain of calls or references from main() (or init functions)
to it, including indirect invocation through function values, maps, interfaces or reflection.
A reference from inside another unreachable function does not make it reachable.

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

MAX_COLUMN_WIDTH = 30       # cap for every column except the last (reasoning)
MIN_LAST_COLUMN_WIDTH = 20

def format_table(headers, rows):
    """
    Renders rows of strings as an ASCII table. Long cells are word-wrapped; the last
    column takes whatever width is left in the terminal.
    """
    terminal_width = shutil.get_terminal_size((120, 24)).columns
    widths = [
        min(max(len(header), *(len(row[i]) for row in rows)), MAX_COLUMN_WIDTH)
        for i, header in enumerate(headers)
    ]
    # Total line width is the sum of column widths plus "| " and " |" around each cell.
    other_columns = sum(widths[:-1]) + 3 * len(headers) + 1
    widths[-1] = max(MIN_LAST_COLUMN_WIDTH, terminal_width - other_columns)

    separator = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def render_row(cells):
        wrapped = [
            textwrap.wrap(cell, width, break_long_words=True) or [""]
            for cell, width in zip(cells, widths)
        ]
        height = max(len(lines) for lines in wrapped)
        out = []
        for line_index in range(height):
            parts = [
                (lines[line_index] if line_index < len(lines) else "").ljust(width)
                for lines, width in zip(wrapped, widths)
            ]
            out.append("| " + " | ".join(parts) + " |")
        return "\n".join(out)

    lines = [separator, render_row(headers), separator]
    for row in rows:
        lines.append(render_row(row))
        lines.append(separator)
    return "\n".join(lines)

def format_results_table(results, target_dir):
    """Builds the comparison table of static verdict vs AI verdict for each candidate."""
    headers = ["Function", "Location", "Static", "AI", "Confidence", "Reasoning"]
    rows = []
    for candidate, verdict in results:
        try:
            file_path = os.path.relpath(candidate["file_path"], target_dir)
        except ValueError:
            file_path = candidate["file_path"]
        line = candidate.get("line_number")
        location = f"{file_path}:{line}" if line else file_path
        static = "reachable" if candidate["static_reachable"] else "unreachable"

        if verdict is None:
            ai, confidence, reasoning = "failed", "-", "OpenAI call failed, see the error above."
        else:
            ai = "reachable" if verdict.get("is_reachable") else "unreachable"
            confidence = str(verdict.get("confidence", "-"))
            reasoning = str(verdict.get("reasoning", ""))

        rows.append([candidate["function_name"], location, static, ai, confidence, reasoning])
    return format_table(headers, rows)

def build_results_json(results, target_dir, model_name):
    """Builds the JSON-serializable payload written to OUTPUT_FILE."""
    candidates_out = []
    for candidate, verdict in results:
        entry = {
            "function_name": candidate["function_name"],
            "file_path": candidate["file_path"],
            "line_number": candidate.get("line_number"),
            "target_symbol": candidate.get("target_symbol"),
            "static_reachable": candidate["static_reachable"],
            "ai_reachable": None,
            "confidence": None,
            "reasoning": None,
            "error": None,
        }
        if verdict is None:
            entry["error"] = "OpenAI call failed; see the console output for details."
        else:
            entry["ai_reachable"] = verdict.get("is_reachable")
            entry["confidence"] = verdict.get("confidence")
            entry["reasoning"] = verdict.get("reasoning")
        candidates_out.append(entry)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_dir": target_dir,
        "model": model_name,
        "candidates": candidates_out,
    }

def write_results_json(payload):
    """Writes payload to OUTPUT_FILE as JSON, creating its parent directory if needed."""
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"\nWrote results to {OUTPUT_FILE.relative_to(PROJECT_ROOT)}")

def main():
    data = run_static_extractor()
    candidates = data.get("candidates", [])

    if not candidates:
        print("No candidate functions found.")
        return

    print(f"\nFound {len(candidates)} candidate function(s) in {data['target_dir']}\n")

    model_name = "gpt-4o"
    results = []
    for candidate in candidates:
        verdict = evaluate_with_openai(candidate, data["target_dir"], model_name)
        results.append((candidate, verdict))

    print("\n=== Trial Run Results ===")
    print(format_results_table(results, data["target_dir"]))

    write_results_json(build_results_json(results, data["target_dir"], model_name))

if __name__ == "__main__":
    main()