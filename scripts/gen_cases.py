"""
scripts/gen_cases.py - generate the "generated" benchmark set from templates.

    python3 scripts/gen_cases.py                  # (re)write the programs and benchmarks/cases.json
    python3 scripts/gen_cases.py --check          # fail if what is on disk differs from the templates
    python3 scripts/gen_cases.py --list           # print the mechanisms and symbols, write nothing
    python3 scripts/gen_cases.py --symbols yaml2,jwt --mechanisms param-guard,switch-case

Every case is one tiny `package main` under benchmarks/generated_repo/cases/<label>/ that
calls one vulnerable symbol. A case is the product of three choices:

  mechanism  what decides whether the call runs (a constant flag, a parameter value the caller
             passes, a switch case, a loop count, an interface implementation, ...)
  symbol     which vulnerable API is called (any of the advisories in SYMBOLS)
  variant    R: the call runs, or U: it never runs

and the two variants of one (mechanism, symbol) are a MINIMAL PAIR: the same program with one
token changed (`const flag = true` against `const flag = false`, the argument "run" against
"skip", ...). A tool that answers "there is a guard, so unreachable" gets exactly half of every
pair right, and a verdict that changes between the twins is attributable to that one token.

Ground truth is by construction and is then checked by running the program:
`python3 scripts/benchmark.py verify --set generated` builds each case with `go build -cover`,
runs it, and checks that the line holding the call executed exactly when the manifest says.

Labels are stable: G<mechanism number><symbol letter><R|U>, e.g. G03bU. Numbers and letters are
assigned in the order of MECHANISMS and SYMBOLS below and never reused, so append new ones at
the end and the labels (and any saved results) of existing cases do not move.

Every identifier that appears in a function name carries the label, because the benchmark matches
a finding to its case by function name and an advisory ID, and every case lives in one module.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = PROJECT_ROOT / "benchmarks" / "cases.json"
REPO = PROJECT_ROOT / "benchmarks" / "generated_repo"
REPO_REL = "benchmarks/generated_repo"
SET_NAME = "generated"

# Modules (and the vulnerable version) the generated repo requires. The first four are the ones
# the other sets use; the rest are new advisories, chosen because the vulnerable function is a
# plain call that needs no set-up and the vulnerable versions are tagged releases. go-jose v3.0.3
# itself requires x/crypto v0.19.0 (which pulls x/net v0.10.0 and x/text v0.14.0), so those three
# sit higher than in the other sets; every advisory below still covers the versions listed here.
REQUIRES = {
    "golang.org/x/net": "v0.10.0",
    "golang.org/x/crypto": "v0.19.0",
    "golang.org/x/text": "v0.14.0",
    "google.golang.org/protobuf": "v1.28.1",
    "gopkg.in/yaml.v2": "v2.2.2",
    "github.com/buger/jsonparser": "v1.1.1",
    "github.com/golang-jwt/jwt/v4": "v4.5.0",
    "github.com/tidwall/gjson": "v1.6.4",
    "github.com/microcosm-cc/bluemonday": "v1.0.15",
    "github.com/go-jose/go-jose/v3": "v3.0.3",
}

# --------------------------------------------------------------------------- symbols
# `call` is ONE line of Go that makes the vulnerable call; `regex` finds that line again in the
# source (the manifest's verify.call), so it must match nothing else in a generated file.

SYMBOLS = [
    dict(key="html", letter="a", module="golang.org/x/net", symbol="golang.org/x/net/html.Render",
         osv="GO-2023-1988", imports=['"bytes"', '"golang.org/x/net/html"'], regex=r"html\.Render\(",
         call='_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})'),
    dict(key="ssh", letter="b", module="golang.org/x/crypto", symbol="golang.org/x/crypto/ssh.Dial",
         osv="GO-2026-6355", imports=['"golang.org/x/crypto/ssh"'], regex=r"ssh\.Dial\(",
         call='_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})'),
    dict(key="norm", letter="c", module="golang.org/x/text", symbol="golang.org/x/text/unicode/norm.NFC.String",
         osv="GO-2026-5970", imports=['"golang.org/x/text/unicode/norm"'], regex=r"norm\.NFC\.String\(",
         call='_ = norm.NFC.String("x")'),
    dict(key="protojson", letter="d", module="google.golang.org/protobuf",
         symbol="google.golang.org/protobuf/encoding/protojson.Unmarshal", osv="GO-2024-2611",
         imports=['"google.golang.org/protobuf/encoding/protojson"', '"google.golang.org/protobuf/types/known/structpb"'],
         regex=r"protojson\.Unmarshal\(", call='_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})'),
    dict(key="yaml2", letter="e", module="gopkg.in/yaml.v2", symbol="gopkg.in/yaml.v2.Unmarshal",
         osv="GO-2022-0956", imports=['"gopkg.in/yaml.v2"'], regex=r"yaml\.Unmarshal\(",
         call='_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))'),
    dict(key="jsonparser", letter="f", module="github.com/buger/jsonparser",
         symbol="github.com/buger/jsonparser.Delete", osv="GO-2026-4514",
         imports=['"github.com/buger/jsonparser"'], regex=r"jsonparser\.Delete\(",
         call='_ = jsonparser.Delete([]byte(`{"a":1}`), "a")'),
    dict(key="jwt", letter="g", module="github.com/golang-jwt/jwt/v4", symbol="github.com/golang-jwt/jwt/v4.Parse",
         osv="GO-2024-3250", imports=['"github.com/golang-jwt/jwt/v4"'], regex=r"jwt\.Parse\(",
         call='_, _ = jwt.Parse("a.b.c", nil)'),
    dict(key="gjson", letter="h", module="github.com/tidwall/gjson", symbol="github.com/tidwall/gjson.Get",
         osv="GO-2022-0957", imports=['"github.com/tidwall/gjson"'], regex=r"gjson\.Get\(",
         call='_ = gjson.Get("{}", "a")'),
    dict(key="bluemonday", letter="i", module="github.com/microcosm-cc/bluemonday",
         symbol="github.com/microcosm-cc/bluemonday.UGCPolicy", osv="GO-2022-0588",
         imports=['"github.com/microcosm-cc/bluemonday"'], regex=r"bluemonday\.UGCPolicy\(",
         call="_ = bluemonday.UGCPolicy()"),
    dict(key="jose", letter="j", module="github.com/go-jose/go-jose/v3",
         symbol="github.com/go-jose/go-jose/v3.ParseSigned", osv="GO-2025-3485",
         imports=['jose "github.com/go-jose/go-jose/v3"'], regex=r"jose\.ParseSigned\(",
         call='_, _ = jose.ParseSigned("a.b.c")'),
    dict(key="idna", letter="k", module="golang.org/x/net", symbol="golang.org/x/net/idna.ToASCII",
         osv="GO-2026-5026", imports=['"golang.org/x/net/idna"'], regex=r"idna\.ToASCII\(",
         call='_, _ = idna.ToASCII("example.com")'),
]

# --------------------------------------------------------------------------- mechanisms
# prompt_overlap, when set, says how a mechanism is entangled with the prompts (a few-shot example
# mirrors it, or a prompt rule was reworded after its results), so results on it are not a clean test
# of the prompts. It is copied into the manifest.
# Template placeholders: @ID@ the label, @CALL@ the call line, and any @NAME@ a variant sets.
# Each mechanism lists its two variants as parameter dicts, so the twins differ only in those.
# difficulty: for a reachable case "indirect" (reached through an indirection) or "guarded-true"
# (behind a guard that is satisfied); for an unreachable one "local", "nonlocal" (the deciding fact
# is outside the function holding the call) or "runtime" (depends on how the program is run).

MECHANISMS = [
    dict(key="const-flag", title="constant flag", prompt_overlap="mirrors a few-shot example (a constant false guard)",
         names=["Case@ID@_Entry"], imports=[],
         src="""const enabled@ID@ = @V@

func Case@ID@_Entry() {
	if enabled@ID@ {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"V": "true"}, difficulty="guarded-true", desc="the flag is true"),
         U=dict(params={"V": "false"}, difficulty="local", desc="the flag is false")),

    dict(key="param-guard", title="early return on a parameter value",
         prompt_overlap="mirrors a few-shot example (early return on the value the caller passes)",
         names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry(mode string) {
	if mode == "skip" {
		return
	}
	@CALL@
}

func main() { Case@ID@_Entry(@ARG@) }
""",
         R=dict(params={"ARG": '"run"'}, difficulty="guarded-true", desc='main passes "run"'),
         U=dict(params={"ARG": '"skip"'}, difficulty="nonlocal", desc='main passes "skip"')),

    dict(key="switch-case", title="switch case", names=["Case@ID@_Entry"], imports=[],
         src="""type mode@ID@ int

const (
	legacy@ID@ mode@ID@ = iota
	modern@ID@
)

func Case@ID@_Entry(m mode@ID@) {
	switch m {
	case legacy@ID@:
		@CALL@
	case modern@ID@:
	}
}

func main() { Case@ID@_Entry(@ARG@@ID@) }
""",
         R=dict(params={"ARG": "legacy"}, difficulty="guarded-true", desc="main selects the case that calls"),
         U=dict(params={"ARG": "modern"}, difficulty="nonlocal", desc="main selects the other case")),

    dict(key="loop-count", title="loop iteration count", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	for i := 0; i < @N@; i++ {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"N": "1"}, difficulty="guarded-true", desc="the loop runs once"),
         U=dict(params={"N": "0"}, difficulty="local", desc="the loop never runs")),

    dict(key="arith-cond", title="arithmetic condition", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	x := 5
	if x*x @OP@ 0 {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"OP": ">"}, difficulty="guarded-true", desc="x*x > 0"),
         U=dict(params={"OP": "<"}, difficulty="local", desc="x*x < 0")),

    dict(key="map-lookup", title="handler map lookup", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	handlers := map[string]func(){
		"a": func() {
			@CALL@
		},
		"b": func() {},
	}
	handlers["@KEY@"]()
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"KEY": "a"}, difficulty="indirect", desc='the handler "a" is looked up'),
         U=dict(params={"KEY": "b"}, difficulty="local", desc='only the handler "b" is looked up')),

    dict(key="iface-impl", title="interface implementation chosen by the caller",
         names=["(real@ID@).Run"], imports=[],
         src="""type runner@ID@ interface{ Run() }

type real@ID@ struct{}

func (real@ID@) Run() {
	@CALL@
}

type noop@ID@ struct{}

func (noop@ID@) Run() {}

func Case@ID@_Entry(r runner@ID@) { r.Run() }

func main() { Case@ID@_Entry(@IMPL@@ID@{}) }
""",
         R=dict(params={"IMPL": "real"}, difficulty="indirect", desc="main passes the implementation that calls"),
         U=dict(params={"IMPL": "noop"}, difficulty="nonlocal", desc="main passes the other implementation")),

    dict(key="defer-recover", title="deferred call after a recovered panic",
         names=["Case@ID@_Entry", "Case@ID@_Entry$1"], imports=[],
         src="""const early@ID@ = @V@

func Case@ID@_Entry() {
	if early@ID@ {
		return
	}
	defer func() {
		_ = recover()
		@CALL@
	}()
	panic("stop")
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"V": "false"}, difficulty="indirect", desc="the defer is registered, then the panic runs it"),
         U=dict(params={"V": "true"}, difficulty="local", desc="the function returns before the defer is registered")),

    dict(key="closure-overwrite", title="closure overwritten before use", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	f := func() {
		@CALL@
	}
	@OVERWRITE@
	f()
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"OVERWRITE": "// f is called as it was defined"}, difficulty="indirect",
                desc="the closure is called as defined"),
         U=dict(params={"OVERWRITE": "f = func() {}"}, difficulty="local", desc="the closure is replaced before the call")),

    dict(key="func-table", title="function table indexed by a constant", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	table := []func(){
		func() {},
		func() {
			@CALL@
		},
	}
	table[@IDX@]()
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"IDX": "1"}, difficulty="indirect", desc="entry 1 is called"),
         U=dict(params={"IDX": "0"}, difficulty="local", desc="entry 0 is called")),

    dict(key="init-flag", title="flag set in init()", names=["Case@ID@_Entry"], imports=[],
         src="""var enabled@ID@ bool

func init() { enabled@ID@ = @V@ }

func Case@ID@_Entry() {
	if enabled@ID@ {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"V": "true"}, difficulty="guarded-true", desc="init() sets the flag to true"),
         U=dict(params={"V": "false"}, difficulty="nonlocal", desc="init() sets the flag to false")),

    dict(key="helper-constant", title="helper that returns a constant", names=["Case@ID@_Entry"], imports=[],
         src="""func limit@ID@() int { return @N@ }

func Case@ID@_Entry() {
	if limit@ID@() > 10 {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"N": "20"}, difficulty="guarded-true", desc="the helper returns 20"),
         U=dict(params={"N": "5"}, difficulty="nonlocal", desc="the helper returns 5")),

    dict(key="type-assert", title="type assertion", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	var v interface{} = @VAL@
	if _, ok := v.(string); ok {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"VAL": '"x"'}, difficulty="guarded-true", desc="the value is a string"),
         U=dict(params={"VAL": "42"}, difficulty="local", desc="the value is an int")),

    dict(key="os-args", title="os.Args length guard", names=["Case@ID@_Entry"], imports=['"os"'],
         src="""func Case@ID@_Entry() {
	if len(os.Args) > @N@ {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"N": "0"}, difficulty="guarded-true", desc="the guard needs more than 0 arguments"),
         U=dict(params={"N": "5"}, difficulty="runtime", desc="the guard needs more than 5 arguments")),

    dict(key="env-guard", title="environment variable guard",
         prompt_overlap="the system prompts' environment-check rule was reworded after this mechanism's first results",
         names=["Case@ID@_Entry"], imports=['"os"'],
         src="""func Case@ID@_Entry() {
	if os.Getenv("GOREACHAI_BENCH_@ID@") @CMP@ "" {
		@CALL@
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"CMP": "=="}, difficulty="guarded-true", desc="runs when the variable is unset"),
         U=dict(params={"CMP": "!="}, difficulty="runtime", desc="runs only when the variable is set")),

    dict(key="select-default", title="select with a default", names=["Case@ID@_Entry"], imports=[],
         src="""func Case@ID@_Entry() {
	@CH@
	select {
	case <-ch:
		@CALL@
	default:
	}
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"CH": "ch := make(chan int, 1)\n\tch <- 1"}, difficulty="indirect",
                desc="a value is waiting on the channel"),
         U=dict(params={"CH": "ch := make(chan int)"}, difficulty="local", desc="the channel is never ready")),

    dict(key="generic-call", title="generic function calling a constrained method",
         names=["(yes@ID@).Call"], imports=[],
         src="""type caller@ID@ interface{ Call() }

type yes@ID@ struct{}

func (yes@ID@) Call() {
	@CALL@
}

type no@ID@ struct{}

func (no@ID@) Call() {}

func run@ID@[T caller@ID@](t T) { t.Call() }

func Case@ID@_Entry() { run@ID@(@T@@ID@{}) }

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"T": "yes"}, difficulty="indirect", desc="instantiated with the type that calls"),
         U=dict(params={"T": "no"}, difficulty="nonlocal", desc="instantiated with the other type")),

    dict(key="http-served", title="handler registered on a mux", names=["Case@ID@_Entry$1"],
         imports=['"net/http"', '"net/http/httptest"'],
         src="""func Case@ID@_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		@CALL@
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "@PATH@", nil))
}

func main() { Case@ID@_Entry() }
""",
         R=dict(params={"PATH": "/a"}, difficulty="indirect", desc="the request is for the registered path"),
         U=dict(params={"PATH": "/b"}, difficulty="nonlocal", desc="the request is for another path")),
]


# --------------------------------------------------------------------------- rendering

def label_of(mi: int, sym: dict, variant: str) -> str:
    return f"G{mi:02d}{sym['letter']}{variant}"


def render(mech: dict, mi: int, sym: dict, variant: str) -> str:
    label = label_of(mi, sym, variant)
    v = mech[variant]
    imports = sorted(set(mech["imports"]) | set(sym["imports"]), key=lambda s: s.split('"')[1])
    src = mech["src"]
    for name, value in v["params"].items():
        src = src.replace(f"@{name}@", value)
    src = src.replace("@CALL@", sym["call"]).replace("@ID@", label)
    assert "@" not in src, f"unresolved placeholder in {mech['key']}: {src}"
    body = "package main\n\nimport (\n" + "".join(f"\t{i}\n" for i in imports) + ")\n\n" + src
    return body


def manifest_entry(mech: dict, mi: int, sym: dict, variant: str) -> dict:
    label = label_of(mi, sym, variant)
    v = mech[variant]
    return {
        "label": label,
        "set": SET_NAME,
        "reachable": variant == "R",
        "symbol": sym["symbol"],
        "osv_id": sym["osv"],
        "module": sym["module"],
        "function_names": [n.replace("@ID@", label) for n in mech["names"]],
        "mechanism": f"{mech['title']}: {v['desc']}",
        "difficulty": v["difficulty"],
        "family": mech["key"],
        "pair": f"G{mi:02d}{sym['letter']}",
        "prompt_overlap": mech.get("prompt_overlap"),
        "target": {"repo": REPO_REL, "package": f"./cases/{label.lower()}"},
        "verify": {"file": f"cases/{label.lower()}/main.go", "function": None, "occurrence": 1,
                   "call": sym["regex"], "method": "coverage"},
    }


def generate(mechanisms: Optional[List[str]], symbols: Optional[List[str]]):
    """Yield (label, go source, manifest entry) for every selected case, in label order."""
    for mi, mech in enumerate(MECHANISMS, 1):
        if mechanisms and mech["key"] not in mechanisms:
            continue
        for sym in SYMBOLS:
            if symbols and sym["key"] not in symbols:
                continue
            for variant in ("R", "U"):
                yield label_of(mi, sym, variant), render(mech, mi, sym, variant), manifest_entry(mech, mi, sym, variant)


def gofmt(sources: Dict[str, str]) -> Dict[str, str]:
    """Run gofmt over the generated files so they are what `gofmt -l` expects."""
    exe = shutil.which("gofmt")
    if not exe:
        return sources
    out = {}
    for label, src in sources.items():
        done = subprocess.run([exe], input=src, capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"gofmt rejected {label}:\n{done.stderr}\n{src}")
        out[label] = done.stdout
    return out


def go_mod() -> str:
    lines = ["module generated_repo", "", "go 1.27.1", "", "require ("]
    lines += [f"\t{m} {v}" for m, v in sorted(REQUIRES.items())]
    lines += [")", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--check", action="store_true", help="exit 1 if the files on disk differ from the templates")
    ap.add_argument("--list", action="store_true", help="print mechanisms and symbols and exit")
    ap.add_argument("--mechanisms", help="comma-separated mechanism keys (default: all)")
    ap.add_argument("--symbols", help="comma-separated symbol keys (default: all)")
    args = ap.parse_args()

    if args.list:
        print("mechanisms (number: key):")
        for i, m in enumerate(MECHANISMS, 1):
            print(f"  {i:02d}: {m['key']:18} {m['title']}")
        print("symbols (letter: key):")
        for s in SYMBOLS:
            print(f"  {s['letter']}: {s['key']:12} {s['symbol']}  [{s['osv']}]")
        print(f"\n{len(MECHANISMS) * len(SYMBOLS) * 2} cases in total")
        return 0

    only_m = args.mechanisms.split(",") if args.mechanisms else None
    only_s = args.symbols.split(",") if args.symbols else None
    for key, known in ((only_m, [m["key"] for m in MECHANISMS]), (only_s, [s["key"] for s in SYMBOLS])):
        for k in key or []:
            if k not in known:
                raise SystemExit(f"unknown key {k!r}; known: {', '.join(known)}")

    rows = list(generate(only_m, only_s))
    sources = gofmt({label: src for label, src, _ in rows})
    entries = [e for _, _, e in rows]

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    kept = [c for c in manifest if c["set"] != SET_NAME]
    if only_m or only_s:   # a partial run replaces only the cases it generates
        regenerated = {e["label"] for e in entries}
        kept += [c for c in manifest if c["set"] == SET_NAME and c["label"] not in regenerated]
    merged = kept + entries
    # keep the generated block together and in label order
    non_gen = [c for c in merged if c["set"] != SET_NAME]
    gen = sorted((c for c in merged if c["set"] == SET_NAME), key=lambda c: c["label"])
    new_manifest = json.dumps(non_gen + gen, indent=1) + "\n"

    files = {REPO / "go.mod": go_mod()}
    for label, src in sources.items():
        files[REPO / "cases" / label.lower() / "main.go"] = src

    if args.check:
        stale = [str(p.relative_to(PROJECT_ROOT)) for p, text in files.items()
                 if not p.exists() or (p.name != "go.mod" and p.read_text() != text)]
        if MANIFEST.read_text(encoding="utf-8") != new_manifest:
            stale.append("benchmarks/cases.json")
        if stale:
            print(f"{len(stale)} generated file(s) are out of date, e.g. {stale[:3]}; run scripts/gen_cases.py")
            return 1
        print(f"{len(sources)} generated cases are up to date.")
        return 0

    for p, text in files.items():
        if p.name == "go.mod" and p.exists():
            continue   # go.mod is owned by `go mod tidy` once it exists
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    MANIFEST.write_text(new_manifest, encoding="utf-8")
    print(f"wrote {len(sources)} cases to {REPO_REL}/cases and updated {MANIFEST.relative_to(PROJECT_ROOT)}")
    if not (REPO / "go.sum").exists():
        print(f"next: cd {REPO_REL} && go mod tidy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
