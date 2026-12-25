"""Rastreia a origem do dado que chega ao sink. A heurística é uma pista para triagem, não uma prova."""
import json, re
from pathlib import Path
from . import htmlreport

TOOLS = {"semgrep", "bandit", "codeql"}
LABEL = {"externa": "Entrada externa", "parametro": "Parâmetro de função",
         "indeterminada": "Indeterminada", "constante": "Valor fixo"}
RANK = list(LABEL)
EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".php", ".c", ".cpp", ".h", ".rb", ".go"}
SOURCE = re.compile(
    r"\b(?:request|req)\s*\.\s*(?:args|form|values|json|data|files|cookies|headers|query|body|params|GET|POST|get_json|getParameter|getHeader)"
    r"|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|\bsys\.argv\b|\bprocess\.(?:argv|env)\b|\bos\.(?:environ|getenv)\b"
    r"|\b(?:input|getenv|readline|recv|recvfrom|fgets|gets|scanf|prompt)\s*\(|\bargv\s*\[|\bsys\.stdin\b"
    r"|\blocation\.(?:search|hash|href)\b|\bdocument\.(?:cookie|URL|referrer)\b|\bConsole\.ReadLine\b|\bparams\[")
STRING = re.compile(r"""([rRbBuUfF]{0,2})("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)""")
NAME = re.compile(r"(?<![\w.$])(\$?[A-Za-z_]\w*)(?![\w$])(?!\s*(?:\(|=(?!=)|:(?!:)))")
CALL = re.compile(r"[\w\]\)]\s*\(")
HEADERS = [re.compile(p) for p in (
    r"^\s*(?:async\s+)?def\s+(?P<f>\w+)\s*\((?P<p>.*)\)",
    r"\bfunction\b\s*(?P<f>\w*)\s*\((?P<p>[^)]*)\)",
    r"(?:\b(?P<f>\w+)\s*=\s*(?:async\s*)?)?(?:\((?P<p>[^()]*)\)|\b(?P<q>\w+))\s*(?::\s*[\w<>\[\]]+\s*)?=>",
    r"^\s*(?!(?:if|for|while|switch|else|return|catch)\b)(?:[\w<>\[\],\*]+\s+)+\*?(?P<f>\w+)\s*\((?P<p>[^;]*)\)\s*(?:throws [\w, .]+)?\{?\s*$")]
KEYWORDS = set("""and or not in is if else for while return await new True False None true false null undefined this self
    const let var str int float bool len lambda typeof void char String""".split())


def _clean(line):
    def repl(m):
        prefix, s = m[1], m[2]
        if s[0] == "`":
            return " ".join(["''", *re.findall(r"\$\{([^}]*)\}", s)])
        if "f" in prefix.lower():
            return " ".join(["''", *re.findall(r"\{([^{}:!]*)", s)])
        return "''"
    return re.split(r"#|//", STRING.sub(repl, line))[0]


def _statement(lines, i):
    """Junta até 8 linhas enquanto houver parênteses abertos."""
    out = ""
    for line in lines[i:i + 8]:
        out += " " + _clean(line)
        if out.count("(") + out.count("[") <= out.count(")") + out.count("]"):
            break
    return out


def _names(expr):
    return [n for n in dict.fromkeys(NAME.findall(expr)) if n not in KEYWORDS]


def _function(lines, at):
    indent = len(lines[at]) - len(lines[at].lstrip())
    for i in range(at, max(-1, at - 200), -1):
        line = _clean(lines[i])
        for rx in HEADERS:
            m = rx.search(line)
            if m and (i == at or len(line) - len(line.lstrip()) < indent or not indent):
                g = m.groupdict()
                params = g.get("p") or g.get("q") or ""
                names = [re.findall(r"\$?\w+", re.split(r"[:=]", p)[0]) for p in params.split(",")]
                return i, g.get("f"), {n[-1] for n in names if n} - {"self", "cls"}
    return max(0, at - 200), None, set()


def _trace(lines, at, shown):
    start, func, params = _function(lines, at)
    steps, seen = {at}, set()
    sink = _statement(lines, at)

    def follow(name, depth):
        if name in seen:
            return "constante"
        seen.add(name)
        rx = re.compile(rf"(?<![\w.$]){re.escape(name)}\s*(?::\s*[\w\[\]]+\s*)?[+.]?=(?![=>])(?P<v>.*)")
        results = []
        for i in range(at - 1, start - 1, -1):
            if not rx.search(_clean(lines[i])):
                continue
            m = rx.search(_statement(lines, i))
            steps.add(i)
            value = m["v"]
            if SOURCE.search(value):
                results.append("externa")
            elif names := _names(value):
                results += [follow(n, depth + 1) if depth < 6 else "indeterminada" for n in names]
            else:
                results.append("indeterminada" if CALL.search(value) else "constante")
        if name in params:
            steps.add(start)
            results.append("parametro")
        return min(results or ["indeterminada"], key=RANK.index)

    if SOURCE.search(sink):
        kind = "externa"
    else:
        args = sink[sink.find("(") + 1:] if "(" in sink else sink.partition("=")[2]
        results = [follow(n, 0) for n in _names(args)]
        if not results:
            results = ["indeterminada" if CALL.search(args) or not args.strip() else "constante"]
        kind = min(results, key=RANK.index)

    if kind == "parametro" and func:
        call = re.compile(rf"(?<![\w$]){re.escape(func)}\s*\(")
        steps.update([i for i, l in enumerate(lines) if i != start and call.search(_clean(l))][:3])
    return {"classe": kind, "metodo": "heurística",
            "passos": [{"local": f"{shown}:{i + 1}", "codigo": lines[i].strip()[:200]} for i in sorted(steps)]}


def _codeql(path, read, prefix=""):
    try:
        runs = json.loads(path.read_text(errors="replace")).get("runs", [])
    except (OSError, ValueError):
        return {}
    out = {}
    for result in (x for r in runs for x in r.get("results", [])):
        try:
            flow = result["codeFlows"][0]["threadFlows"][0]["locations"]
            steps = []
            for item in flow:
                loc = item["location"]["physicalLocation"]
                uri, n = prefix + loc["artifactLocation"]["uri"], loc["region"]["startLine"]
                lines = read(f"{uri}:{n}")[0]
                steps.append({"local": f"{uri}:{n}", "codigo": lines[n - 1].strip()[:200] if lines else ""})
            sink = result["locations"][0]["physicalLocation"]
            key = f'{prefix}{sink["artifactLocation"]["uri"]}:{sink["region"]["startLine"]}'
        except (KeyError, IndexError):
            continue
        external = any(SOURCE.search(s["codigo"]) for s in steps[:1])
        out[(result.get("ruleId"), key)] = {"classe": "externa" if external else "indeterminada",
                                            "metodo": "codeql", "passos": steps}
    return out


def annotate(run, findings):
    bases, files = htmlreport._bases(run), {}

    def read(local):
        path, n = htmlreport._resolve(local, bases)
        if not path or not n or path.suffix.lower() not in EXTS:
            return None, None, None
        if path not in files:
            ok = path.stat().st_size <= htmlreport.MAX_FILE_BYTES
            files[path] = path.read_text(errors="replace").splitlines() if ok else []
        lines = files[path]
        return (lines, n, path) if 1 <= n <= len(lines) else (None, None, None)

    flows = _codeql(run.raw / "codeql.json", read)
    flows.update(_codeql(run.raw / "codeql-js.json", read, f'{run.raw.parent / "decompiled" / "js"}/'))
    for f in findings:
        if f["ferramenta"] not in TOOLS:
            continue
        if f["ferramenta"] == "codeql" and (flow := flows.get((f["titulo"], f["local"]))):
            f["origem"] = flow
            continue
        lines, n, path = read(f["local"])
        if lines:
            f["origem"] = _trace(lines, n - 1, f["local"].rpartition(":")[0])