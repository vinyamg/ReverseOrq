import json, os, re, sys

NATIVE = {"elf", "pe", "dotnet", "macho"}
DOCS = {"pdf", "office"}
CODE = {"dir", "firmware", "elf", "pe", "dotnet", "macho", "apk", "jar", "dex", "class", "pyc", "desconhecido", "js"}

# nome: (binário ou py:venv:módulo, fase, tipos, perfil)
TOOLS = {
    "gitleaks-js": ("gitleaks", 2, {"dir", "firmware"}, "quick"),
    "codeql-js": ("codeql", 2, {"dir", "firmware"}, "deep"),
    "jsdeob": ("js", 1, {"js", "dir", "firmware"}, "quick"),
    "checksec": ("checksec", 1, {"elf"}, "quick"),
    "diec": ("diec", 1, NATIVE, "quick"),
    "pefile": ("py:libs:pefile", 1, {"pe", "dotnet"}, "quick"),
    "lief": ("py:libs:lief", 1, NATIVE - {"dotnet"}, "quick"),
    "angr": ("py:angr:angr", 1, {"elf", "pe", "macho"}, "deep"),
    "retdec": ("retdec-decompiler", 1, {"elf", "pe", "macho"}, "deep"),
    "apkid": ("apkid", 1, {"apk", "dex"}, "quick"),
    "androguard": ("py:androguard:androguard", 1, {"apk"}, "quick"),
    "mobsf": ("py:libs:json", 1, {"apk"}, "full"),
    "uncompyle6": ("uncompyle6", 1, {"pyc"}, "full"),
    "decompyle3": ("decompyle3", 1, {"pyc"}, "full"),
    "oleid": ("oleid", 1, {"office"}, "quick"),
    "olevba": ("olevba", 1, {"office"}, "quick"),
    "mraptor": ("mraptor", 1, {"office"}, "quick"),
    "rtfobj": ("rtfobj", 1, {"office"}, "full"),
    "pdfid": ("pdfid", 1, {"pdf"}, "quick"),
    "pdf-parser": ("pdf-parser", 1, {"pdf"}, "quick"),
    "peepdf": ("peepdf", 1, {"pdf"}, "full"),
    "bandit": ("bandit", 2, CODE, "quick"),
    "osv-scanner": ("osv-scanner", 2, CODE, "quick"),
    "checkov": ("checkov", 2, CODE, "full"),
    "kics": ("kics", 2, CODE, "full"),
    "dependency-check": ("dependency-check", 2, CODE, "deep"),
    "codeql": ("codeql", 2, CODE, "deep"),
}
JSON_STDOUT = {"capa", "floss", "checksec", "diec", "apkid", "osv-scanner", "checkov"}
OK_CODES = {"gitleaks": (1,), "gitleaks-js": (1,), "upx": (1, 2), "bandit": (1,), "osv-scanner": (1, 128), "checkov": (1,), "mraptor": (2, 20)}
# Só ferramentas pesadas cujo resultado depende apenas do arquivo (bases de CVE e regras mudam)
CACHE = {"ghidra": "ghidra.c", "radare2": None, "objdump": None, "capa": None, "floss": None,
         "jadx": "jadx", "apktool": "apktool", "ilspy": "ilspy", "angr": None, "retdec": "retdec",
         "androguard": None, "uncompyle6": "uncompyle6", "decompyle3": "decompyle3"}

PEFILE = r'''
import sys, json, pefile
pe = pefile.PE(sys.argv[1])
json.dump({"imphash": pe.get_imphash(), "timestamp": pe.FILE_HEADER.TimeDateStamp,
  "secoes": [{"nome": s.Name.rstrip(b"\0").decode("latin-1"), "entropia": round(s.get_entropy(), 2)} for s in pe.sections],
  "imports": {e.dll.decode("latin-1"): [i.name.decode("latin-1") for i in e.imports if i.name]
              for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}}, open(sys.argv[2], "w"))
'''
LIEF = r'''
import sys, json, lief
b = lief.parse(sys.argv[1])
if b is None: sys.exit("formato não reconhecido")
json.dump({"entrypoint": hex(b.entrypoint), "secoes": [s.name for s in b.sections],
  "importadas": [str(f.name) for f in b.imported_functions],
  "exportadas": [str(f.name) for f in b.exported_functions]}, open(sys.argv[2], "w"), default=str)
'''
ANGR = r'''
import sys, json, angr
p = angr.Project(sys.argv[1], auto_load_libs=False)
p.analyses.CFGFast()
json.dump({"arquitetura": p.arch.name, "funcoes": [{"endereco": hex(a), "nome": f.name}
  for a, f in p.kb.functions.items()]}, open(sys.argv[2], "w"))
'''
ANDROGUARD = r'''
import sys, json
try: from androguard.core.apk import APK
except ImportError: from androguard.core.bytecodes.apk import APK
a = APK(sys.argv[1])
json.dump({"pacote": a.get_package(), "permissoes": a.get_permissions(), "activities": a.get_activities(),
  "services": a.get_services(), "receivers": a.get_receivers(), "providers": a.get_providers()}, open(sys.argv[2], "w"))
'''
MOBSF = r'''
import sys, os, json, uuid, urllib.request, urllib.parse
url, key = os.environ["MOBSF_URL"].rstrip("/"), os.environ["MOBSF_APIKEY"]
def post(path, data, ctype="application/x-www-form-urlencoded"):
    req = urllib.request.Request(url + path, data=data, headers={"Authorization": key, "Content-Type": ctype})
    return json.load(urllib.request.urlopen(req))
b = uuid.uuid4().hex
body = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="app.apk"\r\n'
        'Content-Type: application/octet-stream\r\n\r\n').encode() + open(sys.argv[1], "rb").read() + f"\r\n--{b}--\r\n".encode()
h = urllib.parse.urlencode({"hash": post("/api/v1/upload", body, f"multipart/form-data; boundary={b}")["hash"]}).encode()
post("/api/v1/scan", h)
report = post("/api/v1/report_json", h)
report["scorecard"] = post("/api/v1/scorecard", h)
json.dump(report, open(sys.argv[2], "w"))
'''
CODEQL = r'''
import sys, os, subprocess, collections
exe, src, db, out, threads = sys.argv[1:6]
langs = {".js": "javascript", ".ts": "javascript", ".jsx": "javascript", ".tsx": "javascript",
         ".py": "python", ".java": "java", ".cs": "csharp"}
count = collections.Counter(langs[e] for r, d, fs in os.walk(src)
    if not {"node_modules", ".git", "dist"} & set(r.split(os.sep)) for f in fs if (e := os.path.splitext(f)[1]) in langs)
if not count: sys.exit("nenhuma linguagem suportada")
lang = count.most_common(1)[0][0]
create = [exe, "database", "create", db, f"--language={lang}", f"--source-root={src}", f"--threads={threads}"]
if lang in ("java", "csharp"): create.append("--build-mode=none")
subprocess.run(create, check=True)
subprocess.run([exe, "database", "analyze", db, f"codeql/{lang}-queries", "--download",
    "--format=sarif-latest", f"--output={out}", f"--threads={threads}"], check=True)
'''

def command(run, name, exe, tmp):
    """Devolve a linha de comando, ou None se a ferramenta não for deste módulo."""
    t, r, c, n = str(run.target), run.raw, run.code, str(run.args.threads)
    out, src = str(r / f"{name}.json"), str(run.source_dir())
    scripts = {"pefile": PEFILE, "lief": LIEF, "angr": ANGR, "androguard": ANDROGUARD, "mobsf": MOBSF}
    if name in scripts:
        return [exe, "-c", scripts[name], t, out]
    skip, offline = run.excluded(), run.args.skip_db_update
    if name == "jsdeob":
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "jsdeob.py")
        return [sys.executable, script, t, str(c / "js"), ",".join(skip)]
    args = {
        "checksec": ["--output=json", f"--file={t}"],
        "diec": ["-j", t],
        "retdec": [t, "-o", str(c / "retdec" / "saida.c")],
        "apkid": ["-j", t],
        "uncompyle6": ["-o", str(c / "uncompyle6"), t],
        "decompyle3": ["-o", str(c / "decompyle3"), t],
        "oleid": [t], "olevba": [t], "mraptor": [t],
        "rtfobj": ["-s", "all", "-d", str(tmp), t],   # objetos extraídos são descartados
        "pdfid": [t], "pdf-parser": ["-a", t], "peepdf": ["-f", t],
        "bandit": ["-r", src, "-f", "json", "-o", out,
                   *(["-x", ",".join(f"*/{d}/*" for d in skip)] if skip else [])],
        "osv-scanner": ["scan", "source", "-r", "--format", "json", src],
        "checkov": ["-d", src, "-o", "json", "--quiet", *(["--skip-download"] if offline else []),
                    *[a for d in skip for a in ("--skip-path", re.escape(d) + "/")]],
        "kics": ["scan", "-p", src, "-o", str(r), "--output-name", "kics", "--report-formats", "json",
                 "--ignore-on-exit", "results", *(["-e", ",".join(f"{src}/{d}" for d in skip)] if skip else [])],
        "dependency-check": ["--scan", src, "--format", "JSON", "--out", out,
                             *(["--noupdate"] if offline else [])],
    }
    if name in ("codeql", "codeql-js"):
        source = str(c / "js") if name == "codeql-js" else src
        return [sys.executable, "-c", CODEQL, exe, source, str(tmp / "db"), out, n]
    if name == "gitleaks-js":
        return [exe, "dir", "--redact", "--report-format", "json", "--report-path", out, str(c / "js")]
    return [exe, *args[name]] if name in args else None

def pyc_unsupported(run, name):
    """uncompyle6/decompyle3 não entendem bytecode do Python 3.9 em diante."""
    if name not in ("uncompyle6", "decompyle3"):
        return False
    magic = int.from_bytes(run.target.read_bytes()[:2], "little")
    return 3413 < magic < 20000 or (name == "decompyle3" and not 3390 <= magic <= 3413)

def findings(raw, load, add):
    for x in load(raw / "bandit.json", {}).get("results", []):
        add("bandit", x["issue_severity"], x["test_id"], f'{x["filename"]}:{x["line_number"]}')
    for res in load(raw / "osv-scanner.json", {}).get("results") or []:
        for p in res.get("packages", []):
            for v in p.get("vulnerabilities", []):
                add("osv-scanner", v.get("database_specific", {}).get("severity", "UNKNOWN").replace("MODERATE", "MEDIUM"),
                    v["id"], p["package"]["name"])
    data = load(raw / "checkov.json", [])
    for block in data if isinstance(data, list) else [data]:
        for x in block.get("results", {}).get("failed_checks", []):
            add("checkov", x.get("severity") or "MEDIUM", x["check_id"], x.get("file_path", ""))
    for q in load(raw / "kics.json", {}).get("queries", []):
        for f in q.get("files", []):
            add("kics", q.get("severity", "UNKNOWN"), q["query_name"], f'{f["file_name"]}:{f.get("line", "")}')
    for d in load(raw / "dependency-check.json", {}).get("dependencies", []):
        for v in d.get("vulnerabilities", []):
            add("dependency-check", v.get("severity", "UNKNOWN"), v["name"], d.get("fileName", ""))
    for file, prefix in (("codeql.json", ""), ("codeql-js.json", f'{raw.parent / "decompiled" / "js"}/')):
        for x in (x for run in load(raw / file, {}).get("runs", []) for x in run.get("results", [])):
            loc = (x.get("locations") or [{}])[0].get("physicalLocation", {})
            add("codeql", {"error": "HIGH", "note": "LOW"}.get(x.get("level"), "MEDIUM"), x.get("ruleId", "?"),
                f'{prefix}{loc.get("artifactLocation", {}).get("uri", "")}:{loc.get("region", {}).get("startLine", "")}')
    for f in load(raw / "apkid.json", {}).get("files", []):
        for category, matches in f.get("matches", {}).items():
            for m in matches:
                add("apkid", "INFO", f"{category}: {m}", f.get("filename", ""))
    mobsf = load(raw / "mobsf.json", {}).get("scorecard", {})
    for key, sev in (("high", "HIGH"), ("warning", "MEDIUM")):
        for x in mobsf.get(key, []):
            add("mobsf", sev, x.get("title", "?"))
    def text(name):
        path = raw / f"{name}.log"
        return path.read_text(errors="replace") if path.is_file() else ""
    for key, count in re.findall(r"(/JS|/JavaScript|/OpenAction|/AA|/Launch|/EmbeddedFile)\s+(\d+)", text("pdfid")):
        if int(count):
            add("pdfid", "MEDIUM", f"{key} ({count}x)")
    for kind, word in re.findall(r"^\|(AutoExec|Suspicious)\s*\|([^|]+)\|", text("olevba"), re.M):
        add("olevba", "HIGH" if kind == "Suspicious" else "MEDIUM", f"{kind}: {word.strip()}")
    if "SUSPICIOUS" in text("mraptor"):
        add("mraptor", "HIGH", "Macro com comportamento suspeito")