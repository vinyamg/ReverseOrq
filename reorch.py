#!/usr/bin/env python3

import argparse, hashlib, json, math, os, re, shutil, signal, subprocess, sys, tempfile, time, zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime
from pathlib import Path

sys.dont_write_bytecode = True
from funcoes import htmlreport, firmware, extras, origem

VERSION = "3.0"   # entra na chave do cache
CACHE_DIR = Path("~/.cache/reorch").expanduser()
VENVS = Path("~/.local/share/reorch").expanduser()

NATIVE = {"elf", "pe", "dotnet", "macho"}
BINARY = NATIVE | {"apk", "jar", "dex", "class", "pyc", "desconhecido"}
ANY = BINARY | {"dir", "firmware", "js"}
MACHINE = NATIVE | {"desconhecido"}

EXCLUDES = ["node_modules", ".git", "dist", "build", ".next", "coverage", "vendor", ".venv", "venv", "__pycache__"]
LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")

GHIDRA_SCRIPT = r'''
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;

public class ExportDecompiled extends GhidraScript {
    public void run() throws Exception {
        int max = Integer.parseInt(getScriptArgs()[1]), n = 0;
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter w = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled() || n >= max) break;
                if (f.isThunk() || f.isExternal()) continue;
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                if (!r.decompileCompleted()) continue;
                w.println("// " + f.getName() + " @ " + f.getEntryPoint());
                w.println(r.getDecompiledFunction().getC());
                n++;
            }
        }
        d.dispose();
    }
}
'''

# Regras iniciais; para uso real, passe --yara-rules com um conjunto mantido.
DEFAULT_YARA = r'''
rule Possivel_Packer_UPX { strings: $a = "UPX0" $b = "UPX!" condition: any of them }
rule Anti_Debug { strings: $a = "IsDebuggerPresent" $b = "CheckRemoteDebuggerPresent" $c = "PTRACE_TRACEME" condition: any of them }
rule APIs_de_Injecao { strings: $a = "VirtualAllocEx" $b = "WriteProcessMemory" $c = "CreateRemoteThread" condition: 2 of them }
rule Chave_Privada_Embutida { strings: $a = /-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----/ condition: $a }
'''

def color(code, text):
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text

def find_ghidra():
    base = Path(os.environ.get("GHIDRA_HOME", "/opt/ghidra"))
    p = base / "support" / "analyzeHeadless"
    return str(p) if p.is_file() else shutil.which("analyzeHeadless")

def which(binary):
    if binary == "ghidra":
        return find_ghidra()
    if binary == "js":
        return sys.executable if which("webcrack") or which("js-deobfuscator") else None
    if binary.startswith("py:"):
        _, venv, module = binary.split(":")
        if module == "json" and not (os.environ.get("MOBSF_URL") and os.environ.get("MOBSF_APIKEY")):
            return None               # MobSF só roda com o servidor configurado
        python = VENVS / venv / "bin/python"
        python = str(python) if python.is_file() else sys.executable
        ok = subprocess.run([python, "-c", f"import {module}"], capture_output=True).returncode == 0
        return python if ok else None
    for name in (binary, f"{binary}.py", f"{binary}.sh"):
        found = shutil.which(name)
        if found:
            return found
    for folder in (".local/bin", ".dotnet/tools"):
        if (Path.home() / folder / binary).is_file():
            return str(Path.home() / folder / binary)
    return None

def java_env():
    env = dict(os.environ)
    cfg = Path("/etc/profile.d/java25.sh")
    if cfg.is_file():
        m = re.search(r"JAVA_HOME='([^']+)'", cfg.read_text())
        if m:
            env["JAVA_HOME"] = m[1]
            env["PATH"] = f"{m[1]}/bin:{env['PATH']}"
    return env

def detect(path):
    if path.is_dir():
        return "dir"
    with path.open("rb") as f:
        head = f.read(4096)
    if head.startswith(b"%PDF"): return "pdf"
    if head.startswith((b"\xd0\xcf\x11\xe0", b"{\\rtf")): return "office"
    if head.startswith(b"\x7fELF"): return "elf"
    if head.startswith(b"MZ"):
        off = int.from_bytes(head[0x3c:0x40], "little")
        opt = off + 24
        dirs = opt + (112 if head[opt:opt+2] == b"\x0b\x02" else 96)
        clr = head[dirs + 14*8 : dirs + 14*8 + 4]
        return "dotnet" if any(clr) else "pe"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe":
        return "macho" if int.from_bytes(head[4:8], "big") < 20 else "class"
    if head.startswith(b"dex\n"): return "dex"
    if head.startswith(b"PK") and zipfile.is_zipfile(path):
        names = zipfile.ZipFile(path).namelist()
        if "AndroidManifest.xml" in names: return "apk"
        if "[Content_Types].xml" in names: return "office"
        if any(n.endswith(".class") for n in names): return "jar"
    if path.suffix.lower() in (".js", ".mjs", ".cjs"):
        return "js"
    if path.suffix == ".pyc":
        return "pyc"
    return "firmware" if firmware.candidate(path, path.stat().st_size) else "desconhecido"

def file_info(path):
    hashes = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256")}
    freq, iocs, tail, size = Counter(), {"url": set(), "ipv4": set(), "email": set()}, b"", 0
    rx = {"url": rb"https?://[\w\-.:/?=&%#~+@]{4,200}",
          "ipv4": rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])",
          "email": rb"[\w.+-]{1,64}@[\w-]{1,63}\.[a-zA-Z]{2,10}"}
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            size += len(chunk)
            freq.update(chunk)
            for h in hashes.values():
                h.update(chunk)
            for kind, pattern in rx.items():
                iocs[kind].update(m.decode("latin-1") for m in re.findall(pattern, tail + chunk))
            tail = chunk[-256:]
    entropy = -sum(c/size * math.log2(c/size) for c in freq.values()) if size else 0
    return {"tamanho": size, "entropia": round(entropy, 2),
            **{n: h.hexdigest() for n, h in hashes.items()},
            "iocs": {k: sorted(v)[:100] for k, v in iocs.items()}}

# Cada ferramenta: (binário, fase, tipos aceitos, perfil). Fases: 1 alvo, 2 código, 3 usa o SBOM.
TOOLS = {
    "file": ("file", 1, BINARY, "quick"),
    "exiftool": ("exiftool", 1, BINARY, "quick"),
    "strings": ("strings", 1, BINARY, "quick"),
    "yara": ("yara", 1, ANY, "quick"),
    "readelf": ("readelf", 1, {"elf"}, "quick"),
    "objdump": ("objdump", 1, {"elf", "pe"}, "full"),
    "binwalk": ("binwalk", 1, MACHINE, "quick"),
    "upx": ("upx", 1, {"elf", "pe", "macho"}, "quick"),
    "radare2": ("r2", 1, MACHINE - {"dotnet"}, "full"),
    "capa": ("capa", 1, {"elf", "pe", "dotnet"}, "full"),
    "floss": ("floss", 1, {"pe"}, "full"),
    "ghidra": ("ghidra", 1, {"elf", "pe", "macho"}, "full"),
    "jadx": ("jadx", 1, {"apk", "jar", "dex", "class"}, "quick"),
    "apktool": ("apktool", 1, {"apk"}, "full"),
    "ilspy": ("ilspycmd", 1, {"dotnet"}, "quick"),
    "pycdc": ("pycdc", 1, {"pyc"}, "quick"),
    "syft": ("syft", 1, ANY, "quick"),
    "semgrep": ("semgrep", 2, ANY, "quick"),
    "trivy": ("trivy", 2, ANY, "quick"),
    "gitleaks": ("gitleaks", 2, ANY, "quick"),
    "grype": ("grype", 3, ANY, "quick"),
}

def kill(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

for _name in ("file", "exiftool", "strings", "yara"):
    TOOLS[_name] = (*TOOLS[_name][:2], TOOLS[_name][2] | extras.DOCS, TOOLS[_name][3])
TOOLS.update(extras.TOOLS)

class Run:
    def __init__(self, target, kind, out, args):
        self.target, self.kind, self.out, self.args = target, kind, out, args
        self.raw, self.code = out / "raw", out / "decompiled"
        self.raw.mkdir(parents=True)
        self.code.mkdir()
        self.procs, self.running, self.cancelled, self.sha = set(), {}, False, None
        self.firmware_root, self.firmware_signatures, self.firmware_findings = None, [], []
        self.firmware_binaries, self.firmware_binaries_total = [], 0
        (self.code / "retdec").mkdir()

    def fs_root(self):
        if self.kind == "dir":
            return self.target
        if self.kind == "firmware" and self.firmware_root:
            return self.firmware_root
        return None

    def source_dir(self):
        root = self.fs_root()
        if root:
            return root
        return self.code if any(p.is_file() for p in self.code.rglob("*")) else None

    def excluded(self):
        if not self.fs_root():
            return []
        base = [] if self.args.include_all else EXCLUDES
        return base + [x for x in self.args.exclude.split(",") if x]

    def dep_excluded(self):
        base = self.fs_root() or self.target
        lock = any((base / f).is_file() for f in LOCKFILES)
        return [d for d in self.excluded() if d != "node_modules" or lock]

    def yara_target(self):
        root = self.fs_root()
        if not root:
            return [str(self.target)]
        skip, files = set(self.excluded()), []
        for r, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip]
            files += [os.path.join(r, n) for n in names]
        listing = self.raw / "yara_arquivos.txt"
        listing.write_text("".join(f"{f}\n" for f in files if "\n" not in f), errors="surrogateescape")
        return ["--scan-list", str(listing)]

    def yara_index(self):
        index = self.raw / "index.yar"
        rules = self.args.yara_rules
        if not rules:
            index.write_text(DEFAULT_YARA)
        else:
            files = [rules] if rules.is_file() else sorted([*rules.rglob("*.yar"), *rules.rglob("*.yara")])
            index.write_text("".join(f'include "{f.resolve()}"\n' for f in files))
        return index

    def command(self, name, exe, tmp):
        t, r, c = str(self.target), self.raw, self.code
        if extra := extras.command(self, name, exe, tmp):
            return extra
        src, n = str(self.source_dir()), str(self.args.threads)
        offline = self.args.skip_db_update
        if name == "ghidra":
            (tmp / "ExportDecompiled.java").write_text(GHIDRA_SCRIPT)
            return [exe, str(tmp), "proj", "-import", t, "-max-cpu", n, "-scriptPath", str(tmp), "-postScript",
                    "ExportDecompiled.java", str(c / "ghidra.c"), str(self.args.max_functions), "-deleteProject"]
        if name == "yara":
            target = self.yara_target()
            return [exe, "-w", "-s", "-p", n, *target[:-1], str(self.yara_index()), target[-1]]
        deob = c / "js"
        extra_js = [str(deob)] if deob.is_dir() and src != str(c) else []
        return [exe, *{
            "file": ["-b", t],
            "exiftool": ["-json", t],
            "strings": ["-a", "-n", "6", t],
            "readelf": ["-W", "-h", "-l", "-S", "-d", "--dyn-syms", t],
            "objdump": ["-x", "-d", "-M", "intel", t],
            "binwalk": [t],
            "upx": ["-t", t],
            "radare2": ["-N", "-q", "-e", "scr.color=0", "-c", f"{'aa' if self.target.stat().st_size > 2_000_000 else 'aaa'};iI;iz;afl", t],
            "capa": ["-j", t],
            "floss": ["-j", t],
            "jadx": ["-j", n, "-d", str(c / "jadx"), t],
            "apktool": ["d", "-f", "-o", str(c / "apktool"), t],
            "ilspy": ["-p", "-o", str(c / "ilspy"), t],
            "pycdc": [t],
            "syft": [t, "-o", f"cyclonedx-json={r / 'sbom.json'}",
                     *[a for d in self.dep_excluded() for a in ("--exclude", f"**/{d}/**")]],
            "semgrep": ["scan", "--config", self.args.semgrep_config, "--no-git-ignore", "--jobs", n,
                        *[a for d in self.excluded() for a in ("--exclude", d)],
                        *(["--max-target-bytes", "5MB"] if deob.is_dir() else []),
                        "--json", "--output", str(r / "semgrep.json"), src, *extra_js],
            "trivy": ["fs", "--scanners", "vuln,misconfig,secret", "--format", "json", "--parallel", n,
                      *[a for d in self.dep_excluded() for a in ("--skip-dirs", f"**/{d}")],
                      *(["--skip-db-update", "--skip-check-update"] if offline else []),
                      "--output", str(r / "trivy.json"), src],
            "gitleaks": ["dir", "--redact", "--report-format", "json",
                         "--report-path", str(r / "gitleaks.json"), src],
            "grype": [f"sbom:{r / 'sbom.json'}", "-o", "json", "--file", str(r / "grype.json")],
        }[name]]

    def cache_entry(self, name, exe):
        if self.args.no_cache or not self.sha or name not in extras.CACHE:
            return None
        real = Path(exe).resolve()
        st = real.stat()
        key = [VERSION, self.sha, name, str(real), st.st_size, st.st_mtime_ns]
        if name == "ghidra":
            key += [self.args.max_functions, GHIDRA_SCRIPT]
        return CACHE_DIR / hashlib.sha256(repr(key).encode()).hexdigest()

    def artifacts(self, name):
        files = [f"raw/{name}.log", f"raw/{name}.json"]
        return files + ([f"decompiled/{extras.CACHE[name]}"] if extras.CACHE.get(name) else [])

    def copy(self, name, source, dest):
        for rel in self.artifacts(name):
            a, b = source / rel, dest / rel
            b.parent.mkdir(parents=True, exist_ok=True)
            if a.is_dir():
                shutil.copytree(a, b, dirs_exist_ok=True, symlinks=True)
            elif a.is_file():
                shutil.copy2(a, b)

    def save_cache(self, name, entry):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(dir=CACHE_DIR))
        self.copy(name, self.out, tmp)
        try:
            tmp.rename(entry)
        except OSError:
            shutil.rmtree(tmp, ignore_errors=True)

    def prepare_firmware(self):
        status = {}
        exe = which("binwalk")
        if not exe:
            print(color(33, "[AVISO] binwalk ausente: sem deteção/extração de firmware (veja install_extras.sh)."))
            return status

        start = time.time()
        print(color(34, "[INICIANDO] binwalk_scan (assinaturas)"), flush=True)
        proc = subprocess.Popen([exe, str(self.target)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, text=True, errors="replace", start_new_session=True)
        self.procs.add(proc)
        try:
            out, _ = proc.communicate(timeout=min(self.args.timeout, 300))
        except subprocess.TimeoutExpired:
            kill(proc)
            out, _ = proc.communicate()
        except KeyboardInterrupt:
            kill(proc)
            proc.communicate()
            self.procs.discard(proc)
            raise
        finally:
            self.procs.discard(proc)
        (self.raw / "binwalk_scan.log").write_text(out)
        self.firmware_signatures = firmware.parse_signatures(out)
        status["binwalk_scan"] = {"status": "ok", "segundos": round(time.time() - start, 1),
                                   "log": "raw/binwalk_scan.log"}
        print(color(32, f"[OK] binwalk_scan ({len(self.firmware_signatures)} assinaturas)"), flush=True)
        if self.cancelled:
            return status

        if not self.args.firmware and not firmware.looks_like_firmware(self.firmware_signatures):
            print(color(33, "[AVISO] Poucos sinais de sistema de arquivos; tratando como blob binário "
                            "(use --firmware para forçar a extração)."))
            status["binwalk_extract"] = {"status": "pulado", "motivo": "sem sinais de firmware"}
            return status

        dest = self.out / "firmware_extracted"
        dest.mkdir(parents=True, exist_ok=True)
        cmd = firmware.extract_cmd(exe, self.target, dest, recursive=not self.args.firmware_no_recursive,
                                   as_root=(os.geteuid() == 0))
        print(color(34, f"[INICIANDO] binwalk_extract (timeout {self.args.firmware_timeout}s)"), flush=True)
        start2, log2, rc = time.time(), self.raw / "binwalk_extract.log", None
        with log2.open("wb") as out2:
            proc = subprocess.Popen(cmd, stdout=out2, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, start_new_session=True)
            self.procs.add(proc)
            try:
                rc = proc.wait(timeout=self.args.firmware_timeout)
            except subprocess.TimeoutExpired:
                kill(proc)
                proc.wait()
            except KeyboardInterrupt:
                kill(proc)
                proc.wait()
                self.procs.discard(proc)
                raise
            finally:
                self.procs.discard(proc)
        st = "ok" if rc == 0 else ("timeout" if rc is None else "erro")
        status["binwalk_extract"] = {"status": st, "codigo": rc,
                                      "segundos": round(time.time() - start2, 1), "log": "raw/binwalk_extract.log"}
        print(color(32 if st == "ok" else 31, f"[{st.upper()}] binwalk_extract"), flush=True)

        root, score = firmware.find_rootfs(dest)
        if root:
            self.firmware_root = root
            print(color(32, f"[OK] Sistema de arquivos em {root.relative_to(self.out)} (pontuação {score})"), flush=True)
            self.firmware_findings = firmware.audit_rootfs(root)
            self.firmware_binaries, self.firmware_binaries_total = firmware.list_elf_binaries(
                root, self.args.firmware_max_binaries)
            (self.raw / "firmware_binaries.json").write_text(json.dumps(
                {"total": self.firmware_binaries_total, "listados": self.firmware_binaries},
                indent=2, ensure_ascii=False))
        else:
            print(color(33, f"[AVISO] Não encontrei a raiz de um sistema de arquivos com confiança; "
                            f"veja {dest} manualmente. Semgrep/Trivy/Gitleaks/Syft não terão o que analisar."))
        return status

    def execute(self, name):
        binary, phase, *_ = TOOLS[name]
        if self.cancelled:
            return {"status": "interrompido"}
        exe = which(binary)
        if not exe:
            return {"status": "ausente"}
        if phase == 2 and not self.source_dir():
            return {"status": "pulado", "motivo": "sem código para analisar"}
        if name == "grype" and not (self.raw / "sbom.json").is_file():
            return {"status": "pulado", "motivo": "sem SBOM"}
        if name.endswith("-js") and (not (self.code / "js").is_dir() or self.source_dir() == self.code):
            return {"status": "pulado", "motivo": "sem JS desofuscado à parte"}
        if extras.pyc_unsupported(self, name):
            return {"status": "pulado", "motivo": "versão de bytecode não suportada"}
        entry = self.cache_entry(name, exe)
        if entry and entry.is_dir():
            self.copy(name, entry, self.out)
            return {"status": "cache", "segundos": 0, "log": f"raw/{name}.log"}
        start, log = time.time(), self.raw / f"{name}.log"
        env = java_env()
        env["SYFT_PARALLELISM"] = str(self.args.threads)
        if self.args.skip_db_update:
            env["GRYPE_DB_AUTO_UPDATE"] = "false"
        split = name in extras.JSON_STDOUT   # JSON no stdout não pode se misturar com avisos
        stdout = self.raw / f"{name}.json" if split else log
        with tempfile.TemporaryDirectory(prefix="reorch_") as tmp, stdout.open("wb") as out, \
                (log.open("wb") if split else open(os.devnull, "wb")) as err:
            proc = subprocess.Popen(self.command(name, exe, Path(tmp)), stdout=out,
                                    stderr=err if split else subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    env=env, start_new_session=True)
            self.procs.add(proc)
            self.running[name] = start
            note = " (na 1ª vez baixa a base de vulnerabilidades, pode demorar)" if name in ("grype", "trivy") else ""
            print(color(34, f"[INICIANDO] {name}{note}") + "\n", end="", flush=True)
            try:
                if self.cancelled:
                    kill(proc)
                rc = proc.wait(timeout=self.args.timeout)
            except subprocess.TimeoutExpired:
                kill(proc)
                proc.wait()
                return {"status": "timeout", "log": f"raw/{name}.log"}
            finally:
                self.procs.discard(proc)
                self.running.pop(name, None)
        if self.cancelled:
            return {"status": "interrompido", "log": f"raw/{name}.log"}
        ok = rc == 0 or rc in extras.OK_CODES.get(name, ())
        if name == "pycdc" and ok:
            shutil.copy(log, self.code / "pycdc.py")
        if name == "ghidra" and not (self.code / "ghidra.c").is_file():
            ok = False
        if ok and entry:
            self.save_cache(name, entry)
        return {"status": "ok" if ok else "erro", "codigo": rc,
                "segundos": round(time.time() - start, 1), "log": f"raw/{name}.log"}

def load(path, default):
    try:
        return json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return default

def hardening(text):
    if "ELF Header" not in text:
        return {}
    stack = re.search(r"GNU_STACK.*", text)
    relro = "GNU_RELRO" in text
    return {"NX": bool(stack) and " RWE " not in stack[0],
            "PIE": bool(re.search(r"Type:\s+DYN", text)),
            "RELRO": "completo" if relro and re.search(r"BIND_NOW|Flags:.*\bNOW\b", text) else "parcial" if relro else "nenhum",
            "Canary": "__stack_chk_fail" in text}

def collect(run):
    r, found = run.raw, []
    def add(tool, severity, title, where=""):
        found.append({"ferramenta": tool, "severidade": severity.upper(), "titulo": title, "local": where})
    for x in load(r / "semgrep.json", {}).get("results", []):
        sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(x["extra"]["severity"], x["extra"]["severity"])
        add("semgrep", sev, x["check_id"], f'{x["path"]}:{x["start"]["line"]}')
    for res in load(r / "trivy.json", {}).get("Results", []):
        for key, label in (("Vulnerabilities", "VulnerabilityID"), ("Misconfigurations", "ID"), ("Secrets", "RuleID")):
            for x in res.get(key) or []:
                add("trivy", x.get("Severity", "UNKNOWN"), x.get(label, "?"), res.get("Target", ""))
    for x in [*load(r / "gitleaks.json", []), *load(r / "gitleaks-js.json", [])]:
        add("gitleaks", "HIGH", x["RuleID"], f'{x["File"]}:{x["StartLine"]}')
    for x in load(r / "grype.json", {}).get("matches", []):
        v, a = x["vulnerability"], x["artifact"]
        add("grype", v.get("severity", "UNKNOWN"), v["id"], f'{a["name"]} {a.get("version", "")}')
    log = r / "yara.log"
    if log.is_file():
        for line in log.read_text(errors="replace").splitlines():
            if line and not line.startswith(("0x", "error", "warning")):
                rule, _, where = line.partition(" ")
                add("yara", "MEDIUM", rule, where)
    for rule in load(r / "capa.json", {}).get("rules", {}):
        add("capa", "INFO", rule)
    extras.findings(r, load, add)
    found.extend(run.firmware_findings)
    origem.annotate(run, found)
    return found

def write_report(run, info, status):
    findings = collect(run)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "INFO", "UNKNOWN"]
    findings.sort(key=lambda f: order.index(f["severidade"]) if f["severidade"] in order else len(order))
    elf = run.raw / "readelf.log"
    hard = hardening(elf.read_text(errors="replace")) if elf.is_file() else {}
    data = {"alvo": str(run.target), "tipo": run.kind, "info": info, "protecoes": hard,
            "ferramentas": status, "achados": findings}
    (run.out / "report.json").write_text(json.dumps(data, indent=2, ensure_ascii=False))

    cell = lambda v: re.sub(r"[\x00-\x1f\x7f]", " ", str(v)).replace("|", "\\|").replace("`", "'").replace("<", "&lt;")
    md = [f"# Relatório de análise: {cell(run.target.name)}", "", f"Tipo detectado: **{run.kind}**", ""]
    if info:
        md += ["## Identificação", ""] + [f"- {k}: `{info[k]}`" for k in ("tamanho", "md5", "sha1", "sha256", "entropia")]
        if info["entropia"] > 7.2:
            md.append("- Entropia alta: conteúdo comprimido, cifrado ou empacotado.")
    if hard:
        md += ["", "## Proteções do binário", ""] + [f"- {k}: {v}" for k, v in hard.items()]
    if run.kind == "firmware":
        md += ["", "## Firmware", ""]
        if run.firmware_signatures:
            md += [f"Assinaturas do binwalk ({len(run.firmware_signatures)}, até 40):", ""]
            md += [f"- `{cell(sg['hex'])}`: {cell(sg['descricao'])}" for sg in run.firmware_signatures[:40]]
        if run.firmware_root:
            md += ["", f"Sistema de arquivos identificado em: `{cell(run.firmware_root)}`",
                   "", "_Achados de SUID e de arquivo gravável por todos só são confiáveis se a extração "
                   "preservou os bits originais (feita como root)._"]
            if run.firmware_binaries:
                md += ["", f"### Binários ELF ({run.firmware_binaries_total} no total, mostrando "
                            f"{len(run.firmware_binaries)})", "",
                       "| Binário | Tamanho | Prioritário |", "|---|---|---|"]
                md += [f'| {cell(b["caminho"])} | {b["tamanho"]} | {"sim" if b["prioritario"] else ""} |'
                       for b in run.firmware_binaries]
                md += ["", "Para uma análise profunda (Ghidra, radare2, capa, checksec...) de um binário:",
                       "", f"```\npython3 reorch.py scan '{run.firmware_root}/<binário>' -p full\n```"]
        else:
            md += ["", "Não encontrei, com confiança, a raiz de um sistema de arquivos na extração."]
    md += ["", "## Resumo por severidade", ""]
    md += [f"- {s}: {n}" for s, n in Counter(f["severidade"] for f in findings).items()] or ["Nenhum achado normalizado."]
    if findings:
        md += ["", "## Achados (até 200)", "", "| Severidade | Ferramenta | Achado | Local | Origem |", "|---|---|---|---|---|"]
        md += [f'| {f["severidade"]} | {f["ferramenta"]} | {cell(f["titulo"])} | {cell(f["local"])} | {origem.LABEL.get(f.get("origem", {}).get("classe"), "")} |' for f in findings[:200]]
        traced = sorted((f for f in findings if "origem" in f), key=lambda f: origem.RANK.index(f["origem"]["classe"]))
        if traced:
            md += ["", "## Origem dos dados (até 50)", "",
                   "_Pista para triagem. \"Valor fixo\" não garante que o achado seja seguro._"]
        for f in traced[:50]:
            o = f["origem"]
            md += ["", f'### {cell(f["titulo"])} em {cell(f["local"])}', "",
                   f'{origem.LABEL[o["classe"]]} ({o["metodo"]})', ""]
            md += [f'- `{cell(s["local"])}`: `{cell(s["codigo"])}`' for s in o["passos"]]
    for kind, values in info.get("iocs", {}).items():
        if values:
            md += ["", f"## Indicadores: {kind}", ""] + [f"- `{cell(v)}`" for v in values[:30]]
    md += ["", "## Execução", "", "| Ferramenta | Status | Tempo (s) | Log |", "|---|---|---|---|"]
    md += [f'| {n} | {s["status"]} | {s.get("segundos", "")} | {s.get("log", "")} |' for n, s in status.items()]
    (run.out / "report.md").write_text("\n".join(md) + "\n")
    if not run.args.no_html:
        (run.out / "report.html").write_text(htmlreport.build(run, info, hard, status, findings))
    return findings

def doctor():
    for name, (binary, *_) in TOOLS.items():
        path = which(binary)
        print(f'{color(32, "[OK]     ") if path else color(31, "[AUSENTE]")} {name:10} {path or ""}')

LEVEL = {"quick": 0, "full": 1, "deep": 2}

def scan(args):
    target = args.target.expanduser().resolve()
    if not target.exists():
        sys.exit(f"Alvo não encontrado: {target}")
    if args.yara_rules and not args.yara_rules.exists():
        sys.exit(f"Regras YARA não encontradas: {args.yara_rules}")
    kind = detect(target)
    if kind == "firmware" and args.no_firmware:
        kind = "desconhecido"
    elif kind != "dir" and args.firmware:
        kind = "firmware"
    out = args.output.expanduser().resolve() / f"{target.name}_{datetime.now():%Y%m%d_%H%M%S_%f}"
    if target.is_dir() and out.is_relative_to(target):
        sys.exit("A pasta de saída não pode ficar dentro do alvo.")
    os.umask(0o077)   # relatórios podem conter dados sensíveis
    run = Run(target, kind, out, args)
    only = set(filter(None, args.only.split(",")))
    skip = set(filter(None, args.skip.split(",")))
    if unknown := (only | skip) - TOOLS.keys():
        sys.exit(f"Ferramenta desconhecida: {', '.join(sorted(unknown))}")
    chosen = [n for n, (_, _, kinds, profile) in TOOLS.items()
              if kind in kinds and n.removesuffix("-js") not in skip and n not in skip
              and (n in only or n.removesuffix("-js") in only if only else LEVEL[profile] <= LEVEL[args.profile])]
    print(color(34, f"Alvo: {target}\nTipo: {kind}\nSaída: {out}\n"))
    info = {} if kind == "dir" else file_info(target)
    run.sha = info.get("sha256")
    if info.get("tamanho", 0) > 2_000_000:
        print(color(33, f"Binário grande ({info['tamanho'] / 1e6:.1f} MB): radare2 fará análise leve e o "
                        "Ghidra pode demorar bastante (ajuste --timeout).\n"))
    status = {}
    if kind == "firmware":
        try:
            status.update(run.prepare_firmware())
        except KeyboardInterrupt:
            run.cancelled = True
            print(color(33, "\nInterrompido durante a deteção/extração do firmware."))
            for proc in list(run.procs):
                kill(proc)

    def done(job, name):
        try:
            status[name] = job.result()
        except Exception as e:
            status[name] = {"status": "erro", "motivo": str(e)}
        st = status[name]["status"]
        print(color({"ok": 32, "cache": 32, "erro": 31, "timeout": 31}.get(st, 33), f"[{st.upper()}] {name}"), flush=True)

    def deps(name):
        if name == "grype":
            return {"syft"} & set(chosen)
        if TOOLS[name][1] == 2 and kind != "dir":   # espera a descompilação
            return {n for n in chosen if TOOLS[n][1] == 1}
        if name == "semgrep" or name.endswith("-js"):   # esperam o JS desofuscado
            return {"jsdeob"} & set(chosen)
        return set()

    slow = ["ghidra", "jadx", "angr", "retdec", "semgrep", "codeql", "syft"]   # as demoradas entram primeiro na fila
    waiting = sorted(chosen, key=lambda n: slow.index(n) if n in slow else len(slow))
    jobs, pending, began = {}, set(), time.time()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        try:
            while waiting or pending:
                for name in [n for n in waiting if deps(n) <= status.keys()]:
                    waiting.remove(name)
                    job = pool.submit(run.execute, name)
                    jobs[job] = name
                    pending.add(job)
                finished, pending = wait(pending, timeout=15, return_when=FIRST_COMPLETED)
                for job in finished:
                    done(job, jobs[job])
                if not finished:
                    for name, start in list(run.running.items()):
                        print(f"    ... {name} ainda rodando ({time.time() - start:.0f}s)", flush=True)
        except KeyboardInterrupt:
            run.cancelled = True
            print(color(33, "\nInterrompido. Encerrando e salvando o relatório parcial..."))
            for proc in list(run.procs):
                kill(proc)
            for job in pending:
                done(job, jobs[job])
    for name in chosen:
        status.setdefault(name, {"status": "interrompido"})
    findings = write_report(run, info, status)
    print(f"\n{len(findings)} achados em {time.time() - began:.0f}s. Relatório: {out / 'report.md'}")
    if run.cancelled:
        return 130
    if any(s["status"] in ("erro", "timeout") for s in status.values()):
        return 2
    return int(any(f["severidade"] in ("HIGH", "CRITICAL") for f in findings))

def positive(value):
    if (n := int(value)) < 1:
        raise argparse.ArgumentTypeError("use um número maior que zero")
    return n

def main():
    p = argparse.ArgumentParser(prog="reorch", description="Orquestrador de engenharia reversa (estática)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="mostra as ferramentas instaladas")
    s = sub.add_parser("scan", help="analisa um arquivo ou projeto")
    s.add_argument("target", type=Path)
    s.add_argument("-p", "--profile", choices=list(LEVEL), default="quick")
    s.add_argument("-o", "--output", type=Path, default=Path("~/security-scans"))
    s.add_argument("--yara-rules", type=Path, help="arquivo ou pasta de regras .yar")
    s.add_argument("--firmware", action="store_true", help="força tratar o alvo como firmware")
    s.add_argument("--no-firmware", dest="no_firmware", action="store_true",
                   help="nunca tratar como firmware, mesmo que a heurística ache que sim")
    s.add_argument("--firmware-timeout", type=int, default=1800, help="segundos para a extração do binwalk")
    s.add_argument("--firmware-max-binaries", type=positive, default=30,
                   help="quantos binários ELF listar no relatório")
    s.add_argument("--firmware-no-recursive", action="store_true",
                   help="desliga a extração recursiva (-M) do binwalk")
    s.add_argument("--no-html", action="store_true", help="não gera o report.html")
    s.add_argument("--html-context", type=int, default=4,
                   help="linhas de código mostradas antes/depois de cada achado no HTML")
    s.add_argument("--html-max-findings", type=positive, default=300,
                   help="quantos achados recebem card com código no HTML")
    s.add_argument("--semgrep-config", default="auto")
    s.add_argument("--only", default="", help="ex.: yara,ghidra")
    s.add_argument("--skip", default="")
    s.add_argument("--max-functions", type=int, default=500, help="limite de funções no Ghidra")
    s.add_argument("--timeout", type=int, default=900, help="segundos por ferramenta")
    cpus = os.cpu_count() or 2
    s.add_argument("-j", "--jobs", type=positive, default=min(4, max(2, cpus // 2)),
                   help="ferramentas em paralelo (padrão: %(default)s)")
    s.add_argument("-t", "--threads", type=positive,
                   help="threads por ferramenta (padrão: CPUs / jobs)")
    s.add_argument("--exclude", default="", help="pastas extras a ignorar, ex.: public,assets")
    s.add_argument("--no-cache", action="store_true", help="refaz tudo, sem usar o cache por SHA-256")
    s.add_argument("--include-all", action="store_true", help="não ignorar node_modules, dist etc.")
    s.add_argument("--skip-db-update", action="store_true",
                   help="usa as bases locais do Trivy e Grype (exige download prévio)")
    args = p.parse_args()
    if args.cmd == "scan":
        args.threads = args.threads or max(1, cpus // args.jobs)
    return doctor() if args.cmd == "doctor" else scan(args)

if __name__ == "__main__":
    sys.exit(main())