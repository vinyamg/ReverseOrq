"""Uso: jsdeob.py ALVO SAIDA [pastas ignoradas]. Roda o webcrack e depois o js-deobfuscator."""
import os, re, shutil, subprocess, sys
from pathlib import Path

EXTS = {".js", ".mjs", ".cjs"}
MAX_BYTES, MAX_FILES, TIMEOUT = 5_000_000, 200, 120


def find(name):
    local = Path.home() / ".local/bin" / name
    return shutil.which(name) or (str(local) if local.is_file() else None)


def obfuscated(path):
    text = path.read_text(errors="replace")
    lines = text.count("\n") + 1
    return (len(text) / lines > 200 or len(re.findall(r"\b_0x[0-9a-f]{3,}", text)) >= 3
            or len(re.findall(r"\\x[0-9a-fA-F]{2}", text)) > 30 or any(len(l) > 1000 for l in text.splitlines()))


def targets(root, skip):
    if root.is_file():
        yield root, Path(root.name)
        return
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in sorted(names):
            p = Path(folder) / name
            if p.suffix.lower() in EXTS and p.is_file() and not p.is_symlink() \
                    and p.stat().st_size <= MAX_BYTES and obfuscated(p):
                yield p, p.relative_to(root)


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        print(f"  tempo esgotado: {Path(cmd[0]).name}")
        return False
    if r.returncode:
        print(f"  falhou: {Path(cmd[0]).name}: {r.stderr[-500:]}")
    return r.returncode == 0


def process(source, dest, webcrack, deob):
    ok = False
    if webcrack and run([webcrack, str(source), "-o", str(dest), "-f"]):
        ok = True
        if (dest / "bundle.json").is_file():
            (dest / "deobfuscated.js").unlink(missing_ok=True)
    dest.mkdir(parents=True, exist_ok=True)
    if not ok:
        shutil.copyfile(source, dest / "deobfuscated.js")
    for file in [p for p in dest.rglob("*.js") if p.is_file()]:
        tmp = file.with_suffix(".tmp")
        if deob and run([deob, "-i", str(file), "-o", str(tmp)]) and tmp.is_file():
            tmp.replace(file)
            ok = True
        tmp.unlink(missing_ok=True)
    return ok


def main():
    root, out = Path(sys.argv[1]), Path(sys.argv[2])
    skip = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else set()
    webcrack, deob = find("webcrack"), find("js-deobfuscator")
    total = done = 0
    for source, rel in targets(root, skip):
        if total == MAX_FILES:
            print(f"Limite de {MAX_FILES} arquivos atingido.")
            break
        total += 1
        print(rel, flush=True)
        done += process(source, out / rel, webcrack, deob)
    print(f"{done} de {total} arquivo(s) desofuscado(s).")
    sys.exit(1 if total and not done else 0)


if __name__ == "__main__":
    main()