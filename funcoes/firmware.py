"""Suporte a firmware: heurística de deteção, comando de extração do binwalk e
auditoria do sistema de arquivos extraído. Nada aqui executa o firmware."""
import os, re, stat
from pathlib import Path

EXTENSIONS = {".bin", ".img", ".fw", ".rom", ".pkg", ".dump", ".dlf", ".trx", ".chk", ".dat", ".rbi", ".squashfs"}
MIN_SIZE = 256 * 1024
FS_MARKERS = ("filesystem", "squashfs", "jffs2", "cramfs", "romfs", "ubifs", "yaffs",
              "cpio archive", "u-boot", "uimage", "device tree", "root file system")

def candidate(path, size):
    """Heurística simples para decidir se vale tentar tratar o arquivo como firmware."""
    return path.suffix.lower() in EXTENSIONS or size >= MIN_SIZE

def parse_signatures(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(0x[0-9A-Fa-f]+)\s+(\S.*)$", line)
        if m:
            out.append({"offset": int(m[1]), "hex": m[2], "descricao": m[3].strip()})
    return out

def looks_like_firmware(signatures):
    if not signatures:
        return False
    hits = sum(1 for s in signatures if any(marker in s["descricao"].lower() for marker in FS_MARKERS))
    return hits >= 1 or len(signatures) >= 3

def extract_cmd(exe, target, dest, recursive=True, as_root=False):
    cmd = [exe, "-e"]
    if recursive:
        cmd.append("-M")
    if as_root:
        cmd.append("--run-as=root")   # o binwalk recusa chamar extratores externos como root sem isso
    cmd += ["-C", str(dest), str(target)]
    return cmd

ROOT_HINTS = {"etc", "bin", "sbin", "usr", "lib", "lib32", "lib64", "var", "dev", "proc",
              "www", "opt", "mnt", "home", "root"}

def find_rootfs(base, max_depth=6):
    """Acha, por heurística, a pasta que mais parece a raiz de um sistema de arquivos Linux.
    Pode errar em estruturas incomuns ou escolher um carving parcial; confira o caminho no relatório."""
    if not base.is_dir():
        return None, 0
    best, best_score = None, 1
    for dirpath, dirnames, filenames in os.walk(base):
        rel = Path(dirpath).relative_to(base)
        if len(rel.parts) > max_depth:
            dirnames[:] = []
            continue
        names = set(dirnames) | set(filenames)
        score = len(names & ROOT_HINTS)
        if (Path(dirpath) / "etc" / "passwd").is_file():
            score += 3
        if score > best_score:
            best, best_score = Path(dirpath), score
    return (best, best_score) if best else (None, 0)

BACKDOOR_SEVERITY = {"telnetd": "MEDIUM", "utelnetd": "MEDIUM", "tftpd": "MEDIUM",
                     "ftpd": "MEDIUM", "dropbear": "INFO", "sshd": "INFO"}
KEY_MARKERS = (b"BEGIN RSA PRIVATE KEY", b"BEGIN DSA PRIVATE KEY", b"BEGIN EC PRIVATE KEY",
               b"BEGIN OPENSSH PRIVATE KEY", b"BEGIN PRIVATE KEY")
INIT_DIRS = ("etc/init.d", "etc/rc.d", "etc/rcS.d")

def _head(path, limit):
    try:
        with path.open("rb") as f:
            return f.read(limit)
    except OSError:
        return b""

def _passwd_findings(root, add):
    passwd, shadow = root / "etc" / "passwd", root / "etc" / "shadow"
    shadow_hash = {}
    if shadow.is_file():
        for line in _head(shadow, 1 << 16).decode("latin-1", "replace").splitlines():
            f = line.split(":")
            if len(f) > 1:
                shadow_hash[f[0]] = f[1]
    if not passwd.is_file():
        return
    for line in _head(passwd, 1 << 16).decode("latin-1", "replace").splitlines():
        f = line.split(":")
        if len(f) < 3:
            continue
        name, pw_field, uid = f[0], f[1], f[2]
        if uid == "0" and name != "root":
            add("HIGH", f"Conta extra com UID 0: {name}", "etc/passwd")
        if name in shadow_hash:
            h, loc = shadow_hash[name], "etc/shadow"
        elif pw_field not in ("x", "*"):
            h, loc = pw_field, "etc/passwd"
        else:
            continue
        if h == "":
            add("CRITICAL", f"Conta '{name}' sem senha", loc)
        elif h in ("*", "!", "!!"):
            continue
        elif loc == "etc/passwd":
            add("HIGH", f"Hash da conta '{name}' exposto em /etc/passwd (legível por qualquer usuário)", loc)
        elif not h.startswith("$"):
            add("MEDIUM", f"Conta '{name}' usa um formato de hash antigo (DES/crypt, sem $id$)", loc)

def audit_rootfs(root, max_items=250):
    """Checagens manuais comuns em firmware. Achados de permissão (SUID, gravável por
    todos) só valem se a extração preservou os bits originais (rodando como root)."""
    found = []
    def add(sev, title, where=""):
        if len(found) < max_items:
            found.append({"ferramenta": "firmware", "severidade": sev, "titulo": title, "local": where})

    _passwd_findings(root, add)
    suid, writable = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        for n in [*dirnames, *filenames]:
            p = Path(dirpath) / n
            try:
                st = p.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            rel = str(p.relative_to(root))
            if st.st_mode & 0o002:
                writable.append(rel + ("/" if stat.S_ISDIR(st.st_mode) else ""))
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & stat.S_ISUID:
                suid.append(rel)
            if n == "busybox":
                m = re.search(rb"BusyBox v[\w.\-]+", _head(p, 1 << 16))
                if m:
                    add("INFO", f"BusyBox: {m[0].decode('latin-1')} (confira manualmente as CVEs dessa versão)", rel)
            if n in BACKDOOR_SEVERITY:
                add(BACKDOOR_SEVERITY[n], f"Serviço presente: {n}", rel)
            if st.st_size < 20_000 and any(marker in _head(p, 4096) for marker in KEY_MARKERS):
                add("HIGH", "Chave privada embutida no firmware", rel)
    for rel in suid[:30]:
        add("INFO", "Binário com bit SUID", rel)
    for rel in writable[:30]:
        add("MEDIUM", "Gravável por qualquer usuário", rel)
    for d in INIT_DIRS:
        folder = root / d
        if folder.is_dir():
            names = sorted(p.name for p in folder.iterdir())[:50]
            add("INFO", "Scripts de inicialização: " + ", ".join(names), d)
    return found

PRIORITY_NAMES = {"httpd", "uhttpd", "boa", "lighttpd", "mini_httpd", "dropbear", "sshd", "telnetd",
                   "utelnetd", "ftpd", "tftpd", "upnpd", "miniupnpd", "wpa_supplicant", "hostapd", "cgibin"}

def list_elf_binaries(root, limit=200):
    """Lista executáveis ELF da extração, priorizando serviços conhecidos e os maiores."""
    found = []
    for dirpath, _, filenames in os.walk(root):
        for n in filenames:
            p = Path(dirpath) / n
            if _head(p, 4) != b"\x7fELF":
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            found.append({"caminho": str(p.relative_to(root)), "prioritario": n in PRIORITY_NAMES, "tamanho": size})
    found.sort(key=lambda b: (not b["prioritario"], -b["tamanho"]))
    return found[:limit], len(found)