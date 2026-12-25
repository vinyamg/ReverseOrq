#!/usr/bin/env bash
# Complementa o install_engenhariaReversa.sh (Kali/Debian). Uma falha não interrompe o restante.
set -uo pipefail
SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"
export PATH="$HOME/.local/bin:$PATH"
FALHAS=()
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

$SUDO apt-get update
for PKG in file binutils yara binwalk radare2 upx-ucl libimage-exiftool-perl jadx apktool checksec \
    detect-it-easy pdfid pdf-parser curl jq unzip git cmake build-essential pipx python3-venv \
    squashfs-tools cramfsswap p7zip-full lzop device-tree-compiler mtd-utils sleuthkit; do
    $SUDO apt-get install -y "$PKG" || FALHAS+=("$PKG")
done
# Extratores que o binwalk chama por fora para JFFS2 e UBI/UBIFS (cada arquivo de firmware
# pode precisar de um extrator diferente; nem sempre dá para saber de antemão qual)
pip install --break-system-packages -q jefferson ubi_reader || FALHAS+=("jefferson/ubi_reader")

# Aplicações de linha de comando, cada uma isolada
for APP in flare-floss apkid oletools bandit checkov peepdf-3 uncompyle6 decompyle3; do
    pipx install "$APP" || FALHAS+=("$APP")
done

# Bibliotecas usadas pelo orquestrador
venv() {
    local DIR="$HOME/.local/share/reorch/$1"; shift
    python3 -m venv "$DIR" && "$DIR/bin/pip" install -U "$@" || FALHAS+=("$*")
}
venv libs lief pefile
venv androguard androguard
venv angr angr

# Desofuscação de JavaScript (o webcrack exige Node 22 ou 24)
command -v npm >/dev/null || $SUDO apt-get install -y nodejs npm
npm install -g --prefix "$HOME/.local" js-deobfuscator@1.1.7 || FALHAS+=("js-deobfuscator")
if [[ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null)" =~ ^(22|24)$ ]]; then
    npm install -g --prefix "$HOME/.local" webcrack@2.16.0 || FALHAS+=("webcrack")
else
    FALHAS+=("webcrack (instale o Node 22 ou 24 e rode: npm install -g --prefix ~/.local webcrack@2.16.0)")
fi

# URL do primeiro arquivo da última release que casa com a expressão
asset() {
    curl -fsSL "https://api.github.com/repos/$1/releases/latest" |
        jq -r --arg re "$2" '[.assets[] | select(.name | test($re)) | .browser_download_url][0] // empty'
}
zip_em_opt() {   # repositório, expressão, destino, caminho do executável, nome do comando
    local URL; URL="$(asset "$1" "$2")"
    [[ -n "$URL" ]] && curl -fL "$URL" -o "$TMP/$5.zip" && $SUDO mkdir -p "$3" &&
        $SUDO unzip -qo "$TMP/$5.zip" -d "$3" && $SUDO chmod +x "$3/$4" &&
        $SUDO ln -sfn "$3/$4" "/usr/local/bin/$5" || FALHAS+=("$5")
}
ARCH="$(uname -m)"
if [[ $ARCH == x86_64 ]]; then
    zip_em_opt mandiant/capa 'linux\.zip$' /opt/capa capa capa
    zip_em_opt github/codeql-cli-binaries '^codeql-linux64\.zip$' /opt/codeql-cli codeql/codeql codeql
    OSV=amd64
else
    OSV=arm64
    FALHAS+=("capa e codeql (instalar manualmente nesta arquitetura)")
fi
zip_em_opt dependency-check/DependencyCheck '^dependency-check-[0-9.]+-release\.zip$' \
    /opt/dc dependency-check/bin/dependency-check.sh dependency-check

URL="$(asset google/osv-scanner "^osv-scanner_linux_${OSV}$")"
[[ -n "$URL" ]] && curl -fL "$URL" -o "$TMP/osv" &&
    $SUDO install -m 0755 "$TMP/osv" /usr/local/bin/osv-scanner || FALHAS+=("osv-scanner")

git clone --depth 1 https://github.com/zrax/pycdc "$TMP/pycdc" && cmake -S "$TMP/pycdc" -B "$TMP/pycdc/build" &&
    cmake --build "$TMP/pycdc/build" -j"$(nproc)" &&
    $SUDO install -m 0755 "$TMP/pycdc/build/pycdc" /usr/local/bin/pycdc || FALHAS+=("pycdc")

if command -v dotnet >/dev/null; then
    dotnet tool install -g ilspycmd || dotnet tool update -g ilspycmd || FALHAS+=("ilspycmd")
else
    FALHAS+=("ilspycmd (instale o .NET SDK e rode: dotnet tool install -g ilspycmd)")
fi

echo
[[ ${#FALHAS[@]} -gt 0 ]] && printf 'Não instalado: %s\n' "${FALHAS[@]}"
echo "Manuais (opcionais):"
echo "  retdec:    https://github.com/avast/retdec/releases (projeto sem manutenção ativa)"
echo "  kics:      https://github.com/Checkmarx/kics (distribuído principalmente via Docker)"
echo "  MobSF:     docker run -it --rm -p 127.0.0.1:8000:8000 opensecurity/mobile-security-framework-mobsf"
echo "             depois: export MOBSF_URL=http://127.0.0.1:8000 MOBSF_APIKEY=<chave>"
echo "  sasquatch: extrator de SquashFS p/ variantes de fabricante que o unsquashfs não lê"
echo "             https://github.com/onekey-sec/sasquatch (compilar e instalar manualmente)"
echo
echo "binwalk extrai firmware como root (usuário $USER): rode o reorch com sudo quando"
echo "precisar de -p full/deep em firmware, senão os bits de SUID/permissão saem errados."