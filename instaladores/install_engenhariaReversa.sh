
#!/usr/bin/env bash

# =====================================================
# SECURITY LAB INSTALLER
# Kali Linux / Debian 64-bit
#
# Semgrep | Trivy | Gitleaks
# Syft | Grype | Ghidra
# =====================================================

set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

log() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

success() {
    echo -e "${GREEN}[OK]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[AVISO]${NC} $1"
}

error() {
    echo -e "${RED}[ERRO]${NC} $1"
}

fail() {
    error "$1"
    exit 1
}

# Verificar privilégios sudo
if [[ $EUID -eq 0 ]]; then
    SUDO=""
else
    command -v sudo >/dev/null 2>&1 || fail "sudo não encontrado."
    SUDO="sudo"
    sudo -v
fi

# Verificar arquitetura
ARCH="$(uname -m)"

case "$ARCH" in
    x86_64)
        GH_ARCH="x64"
        ;;
    aarch64|arm64)
        GH_ARCH="arm64"
        ;;
    *)
        fail "Arquitetura não suportada: $ARCH"
        ;;
esac

command -v curl >/dev/null || fail "curl não encontrado."

echo
echo "============================================"
echo "         SECURITY LAB INSTALLER"
echo "============================================"
echo

# -----------------------------------------------------
# 1. DEPENDÊNCIAS DO SISTEMA
# -----------------------------------------------------

log "Atualizando repositórios..."

$SUDO apt-get update

log "Instalando dependências básicas..."

$SUDO apt-get install -y \
    curl \
    wget \
    git \
    jq \
    unzip \
    tar \
    gzip \
    gnupg \
    ca-certificates \
    python3 \
    python3-pip \
    python3-venv \
    pipx \
    build-essential

success "Dependências básicas instaladas."

# -----------------------------------------------------
# 2. SEMGREP
# -----------------------------------------------------

log "Instalando Semgrep..."

export PATH="$HOME/.local/bin:$PATH"

pipx install --force semgrep

success "Semgrep instalado."

# -----------------------------------------------------
# 3. TRIVY
# -----------------------------------------------------

log "Configurando repositório oficial do Trivy..."

curl -fsSL \
    https://aquasecurity.github.io/trivy-repo/deb/public.key \
    | gpg --dearmor \
    | $SUDO tee /usr/share/keyrings/trivy.gpg >/dev/null

echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    | $SUDO tee /etc/apt/sources.list.d/trivy.list >/dev/null

$SUDO apt-get update

$SUDO apt-get install -y trivy

success "Trivy instalado."

# -----------------------------------------------------
# 4. GITLEAKS
# -----------------------------------------------------

log "Instalando Gitleaks..."

GITLEAKS_API="https://api.github.com/repos/gitleaks/gitleaks/releases/latest"

GITLEAKS_URL="$(
    curl -fsSL "$GITLEAKS_API" |
    jq -r --arg arch "$GH_ARCH" \
    '.assets[] | select(.name | test("linux_" + $arch + "\\.tar\\.gz$")) | .browser_download_url' |
    head -n 1
)"

[[ -n "$GITLEAKS_URL" ]] || fail "Não foi possível encontrar o binário do Gitleaks."

curl -fL "$GITLEAKS_URL" -o "$TMP_DIR/gitleaks.tar.gz"

mkdir "$TMP_DIR/gitleaks"
tar -xzf "$TMP_DIR/gitleaks.tar.gz" -C "$TMP_DIR/gitleaks"

[[ -f "$TMP_DIR/gitleaks/gitleaks" ]] || fail "Binário do Gitleaks não encontrado."

$SUDO install -m 0755 \
    "$TMP_DIR/gitleaks/gitleaks" \
    /usr/local/bin/gitleaks

success "Gitleaks instalado."

# -----------------------------------------------------
# 5. SYFT
# -----------------------------------------------------

log "Instalando Syft..."

curl -fsSL https://get.anchore.io/syft \
    -o "$TMP_DIR/install-syft.sh"

$SUDO sh "$TMP_DIR/install-syft.sh" -b /usr/local/bin

success "Syft instalado."

# -----------------------------------------------------
# 6. GRYPE
# -----------------------------------------------------

log "Instalando Grype..."

curl -fsSL https://get.anchore.io/grype \
    -o "$TMP_DIR/install-grype.sh"

$SUDO sh "$TMP_DIR/install-grype.sh" -b /usr/local/bin

success "Grype instalado."

# -----------------------------------------------------
# 7. JAVA 25 PARA GHIDRA
# -----------------------------------------------------

log "Verificando Java 25..."

JAVA_HOME_25=""

if apt-cache show openjdk-25-jdk >/dev/null 2>&1; then
    log "Instalando OpenJDK 25..."

    $SUDO apt-get install -y openjdk-25-jdk

    JAVA_HOME_25="$(
        find /usr/lib/jvm -maxdepth 1 \
        -type d -name '*25*' | head -n 1
    )"
fi

# Fallback: Temurin JDK 25
if [[ -z "$JAVA_HOME_25" || ! -x "$JAVA_HOME_25/bin/java" ]]; then

    warn "OpenJDK 25 não disponível. Baixando Temurin JDK 25..."

    JDK_URL="https://api.adoptium.net/v3/binary/latest/25/ga/linux/${GH_ARCH}/jdk/hotspot/normal/eclipse"

    curl -fL "$JDK_URL" -o "$TMP_DIR/temurin.tar.gz"

    $SUDO mkdir -p /opt/temurin-25

    $SUDO tar -xzf "$TMP_DIR/temurin.tar.gz" \
        -C /opt/temurin-25 \
        --strip-components=1

    JAVA_HOME_25="/opt/temurin-25"
fi

[[ -x "$JAVA_HOME_25/bin/java" ]] || fail "Java 25 não foi instalado corretamente."

success "Java 25 instalado: $JAVA_HOME_25"

# Configuração persistente do Java
echo "export JAVA_HOME='$JAVA_HOME_25'" \
    | $SUDO tee /etc/profile.d/java25.sh >/dev/null

echo 'export PATH="$JAVA_HOME/bin:$PATH"' \
    | $SUDO tee -a /etc/profile.d/java25.sh >/dev/null

# -----------------------------------------------------
# 8. GHIDRA
# -----------------------------------------------------

log "Baixando versão oficial do Ghidra..."

GHIDRA_API="https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest"

GHIDRA_RELEASE="$(curl -fsSL "$GHIDRA_API")"

GHIDRA_URL="$(
    echo "$GHIDRA_RELEASE" |
    jq -r '
    .assets[]
    | select(.name | test("^ghidra_.*\\.zip$"))
    | select(.name | test("Source Code") | not)
    | .browser_download_url
    ' |
    head -n 1
)"

[[ -n "$GHIDRA_URL" ]] || fail "Não foi possível encontrar o ZIP oficial do Ghidra."

GHIDRA_ARCHIVE="$(basename "$GHIDRA_URL")"

GHIDRA_VERSION="${GHIDRA_ARCHIVE%.zip}"

log "Versão encontrada: $GHIDRA_VERSION"

curl -fL "$GHIDRA_URL" -o "$TMP_DIR/ghidra.zip"

log "Extraindo Ghidra..."

mkdir "$TMP_DIR/ghidra"

unzip -q "$TMP_DIR/ghidra.zip" -d "$TMP_DIR/ghidra"

GHIDRA_DIR="$(find "$TMP_DIR/ghidra" -mindepth 1 -maxdepth 1 -type d -name 'ghidra*' | head -n 1)"

[[ -n "$GHIDRA_DIR" && -f "$GHIDRA_DIR/ghidraRun" ]] || fail "Estrutura do Ghidra não encontrada."

GHIDRA_INSTALL="/opt/$GHIDRA_VERSION"

[[ ! -e "$GHIDRA_INSTALL" ]] || fail "Diretório já existe: $GHIDRA_INSTALL"

$SUDO mv "$GHIDRA_DIR" "$GHIDRA_INSTALL"

$SUDO ln -sfn "$GHIDRA_INSTALL" /opt/ghidra

# Criar comando global com Java 25
$SUDO tee /usr/local/bin/ghidra >/dev/null <<EOF
#!/usr/bin/env bash
export JAVA_HOME="$JAVA_HOME_25"
export PATH="\$JAVA_HOME/bin:\$PATH"
exec /opt/ghidra/ghidraRun "\$@"
EOF

$SUDO chmod +x /usr/local/bin/ghidra

success "Ghidra instalado em /opt/ghidra"

# -----------------------------------------------------
# 9. VERIFICAÇÃO FINAL
# -----------------------------------------------------

echo
echo "============================================"
echo "          VERIFICANDO INSTALAÇÕES"
echo "============================================"

check_tool() {
    TOOL="$1"

    if command -v "$TOOL" >/dev/null 2>&1; then
        success "$TOOL encontrado: $(command -v "$TOOL")"
    else
        warn "$TOOL não encontrado no PATH."
    fi
}

check_tool semgrep
check_tool trivy
check_tool gitleaks
check_tool syft
check_tool grype
check_tool ghidra

echo
echo "Java:"
"$JAVA_HOME_25/bin/java" -version

echo
echo "============================================"
echo -e "${GREEN}INSTALAÇÃO CONCLUÍDA!${NC}"
echo "============================================"
echo
echo "Ferramentas instaladas:"
echo " - Semgrep"
echo " - Trivy"
echo " - Gitleaks"
echo " - Syft"
echo " - Grype"
echo " - Ghidra"
echo
echo "Para abrir o Ghidra:"
echo " ghidra"
echo
echo "Para atualizar as ferramentas:"
echo " utilize os respectivos métodos oficiais de atualização."
echo
