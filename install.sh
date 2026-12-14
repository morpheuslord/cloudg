#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────
# CloudG Auto-Install Script (Linux / macOS)
# Installs ALL Python deps, system packages, and security scanner tools.
# ─────────────────────────────────────────────────────────────────────
set -euo pipefail

BOLD='\033[1m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}  $1"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $1"; }

# ── Pinned downloads ──
# Every installer this script downloads and runs is pinned to one release or
# commit and to its SHA-256, so a moved, changed or tampered file is refused
# instead of run. Bump a version by downloading the new file and updating its
# digest (sha256sum FILE) in the same change.
HOMEBREW_INSTALLER_URL="https://raw.githubusercontent.com/Homebrew/install/6096e4c85b4908be92dafd6e9a49633622a0003e/install.sh"
HOMEBREW_INSTALLER_SHA256="1a3e980f037257256f665a6dd3a67091d6f760e62459ea73c1bbd2e454c6530b"
# NodeSource's Node.js 20 setup scripts, from the repository deb.nodesource.com
# and rpm.nodesource.com serve them from
NODESOURCE_COMMIT="42da07fa46a3e9649f47416743a5563f9f19028f"
NODESOURCE_DEB_URL="https://raw.githubusercontent.com/nodesource/distributions/${NODESOURCE_COMMIT}/scripts/deb/setup_20.x"
NODESOURCE_DEB_SHA256="2c4c6683a17b6f4128898a7b521e3c8bb725a99ffaf1b5e32ac97c6fa7d381be"
NODESOURCE_RPM_URL="https://raw.githubusercontent.com/nodesource/distributions/${NODESOURCE_COMMIT}/scripts/rpm/setup_20.x"
NODESOURCE_RPM_SHA256="23ae8de502785a06421a83736e519004e02ab85b2e61464a52a5259833a1c27d"
# uv: the release the Docker image pins; its installer checks the binary's digest
UV_INSTALLER_URL="https://github.com/astral-sh/uv/releases/download/0.13.13/uv-installer.sh"
UV_INSTALLER_SHA256="6a1d7a83617dc91eaf8a991bc49a9995582d729805fb49eccc4706e9066c0f4d"
# Trivy: the release the Docker image pins, through Trivy's own install script
# (taken from that release's commit), which checks the tarball's checksum
TRIVY_VERSION="v0.77.0"
TRIVY_INSTALLER_URL="https://raw.githubusercontent.com/aquasecurity/trivy/4443afacf0ed5869ea54462418ba06d9aaecdc0d/contrib/install.sh"
TRIVY_INSTALLER_SHA256="e00df553be558995b994758bc8995956554a16937f456dc6615b0cc411bfec7a"
AWSCLI_URL="https://awscli.amazonaws.com/awscli-exe-linux-x86_64-2.43.7.zip"
AWSCLI_SHA256="392c068dbe744158b8d78b799d45ce2cab314718a59c52ca87f1a023351260c7"
# The script aka.ms/InstallAzureCLIDeb points to, from the Azure CLI repository
AZURE_CLI_DEB_URL="https://raw.githubusercontent.com/Azure/azure-cli/f5699a6d16d806c105372cfc97728f244f59c77d/scripts/release/debian/deb_install.sh"
AZURE_CLI_DEB_SHA256="01fada4dafe903fa6edae138d3e3ca2e6e4295d7c8a35e48632bba4aa9dbe9d9"

# ── Download a pinned file; fail (and delete it) unless its SHA-256 matches ──
fetch_verified() {
    local url="$1" want="$2" out="$3" got
    curl -fsSL "$url" -o "$out" || return 1
    if command -v sha256sum &> /dev/null; then
        got=$(sha256sum "$out" | cut -d' ' -f1)
    else
        got=$(shasum -a 256 "$out" | cut -d' ' -f1)
    fi
    if [[ "$got" != "$want" ]]; then
        warn "Checksum mismatch for $url (expected $want, got $got)"
        rm -f "$out"
        return 1
    fi
}

echo -e "${BOLD}☁️  CloudG Full Auto-Installer${NC}"
echo "─────────────────────────────────────────────────"

# ── Detect OS & package manager ──
detect_os() {
    if [[ "$OSTYPE" == "darwin"* ]]; then
        OS="macos"
        if command -v brew &> /dev/null; then
            PKG_MGR="brew"
        else
            info "Installing Homebrew..."
            brew_installer=$(mktemp)
            fetch_verified "$HOMEBREW_INSTALLER_URL" "$HOMEBREW_INSTALLER_SHA256" "$brew_installer"
            /bin/bash "$brew_installer"
            rm -f "$brew_installer"
            PKG_MGR="brew"
        fi
    elif command -v apt-get &> /dev/null; then
        OS="debian"
        PKG_MGR="apt"
    elif command -v dnf &> /dev/null; then
        OS="fedora"
        PKG_MGR="dnf"
    elif command -v yum &> /dev/null; then
        OS="rhel"
        PKG_MGR="yum"
    elif command -v pacman &> /dev/null; then
        OS="arch"
        PKG_MGR="pacman"
    elif command -v zypper &> /dev/null; then
        OS="suse"
        PKG_MGR="zypper"
    else
        OS="unknown"
        PKG_MGR="none"
    fi
    ok "Detected OS: $OS (package manager: $PKG_MGR)"
}

# ── Install a system package via the detected package manager ──
install_sys_pkg() {
    local pkg_apt="$1"
    local pkg_brew="${2:-$1}"
    local pkg_dnf="${3:-$1}"
    local pkg_pacman="${4:-$1}"

    case "$PKG_MGR" in
        apt)     sudo apt-get install -y "$pkg_apt" ;;
        brew)    brew install "$pkg_brew" ;;
        dnf)     sudo dnf install -y "$pkg_dnf" ;;
        yum)     sudo yum install -y "$pkg_dnf" ;;
        pacman)  sudo pacman -S --noconfirm "$pkg_pacman" ;;
        zypper)  sudo zypper install -y "$pkg_apt" ;;
        *)       warn "Cannot auto-install '$pkg_apt' — unknown package manager" ; return 1 ;;
    esac
}

# ── Run Trivy's pinned install script into /usr/local/bin ──
# Usage: install_trivy [sudo]; the optional prefix runs the script with sudo
install_trivy() {
    local trivy_installer rc=0
    trivy_installer=$(mktemp)
    if fetch_verified "$TRIVY_INSTALLER_URL" "$TRIVY_INSTALLER_SHA256" "$trivy_installer"; then
        "$@" sh "$trivy_installer" -b /usr/local/bin "$TRIVY_VERSION" 2>/dev/null || rc=$?
    else
        rc=1
    fi
    rm -f "$trivy_installer"
    return "$rc"
}

# ── Install a pip package quietly; ok/warn instead of aborting ──
pip_tool() {
    local pkg="$1" ok_msg="$2" warn_msg="$3"
    if uv pip install "$pkg" --quiet 2>/dev/null; then
        ok "$ok_msg"
    else
        warn "$warn_msg"
    fi
}

detect_os

# ── 1. System Prerequisites ──
echo ""
info "Installing system prerequisites..."

# Update package index (apt only, others don't need it)
if [[ "$PKG_MGR" == "apt" ]]; then
    sudo apt-get update -qq
fi

# curl, git, unzip (needed for various installers)
for tool in curl git unzip; do
    if ! command -v "$tool" &> /dev/null; then
        info "Installing $tool..."
        if install_sys_pkg "$tool" "$tool" "$tool" "$tool"; then
            ok "$tool installed"
        else
            warn "Could not install $tool"
        fi
    else
        ok "$tool found"
    fi
done

# ── 2. Python 3.11+ ──
echo ""
info "Checking Python version..."
PYTHON_CMD=""
for candidate in python3.12 python3.11 python3; do
    if command -v "$candidate" &> /dev/null; then
        PY_VERSION=$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
        PY_MAJOR=$(echo "$PY_VERSION" | cut -d. -f1)
        PY_MINOR=$(echo "$PY_VERSION" | cut -d. -f2)
        if [ "$PY_MAJOR" -ge 3 ] && [ "$PY_MINOR" -ge 11 ]; then
            PYTHON_CMD="$candidate"
            ok "Python $PY_VERSION found ($candidate)"
            break
        fi
    fi
done

if [ -z "$PYTHON_CMD" ]; then
    info "Python 3.11+ not found, attempting install..."
    case "$PKG_MGR" in
        apt)
            sudo apt-get install -y software-properties-common
            sudo add-apt-repository -y ppa:deadsnakes/ppa 2>/dev/null || true
            sudo apt-get update -qq
            sudo apt-get install -y python3.11 python3.11-venv python3.11-dev
            PYTHON_CMD="python3.11"
            ;;
        brew)
            brew install python@3.11
            PYTHON_CMD="python3.11"
            ;;
        dnf|yum)
            sudo "$PKG_MGR" install -y python3.11 python3.11-devel 2>/dev/null || \
            sudo "$PKG_MGR" install -y python311 python311-devel 2>/dev/null || {
                fail "Could not install Python 3.11. Please install manually."
                exit 1
            }
            PYTHON_CMD="python3.11"
            ;;
        pacman)
            sudo pacman -S --noconfirm python
            PYTHON_CMD="python3"
            ;;
        *)
            fail "Python 3.11+ is required. Please install manually: https://python.org"
            exit 1
            ;;
    esac

    if command -v "$PYTHON_CMD" &> /dev/null; then
        ok "Python installed: $($PYTHON_CMD --version)"
    else
        fail "Python installation failed"
        exit 1
    fi
fi

# Ensure venv module is available
if ! "$PYTHON_CMD" -m venv --help &> /dev/null 2>&1; then
    info "Installing python3-venv..."
    install_sys_pkg "python3-venv" "" "python3-devel" "python" 2>/dev/null || \
    install_sys_pkg "python3.11-venv" "" "" "" 2>/dev/null || \
    warn "Could not install venv module. You may need: sudo apt install python3.11-venv"
fi

# ── 3. Graphviz (for SVG topology renderings) ──
echo ""
info "Installing Graphviz..."
if command -v dot &> /dev/null; then
    ok "Graphviz already installed"
else
    if install_sys_pkg graphviz graphviz graphviz graphviz; then
        ok "Graphviz installed"
    else
        warn "Could not auto-install Graphviz"
    fi
fi

# ── 4. Node.js (for CloudSploit — optional) ──
echo ""
info "Checking Node.js..."
if command -v node &> /dev/null; then
    ok "Node.js $(node --version) found"
else
    info "Installing Node.js 20 LTS..."
    case "$PKG_MGR" in
        apt)
            node_setup=$(mktemp)
            fetch_verified "$NODESOURCE_DEB_URL" "$NODESOURCE_DEB_SHA256" "$node_setup" 2>/dev/null
            sudo -E bash "$node_setup" 2>/dev/null
            rm -f "$node_setup"
            sudo apt-get install -y nodejs
            ;;
        brew)
            brew install node@20
            ;;
        dnf|yum)
            node_setup=$(mktemp)
            fetch_verified "$NODESOURCE_RPM_URL" "$NODESOURCE_RPM_SHA256" "$node_setup" 2>/dev/null
            sudo bash "$node_setup" 2>/dev/null
            rm -f "$node_setup"
            sudo "$PKG_MGR" install -y nodejs
            ;;
        pacman)
            sudo pacman -S --noconfirm nodejs npm
            ;;
        *)
            warn "Could not auto-install Node.js. Install from: https://nodejs.org/"
            ;;
    esac
    if command -v node &> /dev/null; then
        ok "Node.js $(node --version) installed"
    else
        warn "Node.js installation failed"
    fi
fi

# ── 5. uv (package manager) ──
echo ""
if ! command -v uv &> /dev/null; then
    info "Installing uv..."
    uv_installer=$(mktemp)
    fetch_verified "$UV_INSTALLER_URL" "$UV_INSTALLER_SHA256" "$uv_installer"
    sh "$uv_installer"
    rm -f "$uv_installer"
    export PATH="$HOME/.local/bin:$PATH"
fi
if command -v uv &> /dev/null; then
    ok "uv $(uv --version | cut -d' ' -f2) found"
else
    fail "uv installation failed"
    exit 1
fi

# ── 6. Create virtual environment ──
VENV_DIR=".venv"
if [ ! -d "$VENV_DIR" ]; then
    info "Creating virtual environment..."
    uv venv "$VENV_DIR" --python "$PYTHON_CMD"
    ok "Virtual environment created at $VENV_DIR"
else
    ok "Virtual environment already exists"
fi

# Activate
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"
ok "Virtual environment activated"

# ── 7. Install CloudG + all deps ──
echo ""
info "Installing CloudG with full dependencies..."
if uv pip install -e ".[all,dev]" --quiet; then
    ok "CloudG core + dev installed"
else
    warn "editable install failed, installing deps directly..."
    uv pip install pydantic click rich aioboto3 boto3 networkx jinja2 svgwrite aiofiles parliament \
        pytest pytest-asyncio moto --quiet
    ok "Core dependencies installed"
fi

# Attempt full extras (may have optional heavy deps)
if uv pip install -e ".[full]" --quiet 2>/dev/null; then
    ok "Full extras installed"
else
    warn "Some optional extras not available"
fi

# ── 8. Install Security Scanner Tools ──
echo ""
echo -e "${BOLD}Installing Security Scanner Tools${NC}"
echo "─────────────────────────────────────────────────"

# Prowler
info "Installing Prowler..."
if command -v prowler &> /dev/null; then
    ok "Prowler already installed: $(prowler --version 2>/dev/null || echo 'version unknown')"
else
    pip_tool prowler "Prowler installed via pip" "Prowler install failed (try: uv pip install prowler)"
fi

# Checkov
info "Installing Checkov..."
if command -v checkov &> /dev/null; then
    ok "Checkov already installed"
else
    pip_tool checkov "Checkov installed via pip" "Checkov install failed (try: uv pip install checkov)"
fi

# ScoutSuite
info "Installing ScoutSuite..."
if command -v scout &> /dev/null; then
    ok "ScoutSuite already installed"
else
    pip_tool scoutsuite "ScoutSuite installed via pip" "ScoutSuite install failed (try: uv pip install scoutsuite)"
fi

# Parliament (IAM linter)
info "Installing Parliament..."
pip_tool parliament "Parliament installed" "Parliament install failed"

# Policy Sentry
info "Installing Policy Sentry..."
pip_tool policy-sentry "Policy Sentry installed" "Policy Sentry install failed"

# Trivy (binary — not a pip package)
echo ""
info "Installing Trivy..."
if command -v trivy &> /dev/null; then
    ok "Trivy already installed: $(trivy --version 2>/dev/null | head -1)"
else
    case "$OS" in
        macos)
            if brew install trivy 2>/dev/null; then
                ok "Trivy installed via Homebrew"
            else
                info "Trying Trivy install script..."
                if install_trivy; then
                    ok "Trivy installed"
                else
                    warn "Trivy install failed. Get it from: https://trivy.dev/"
                fi
            fi
            ;;
        debian|fedora|rhel|arch|suse)
            # Try official install script first
            if install_trivy sudo; then
                ok "Trivy installed"
            else
                # Fallback: try distro-specific repos
                case "$PKG_MGR" in
                    apt)
                        sudo apt-get install -y wget apt-transport-https gnupg lsb-release 2>/dev/null
                        wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null 2>&1
                        echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | sudo tee /etc/apt/sources.list.d/trivy.list 2>/dev/null
                        if sudo apt-get update -qq 2>/dev/null && sudo apt-get install -y trivy 2>/dev/null; then
                            ok "Trivy installed via apt"
                        else
                            warn "Trivy install failed"
                        fi
                        ;;
                    dnf|yum)
                        sudo rpm --import https://aquasecurity.github.io/trivy-repo/rpm/public.key 2>/dev/null || true
                        cat << 'REPO' | sudo tee /etc/yum.repos.d/trivy.repo > /dev/null
[trivy]
name=Trivy
baseurl=https://aquasecurity.github.io/trivy-repo/rpm/releases/$basearch/
gpgcheck=1
enabled=1
gpgkey=https://aquasecurity.github.io/trivy-repo/rpm/public.key
REPO
                        if sudo "$PKG_MGR" install -y trivy 2>/dev/null; then
                            ok "Trivy installed via $PKG_MGR"
                        else
                            warn "Trivy install failed"
                        fi
                        ;;
                    *)
                        warn "Could not auto-install Trivy. Get it from: https://trivy.dev/"
                        ;;
                esac
            fi
            ;;
        *)
            warn "Cannot auto-install Trivy on this OS. Get it from: https://trivy.dev/"
            ;;
    esac
fi

# CloudSploit (npm — optional)
echo ""
info "Installing CloudSploit..."
if command -v cloudsploit &> /dev/null; then
    ok "CloudSploit already installed"
elif command -v npm &> /dev/null; then
    # From its repository at the v3.10.0 release commit: npm checks out exactly
    # that commit (the package is not published on the npm registry)
    if sudo npm install -g git+https://github.com/aquasecurity/cloudsploit.git#de7c35aef227fbf62c2377eb0ce5022b775088d7 --silent 2>/dev/null; then
        ok "CloudSploit installed via npm"
    else
        warn "CloudSploit install failed (optional)"
    fi
else
    warn "npm not available, skipping CloudSploit (optional)"
fi

# Cloud Custodian (pip)
info "Installing Cloud Custodian..."
pip_tool c7n "Cloud Custodian (c7n) installed" "Cloud Custodian install failed (optional)"

# ── 9. Install cloud CLIs (if missing) ──
echo ""
echo -e "${BOLD}Checking Cloud Provider CLIs${NC}"
echo "─────────────────────────────────────────────────"

# AWS CLI v2
if command -v aws &> /dev/null; then
    ok "AWS CLI found: $(aws --version 2>/dev/null | head -1)"
else
    info "Installing AWS CLI v2..."
    case "$OS" in
        macos)
            if brew install awscli 2>/dev/null; then
                ok "AWS CLI installed"
            else
                warn "AWS CLI install failed"
            fi
            ;;
        debian|fedora|rhel|arch|suse)
            if fetch_verified "$AWSCLI_URL" "$AWSCLI_SHA256" "/tmp/awscliv2.zip" 2>/dev/null &&
                unzip -qo /tmp/awscliv2.zip -d /tmp/ 2>/dev/null &&
                sudo /tmp/aws/install --update 2>/dev/null; then
                ok "AWS CLI v2 installed"
            else
                warn "AWS CLI install failed. Get it from: https://aws.amazon.com/cli/"
            fi
            rm -rf /tmp/awscliv2.zip /tmp/aws
            ;;
        *)
            warn "Cannot auto-install AWS CLI. Get it from: https://aws.amazon.com/cli/"
            ;;
    esac
fi

# Azure CLI
if command -v az &> /dev/null; then
    ok "Azure CLI found: $(az version --output tsv 2>/dev/null | head -1)"
else
    info "Installing Azure CLI..."
    case "$OS" in
        macos)
            if brew install azure-cli 2>/dev/null; then
                ok "Azure CLI installed"
            else
                warn "Azure CLI install failed"
            fi
            ;;
        debian)
            az_setup=$(mktemp)
            if fetch_verified "$AZURE_CLI_DEB_URL" "$AZURE_CLI_DEB_SHA256" "$az_setup" 2>/dev/null && sudo bash "$az_setup" 2>/dev/null; then
                ok "Azure CLI installed"
            else
                warn "Azure CLI install failed"
            fi
            rm -f "$az_setup"
            ;;
        fedora|rhel)
            sudo rpm --import https://packages.microsoft.com/keys/microsoft.asc 2>/dev/null || true
            if sudo "$PKG_MGR" install -y azure-cli 2>/dev/null; then
                ok "Azure CLI installed"
            else
                pip_tool azure-cli "Azure CLI installed via pip" "Azure CLI install failed"
            fi
            ;;
        *)
            pip_tool azure-cli "Azure CLI installed via pip" "Azure CLI install failed"
            ;;
    esac
fi

# gcloud CLI
if command -v gcloud &> /dev/null; then
    ok "gcloud CLI found: $(gcloud version 2>/dev/null | head -1)"
else
    info "Installing gcloud CLI..."
    case "$OS" in
        macos)
            if brew install --cask google-cloud-sdk 2>/dev/null; then
                ok "gcloud installed"
            else
                warn "gcloud install failed"
            fi
            ;;
        debian)
            curl -s https://packages.cloud.google.com/apt/doc/apt-key.gpg | sudo gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg 2>/dev/null
            echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" | sudo tee /etc/apt/sources.list.d/google-cloud-sdk.list 2>/dev/null
            if sudo apt-get update -qq 2>/dev/null && sudo apt-get install -y google-cloud-cli 2>/dev/null; then
                ok "gcloud installed"
            else
                warn "gcloud install failed. Get it from: https://cloud.google.com/sdk"
            fi
            ;;
        *)
            warn "Cannot auto-install gcloud. Get it from: https://cloud.google.com/sdk/docs/install"
            ;;
    esac
fi

# ── 10. Verify CloudG Installation ──
echo ""
echo -e "${BOLD}Verifying Installation${NC}"
echo "─────────────────────────────────────────────────"

if cloudg --version &> /dev/null; then
    VERSION=$(cloudg --version 2>/dev/null)
    ok "cloudg $VERSION"
else
    warn "CloudG CLI not on PATH — trying direct invocation"
    if "$PYTHON_CMD" -m cloudg.cli --version 2>/dev/null; then
        ok "CloudG accessible via python -m"
    else
        warn "CloudG CLI not yet functional"
    fi
fi

# ── 11. Summary ──
echo ""
echo -e "${BOLD}────────── Installation Summary ──────────${NC}"

declare -A TOOLS=(
    ["CloudG"]="cloudg"
    ["Prowler"]="prowler"
    ["Checkov"]="checkov"
    ["ScoutSuite"]="scout"
    ["Trivy"]="trivy"
    ["AWS CLI"]="aws"
    ["Azure CLI"]="az"
    ["gcloud CLI"]="gcloud"
    ["Graphviz"]="dot"
    ["Node.js"]="node"
)

for name in "${!TOOLS[@]}"; do
    cmd="${TOOLS[$name]}"
    if command -v "$cmd" &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} $name"
    else
        echo -e "  ${YELLOW}✗${NC} $name (not found)"
    fi
done

echo ""
echo -e "${GREEN}${BOLD}✓ Installation complete!${NC}"
echo ""
echo "Usage:"
echo "  source $VENV_DIR/bin/activate"
echo "  cloudg --help"
echo "  cloudg collect --provider aws --region us-east-1"
echo "  cloudg run --provider aws -o ./reports"
echo ""
echo "To run Cloud Custodian policies:"
echo "  custodian run --output-dir ./custodian-output cloudg/policies/custodian.yml"
