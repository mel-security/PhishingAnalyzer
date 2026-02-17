#!/usr/bin/env bash
# =============================================================================
# PhishingAnalyzer - Full Deployment Script for Ubuntu 24.04
# =============================================================================
# Usage:
#   sudo bash deploy.sh [--with-cape] [--with-n8n] [--no-sandbox]
#
# This script:
#   1. Installs system dependencies (Python 3.11+, pip, venv, etc.)
#   2. Creates a dedicated service user
#   3. Deploys the PhishAnalyzer application
#   4. Sets up Python virtual environment and dependencies
#   5. Creates config directories and log directories
#   6. (Optional) Installs CAPEv2 sandbox
#   7. (Optional) Installs n8n via Docker for webhook orchestration
#   8. Installs and enables the systemd service
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
APP_NAME="phish-analyzer"
APP_USER="phishanalyzer"
APP_GROUP="phishanalyzer"
INSTALL_DIR="/opt/phish-analyzer"
CONFIG_DIR="/opt/phish-analyzer/config"
VENV_DIR="/opt/phish-analyzer/venv"
LOG_DIR="/var/log/phish-analyzer"
WORK_DIR="/var/lib/phish-analyzer/work"
ARCHIVE_DIR="/var/lib/phish-analyzer/archive"

INSTALL_CAPE=false
INSTALL_N8N=false
SKIP_SANDBOX=false

# Parse arguments
for arg in "$@"; do
    case "$arg" in
        --with-cape)  INSTALL_CAPE=true ;;
        --with-n8n)   INSTALL_N8N=true ;;
        --no-sandbox) SKIP_SANDBOX=true ;;
        --help|-h)
            echo "Usage: sudo bash deploy.sh [--with-cape] [--with-n8n] [--no-sandbox]"
            exit 0
            ;;
        *) echo "Unknown option: $arg"; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root (use sudo)."
    exit 1
fi

echo "=============================================="
echo "  PhishingAnalyzer Deployment - Ubuntu 24.04"
echo "=============================================="
echo ""
echo "  Install dir:  $INSTALL_DIR"
echo "  CAPE sandbox: $INSTALL_CAPE"
echo "  n8n webhook:  $INSTALL_N8N"
echo ""

# ---------------------------------------------------------------------------
# Step 1: System packages
# ---------------------------------------------------------------------------
echo "[1/8] Installing system dependencies..."

apt-get update -qq

apt-get install -y -qq \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    build-essential \
    libffi-dev \
    libssl-dev \
    curl \
    wget \
    git \
    jq \
    unzip \
    ca-certificates \
    gnupg \
    lsb-release

# Ensure Python 3.11+
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PYTHON_MAJOR=$(echo "$PYTHON_VERSION" | cut -d. -f1)
PYTHON_MINOR=$(echo "$PYTHON_VERSION" | cut -d. -f2)

if [[ "$PYTHON_MAJOR" -lt 3 ]] || [[ "$PYTHON_MAJOR" -eq 3 && "$PYTHON_MINOR" -lt 11 ]]; then
    echo "Python 3.11+ required. Found: $PYTHON_VERSION"
    echo "Installing Python 3.12 from deadsnakes PPA..."
    apt-get install -y -qq software-properties-common
    add-apt-repository -y ppa:deadsnakes/ppa
    apt-get update -qq
    apt-get install -y -qq python3.12 python3.12-venv python3.12-dev
    PYTHON_BIN="python3.12"
else
    PYTHON_BIN="python3"
fi

echo "  Python: $($PYTHON_BIN --version)"

# ---------------------------------------------------------------------------
# Step 2: Create service user
# ---------------------------------------------------------------------------
echo "[2/8] Creating service user '$APP_USER'..."

if ! id "$APP_USER" &>/dev/null; then
    useradd --system --shell /usr/sbin/nologin --home-dir "$INSTALL_DIR" --create-home "$APP_USER"
    echo "  User created."
else
    echo "  User already exists."
fi

# ---------------------------------------------------------------------------
# Step 3: Create directory structure
# ---------------------------------------------------------------------------
echo "[3/8] Creating directory structure..."

mkdir -p "$INSTALL_DIR"
mkdir -p "$CONFIG_DIR"
mkdir -p "$LOG_DIR"
mkdir -p "$WORK_DIR"
mkdir -p "$ARCHIVE_DIR"

# ---------------------------------------------------------------------------
# Step 4: Deploy application code
# ---------------------------------------------------------------------------
echo "[4/8] Deploying application..."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Copy application files
cp -r "$SCRIPT_DIR/phish_analyzer" "$INSTALL_DIR/"
cp -r "$SCRIPT_DIR/templates" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/requirements.txt" "$INSTALL_DIR/"

# Copy config files (don't overwrite if they exist - preserve local changes)
if [[ ! -f "$CONFIG_DIR/settings.yaml" ]]; then
    cp "$SCRIPT_DIR/config/settings.yaml" "$CONFIG_DIR/"
    echo "  Copied default settings.yaml"
else
    echo "  settings.yaml already exists, preserving."
fi

if [[ ! -f "$CONFIG_DIR/scoring_weights.yaml" ]]; then
    cp "$SCRIPT_DIR/config/scoring_weights.yaml" "$CONFIG_DIR/"
    echo "  Copied default scoring_weights.yaml"
else
    echo "  scoring_weights.yaml already exists, preserving."
fi

# ---------------------------------------------------------------------------
# Step 5: Python virtual environment
# ---------------------------------------------------------------------------
echo "[5/8] Setting up Python virtual environment..."

$PYTHON_BIN -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install --upgrade pip wheel setuptools -q
"$VENV_DIR/bin/pip" install -r "$INSTALL_DIR/requirements.txt" -q

echo "  Installed Python packages:"
"$VENV_DIR/bin/pip" list --format=columns 2>/dev/null | head -20

# ---------------------------------------------------------------------------
# Step 6: (Optional) CAPEv2 Sandbox
# ---------------------------------------------------------------------------
if [[ "$INSTALL_CAPE" == true ]]; then
    echo "[6/8] Installing CAPEv2 Sandbox..."

    # Install Docker (required for CAPE)
    if ! command -v docker &>/dev/null; then
        echo "  Installing Docker..."
        curl -fsSL https://get.docker.com | sh
        systemctl enable --now docker
        usermod -aG docker "$APP_USER"
    fi

    # CAPEv2 Docker deployment
    CAPE_DIR="/opt/CAPEv2"
    if [[ ! -d "$CAPE_DIR" ]]; then
        echo "  Cloning CAPEv2..."
        git clone https://github.com/kevoreilly/CAPEv2.git "$CAPE_DIR"

        echo ""
        echo "  ================================================================"
        echo "  CAPEv2 has been cloned to $CAPE_DIR."
        echo "  CAPEv2 requires extensive configuration (KVM/VirtualBox + Windows"
        echo "  VM with agent). Please follow the official documentation:"
        echo "  https://capev2.readthedocs.io/en/latest/installation/"
        echo ""
        echo "  After setup, update the sandbox section in:"
        echo "    $CONFIG_DIR/settings.yaml"
        echo "  ================================================================"
        echo ""
    else
        echo "  CAPEv2 directory already exists at $CAPE_DIR."
    fi

    # Install CAPE Python API requirements for our client
    "$VENV_DIR/bin/pip" install requests -q

elif [[ "$SKIP_SANDBOX" == true ]]; then
    echo "[6/8] Skipping sandbox installation (--no-sandbox)."
else
    echo "[6/8] Sandbox not selected (use --with-cape to install CAPEv2)."
fi

# ---------------------------------------------------------------------------
# Step 7: (Optional) n8n via Docker
# ---------------------------------------------------------------------------
if [[ "$INSTALL_N8N" == true ]]; then
    echo "[7/8] Installing n8n via Docker..."

    # Install Docker if not present
    if ! command -v docker &>/dev/null; then
        echo "  Installing Docker..."
        curl -fsSL https://get.docker.com | sh
        systemctl enable --now docker
    fi

    # Install docker-compose plugin
    apt-get install -y -qq docker-compose-plugin 2>/dev/null || true

    # Create n8n data directory
    N8N_DIR="/opt/n8n"
    mkdir -p "$N8N_DIR/data"

    # Start n8n container
    if docker ps -a --format '{{.Names}}' | grep -q '^n8n$'; then
        echo "  n8n container already exists."
    else
        docker run -d \
            --name n8n \
            --restart=unless-stopped \
            -p 5678:5678 \
            -v "$N8N_DIR/data:/home/node/.n8n" \
            -e N8N_SECURE_COOKIE=false \
            docker.n8n.io/n8nio/n8n:latest

        echo "  n8n is running on http://localhost:5678"
        echo "  Configure a webhook in n8n, then update n8n section in settings.yaml"
    fi
else
    echo "[7/8] n8n not selected (use --with-n8n to install)."
fi

# ---------------------------------------------------------------------------
# Step 8: Systemd service
# ---------------------------------------------------------------------------
echo "[8/8] Installing systemd service..."

cat > /etc/systemd/system/phish-analyzer.service << 'SYSTEMD_EOF'
[Unit]
Description=PhishingAnalyzer - Email Phishing Analysis Service
Documentation=https://github.com/your-org/PhishingAnalyzer
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=phishanalyzer
Group=phishanalyzer
WorkingDirectory=/opt/phish-analyzer

ExecStart=/opt/phish-analyzer/venv/bin/python -m phish_analyzer serve \
    --config /opt/phish-analyzer/config/settings.yaml \
    --weights /opt/phish-analyzer/config/scoring_weights.yaml

Restart=on-failure
RestartSec=10
StartLimitBurst=5
StartLimitIntervalSec=60

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/log/phish-analyzer /var/lib/phish-analyzer
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes

# Environment (secrets should be in this file or systemd credentials)
EnvironmentFile=-/opt/phish-analyzer/config/env

# Limits
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
SYSTEMD_EOF

# Create environment file template for secrets
if [[ ! -f "$CONFIG_DIR/env" ]]; then
    cat > "$CONFIG_DIR/env" << 'ENV_EOF'
# PhishAnalyzer - Environment Variables (secrets)
# This file is loaded by systemd. Set your Azure and CAPE secrets here.
# Permissions should be 0600, owned by root.

AZURE_TENANT_ID=
AZURE_CLIENT_ID=
AZURE_CLIENT_SECRET=
AZURE_MAILBOX_USER=
AZURE_MAILBOX_PASSWORD=
CAPE_API_TOKEN=
ENV_EOF
    chmod 0600 "$CONFIG_DIR/env"
    echo "  Created $CONFIG_DIR/env (set your secrets there)"
fi

# Set ownership
chown -R "$APP_USER:$APP_GROUP" "$INSTALL_DIR" "$LOG_DIR" "$WORK_DIR" "$ARCHIVE_DIR"
chown root:root "$CONFIG_DIR/env"
chmod 0600 "$CONFIG_DIR/env"

# Reload systemd
systemctl daemon-reload
echo "  Service installed: phish-analyzer.service"

# ---------------------------------------------------------------------------
# Setup log rotation
# ---------------------------------------------------------------------------
cat > /etc/logrotate.d/phish-analyzer << 'LOGROTATE_EOF'
/var/log/phish-analyzer/*.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 0640 phishanalyzer phishanalyzer
    postrotate
        systemctl reload phish-analyzer 2>/dev/null || true
    endscript
}
LOGROTATE_EOF

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "=============================================="
echo "  Deployment complete!"
echo "=============================================="
echo ""
echo "  Next steps:"
echo ""
echo "  1. Configure Azure AD app credentials:"
echo "     sudo nano $CONFIG_DIR/env"
echo ""
echo "  2. Configure mailbox and settings:"
echo "     sudo nano $CONFIG_DIR/settings.yaml"
echo ""
echo "  3. Adjust scoring weights (optional):"
echo "     sudo nano $CONFIG_DIR/scoring_weights.yaml"
echo ""
echo "  4. Start the service:"
echo "     sudo systemctl enable --now phish-analyzer"
echo ""
echo "  5. Check status:"
echo "     sudo systemctl status phish-analyzer"
echo "     sudo journalctl -u phish-analyzer -f"
echo ""
echo "  Offline analysis (without service):"
echo "     $VENV_DIR/bin/python -m phish_analyzer analyze email.eml --pretty"
echo ""
if [[ "$INSTALL_CAPE" == true ]]; then
echo "  CAPEv2: Complete setup at /opt/CAPEv2, then update sandbox config."
echo ""
fi
if [[ "$INSTALL_N8N" == true ]]; then
echo "  n8n: Access at http://localhost:5678, configure webhook."
echo ""
fi
echo "=============================================="
