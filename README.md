# PhishingAnalyzer

Plateforme d'analyse anti-phishing pour emails au format `.eml`, avec integration Office 365 et sandbox CAPEv2.

## Architecture

```
                   ┌─────────────────────────┐
                   │  Office 365 Mailbox      │
                   │  (bouton Report Phishing)│
                   └────────┬────────────────┘
                            │ email + .eml en PJ
                            ▼
              ┌─────────────────────────────┐
              │  PhishAnalyzer Service       │
              │  (listener.py / Graph API)   │
              └────────┬────────────────────┘
                       │
          ┌────────────┼────────────────┐
          ▼            ▼                ▼
    ┌──────────┐ ┌──────────┐   ┌────────────┐
    │ parser.py│ │features.py│   │ sandbox.py │
    │ (EML)    │ │ (scoring) │   │ (CAPEv2)   │
    └────┬─────┘ └────┬─────┘   └─────┬──────┘
         └────────────┼───────────────┘
                      ▼
              ┌──────────────┐
              │  scoring.py  │
              │  (0-100 + verdict)
              └──────┬───────┘
                     ▼
         ┌───────────────────────┐
         │  notifier.py          │
         │  (email rapport +     │
         │   webhook n8n)        │
         └───────────────────────┘
```

## Prerequis

- Ubuntu 24.04 LTS
- Python 3.11+
- Azure AD App Registration (permissions `Mail.Read` + `Mail.Send`)

## Deploiement rapide

```bash
# Sur le serveur Ubuntu 24.04
git clone <repo-url> /opt/phish-analyzer-src
cd /opt/phish-analyzer-src

# Deploiement complet
sudo bash deploy.sh

# Avec CAPEv2 sandbox
sudo bash deploy.sh --with-cape

# Avec n8n pour webhooks
sudo bash deploy.sh --with-n8n

# Sans sandbox
sudo bash deploy.sh --no-sandbox
```

Le script `deploy.sh` :
1. Installe Python 3.11+, pip, venv, dependances systeme
2. Cree un utilisateur service `phishanalyzer`
3. Deploie l'application dans `/opt/phish-analyzer`
4. Cree l'environnement virtuel Python
5. (Optionnel) Clone CAPEv2 / installe n8n via Docker
6. Installe le service systemd + logrotate

## Configuration

### 1. Secrets Azure (obligatoire)

```bash
sudo nano /opt/phish-analyzer/config/env
```

```ini
AZURE_TENANT_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
AZURE_CLIENT_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
AZURE_CLIENT_SECRET=your-client-secret
CAPE_API_TOKEN=your-cape-token
```

### 2. Parametres generaux

```bash
sudo nano /opt/phish-analyzer/config/settings.yaml
```

Parametres principaux :
- `azure.auth_mode` : `client_credentials` (app-only) ou `ropc` (delegue)
- `mailbox.address` : adresse email surveillee
- `mailbox.poll_interval_seconds` : frequence de polling (defaut: 30s)
- `sandbox.enabled` : activer/desactiver CAPEv2
- `notification.notify_addresses` : equipe securite
- `notification.reply_to_reporter` : repondre au signalant

### 3. Poids de scoring (ajustables)

```bash
sudo nano /opt/phish-analyzer/config/scoring_weights.yaml
```

Toutes les valeurs de points sont modifiables :

```yaml
authentication:
  spf_fail: 15        # Augmenter pour durcir
  dkim_fail: 15
  dmarc_fail: 20

thresholds:
  likely_phishing: 60  # Score au-dessus = phishing probable
  suspicious: 30       # Score entre 30-60 = suspect
```

## Utilisation

### Mode service (production)

```bash
# Demarrer le service
sudo systemctl enable --now phish-analyzer

# Verifier le statut
sudo systemctl status phish-analyzer

# Logs en temps reel
sudo journalctl -u phish-analyzer -f

# Fichier de log
tail -f /var/log/phish-analyzer/phish-analyzer.log
```

### Mode analyse offline (fichier unique)

```bash
# Analyse basique
python -m phish_analyzer analyze email.eml

# Sortie formatee
python -m phish_analyzer analyze email.eml --pretty

# Avec poids personnalises
python -m phish_analyzer analyze email.eml --weights config/scoring_weights.yaml

# Sauvegarder en fichier
python -m phish_analyzer analyze email.eml --json-out result.json --pretty

# Retrocompatibilite (sans sous-commande)
python -m phish_analyzer email.eml --pretty
```

### Exit codes

| Code | Signification |
|------|---------------|
| 0 | Succes |
| 2 | Erreur de parsing EML |
| 3 | Fichier introuvable |

## Format JSON de sortie

```json
{
  "phishing_confidence": 78,
  "verdict": "likely_phishing",
  "reasons": [
    {"feature": "dmarc_fail", "points": 20, "reason": "DMARC policy check failed"},
    {"feature": "spf_fail", "points": 15, "reason": "SPF check failed or softfailed"},
    {"feature": "html_form_or_password", "points": 15, "reason": "HTML body contains a form or password/login input field"},
    {"feature": "return_path_mismatch", "points": 10, "reason": "Return-Path domain (evil.com) differs from From domain (bank.com)"}
  ],
  "breakdown": {
    "dmarc_fail": 20,
    "spf_fail": 15,
    "html_form_or_password": 15,
    "return_path_mismatch": 10,
    "phishing_keywords": 10,
    "url_shortener": 8
  },
  "extracted": {
    "from": "security@fake-bank.com",
    "return_path": "<bounce@evil.com>",
    "reply_to": "steal@phish.top",
    "subject": "URGENT: Verify your account",
    "from_domain": "fake-bank.com",
    "domains_in_urls": ["bit.ly", "evil.com"],
    "urls": ["https://bit.ly/abc123"],
    "attachment_types": [],
    "auth_results": ["spf=fail dkim=fail dmarc=fail"],
    "received_hops": 1
  },
  "sandbox_results": [
    {"task_id": 42, "level": "malicious", "score": 8.5, "signatures": ["trojan_generic"]}
  ],
  "report_metadata": {
    "reporter": "user@company.com",
    "reported_subject": "Fwd: URGENT verify",
    "received_at": "2024-01-15T10:30:00Z",
    "analyzed_at": "2024-01-15T10:30:45Z"
  }
}
```

## Configuration Azure AD

### Enregistrement de l'application

1. Azure Portal > Azure Active Directory > App Registrations > New Registration
2. Nom : `PhishAnalyzer`
3. Type de compte : Single tenant
4. API Permissions :
   - **Application** (mode `client_credentials`, recommande pour un daemon) :
     - `Mail.Read` — lire les emails de la boite dediee
     - `Mail.Send` — envoyer les rapports
   - **Deleguee** (mode `ropc`, si application permissions non disponibles) :
     - `Mail.Read`
     - `Mail.Send`
5. Admin consent : accorder le consentement admin
6. Certificates & Secrets : creer un client secret

### Bouton Report Phishing O365

1. Microsoft 365 Admin > Security > Threat Management > Policy > User reported settings
2. Configurer la boite mail de destination (ex: `phishing-reports@company.com`)
3. Les emails signales arrivent avec l'email original en piece jointe `.eml`

## CAPEv2 Sandbox

Quand active (`sandbox.enabled: true`), les pieces jointes de l'email analyse sont soumises a CAPEv2 :

- Seules les extensions configurees dans `sandbox.submit_extensions` sont soumises
- Taille max : `sandbox.max_file_size` (defaut 50 MB)
- Timeout : `sandbox.timeout_seconds` (defaut 300s)
- Le verdict sandbox (malicious/suspicious/clean) ajoute des points au score

## Securite

- **Aucune execution de piece jointe** : seules les metadonnees sont inspectees (sauf soumission sandbox)
- **Sandbox isolee** : CAPEv2 execute les fichiers dans une VM isolee
- **Secrets dans variables d'environnement** : jamais en dur dans le code
- **Hardening systemd** : NoNewPrivileges, ProtectSystem=strict, PrivateTmp
- **Limites** : body cap a 1 MB, max 20 pieces jointes, pas de decompression recursive
- **Rotation des logs** : logrotate configure automatiquement

## Tests

```bash
python -m pytest tests/ -v
```

## Structure du projet

```
PhishingAnalyzer/
├── deploy.sh                        # Script deploiement Ubuntu 24.04
├── config/
│   ├── settings.yaml                # Configuration principale
│   └── scoring_weights.yaml         # Poids de scoring (ajustables)
├── phish_analyzer/
│   ├── __init__.py                  # Metadata package
│   ├── __main__.py                  # CLI (analyze / serve)
│   ├── config.py                    # Chargement config + substitution env vars
│   ├── parser.py                    # Parsing EML (headers, body, PJ)
│   ├── features.py                  # Extraction indicateurs + scoring par feature
│   ├── scoring.py                   # Agregation score + verdict + JSON
│   ├── utils.py                     # Helpers (domaines, URLs, decodage)
│   ├── graph_client.py              # Client Microsoft Graph API (MSAL)
│   ├── sandbox.py                   # Integration CAPEv2 (soumission + polling)
│   ├── listener.py                  # Polling boite mail O365
│   ├── notifier.py                  # Envoi rapport email + webhook n8n
│   └── orchestrator.py              # Boucle principale du service
├── templates/
│   └── report_email.html            # Template HTML rapport d'analyse
├── systemd/
│   └── phish-analyzer.service       # Unite systemd
├── tests/
│   ├── test_scoring.py              # Tests scoring + features + config + sandbox
│   └── test_parser_smoke.py         # Tests parsing EML + end-to-end
├── requirements.txt                 # Dependances Python
└── README.md                        # Ce fichier
```
