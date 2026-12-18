# Guide
## Install
`./install.sh`, then fill in `.env` with at least one channel and run `python3 -m jagamalam test`.
## CVE patrol
Create `~/.cve-monitor/config.json` (see `python3 vendor/cve-monitor/scripts/cvewatch.py example-config`), then:

    python3 -m jagamalam doctor
    python3 -m jagamalam patrol --baseline
    python3 -m jagamalam patrol
## Schedule (crontab -e)

    0 */6 * * * cd /opt/jagamalam && python3 -m jagamalam patrol >> patrol.log 2>&1
    30 7 * * * cd /opt/jagamalam && python3 -m jagamalam digest >> patrol.log 2>&1
Set HEARTBEAT_URL to a dead man's switch that expects a ping every 6 hours.
## Audit
`python3 -m jagamalam audit /path/to/project` (static checks only; files marked non-production are skipped).
## Skills
Copy the folders under `skills/` into your agent's skills folder.
## WhatsApp
In Meta's WhatsApp Cloud API, create a template with one body variable, get it approved, and fill the WHATSAPP_* values.
## Vigil (optional)
Install a Vigil release by following its README, create an API token with permission to write findings, set VIGIL_URL and VIGIL_TOKEN. Response actions are approved inside Vigil.
## Upgrade
Back up `.env`, `.jagamalam-state.json` and `~/.cve-monitor`, run `git pull`, then `./install.sh`.
