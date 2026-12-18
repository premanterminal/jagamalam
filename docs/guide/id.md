# Panduan
## Pasang
`./install.sh`, isi `.env` dengan minimal satu kanal, lalu `python3 -m jagamalam test`.
## Ronda CVE
Buat `~/.cve-monitor/config.json` (contoh: `python3 vendor/cve-monitor/scripts/cvewatch.py example-config`), lalu:

    python3 -m jagamalam doctor
    python3 -m jagamalam patrol --baseline
    python3 -m jagamalam patrol
## Jadwal (crontab -e)

    0 */6 * * * cd /opt/jagamalam && python3 -m jagamalam patrol >> patrol.log 2>&1
    30 7 * * * cd /opt/jagamalam && python3 -m jagamalam digest >> patrol.log 2>&1
Isi HEARTBEAT_URL dengan layanan pemantau yang menunggu ping tiap 6 jam.
## Audit
`python3 -m jagamalam audit /path/proyek` (hanya analisis statis; file non-produksi dilewati).
## Skill
Salin folder di `skills/` ke folder skill agent-mu.
## WhatsApp
Di WhatsApp Cloud API milik Meta, buat template dengan satu variabel body, tunggu disetujui, lalu isi nilai WHATSAPP_*.
## Vigil (opsional)
Pasang rilis Vigil sesuai README-nya, buat token API yang boleh menulis temuan, isi VIGIL_URL dan VIGIL_TOKEN. Aksi respons disetujui di dalam Vigil.
## Upgrade
Cadangkan `.env`, `.jagamalam-state.json`, dan `~/.cve-monitor`, jalankan `git pull`, lalu `./install.sh`.
