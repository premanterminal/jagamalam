# jagamalam

English | [Bahasa Indonesia](README.id.md)

A night watch for your servers and code: CVE monitoring, security audits, SOC triage and chat alerts.

**Status: 1.0.0 release candidate.** Tested locally only: chat channels and Vigil have not been tried against live services. See [status](docs/STATUS.md).

## Features
- Alerts to Discord, Slack, Telegram and WhatsApp
- Priority: P1 actively exploited, P2 critical or EPSS 0.5+, P3 high, P4 the rest
- Quiet hours: only P1 gets through; the rest waits
- Dedup, retry for failed channels, secret redaction (best effort), heartbeat

## Quick start
Needs Python 3.8+, no extra packages.

```
./install.sh
python3 -m jagamalam test
python3 -m jagamalam patrol
python3 -m jagamalam audit /path/to/project
python3 -m jagamalam digest
```

[Guide](docs/guide/en.md)

## License
Apache-2.0. See [LICENSE](LICENSE) and [upstream sources](docs/UPSTREAM.md).
