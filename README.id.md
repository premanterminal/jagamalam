# jagamalam

[English](README.md) | Bahasa Indonesia

Ronda malam untuk server dan kodemu: pemantauan CVE, audit keamanan, triage SOC, dan notifikasi chat.

**Status: kandidat rilis 1.0.0.** Baru dites secara lokal: kanal chat dan Vigil belum dicoba ke layanan sungguhan. Lihat [status](docs/STATUS.md).

## Fitur
- Notifikasi ke Discord, Slack, Telegram, dan WhatsApp
- Prioritas: P1 sedang dieksploitasi, P2 critical atau EPSS 0,5 ke atas, P3 high, P4 sisanya
- Jam tenang: hanya P1 yang langsung dikirim, sisanya menunggu
- Anti-duplikat, kirim ulang untuk kanal yang gagal, sensor data rahasia (tidak dijamin menangkap semua), heartbeat

## Mulai cepat
Butuh Python 3.8+, tanpa paket tambahan.

```
./install.sh
python3 -m jagamalam test
python3 -m jagamalam patrol
python3 -m jagamalam audit /path/to/project
python3 -m jagamalam digest
```

[Panduan](docs/guide/id.md)

## Lisensi
Apache-2.0. Lihat [LICENSE](LICENSE) dan [sumber upstream](docs/UPSTREAM.md).
