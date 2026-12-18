# Blueprint jagamalam sampai v1.0

Status dokumen: rencana awal. Kondisi terkini ada di [STATUS.md](STATUS.md).

## 1. Ringkasan
jagamalam mengumpulkan temuan keamanan, memberi prioritas, lalu memberi tahu manusia lewat chat.
Sasaran pengguna (asumsi): pengelola server sendiri dan tim kecil.

## 2. Masalah, manfaat, dan batas ruang lingkup
| Masalah | Manfaat yang diharapkan |
|---|---|
| CVE terlalu banyak | Prioritas yang jelas |
| Terlambat tahu celah aktif dieksploitasi | Ronda terjadwal dan alert P1 |
| Notifikasi berisik | Anti-duplikat, jam tenang, ringkasan |
| Hasil alat tercecer | Satu format dan satu pintu notifikasi |
| Tidak ada analis SOC | Panduan triage |

Bukan bagian dari jagamalam: SIEM, EDR, antivirus, alat serang, dan tindakan otomatis tanpa persetujuan.

## 3. Arsitektur
    ronda CVE / audit / triage -> format temuan -> prioritas -> saring -> kanal chat
                                                                      -> Vigil (opsional)

## 4. Format temuan
| Field | Wajib | Isi |
|---|---|---|
| id | ya | CVE, GHSA, atau ID aturan |
| severity | ya | critical, high, medium, low |
| title | tidak | Judul singkat |
| target | tidak | Server, repo, atau image |
| kev | tidak | true jika ada di CISA KEV |
| epss | tidak | 0 sampai 1 |
| source | v0.3 | Alat asal |

Prioritas: P1 = KEV; P2 = critical atau EPSS >= 0,5; P3 = high; P4 = lainnya.

## 5. Rencana per versi
| Versi | Pekerjaan | Hasil | Syarat lulus |
|---|---|---|---|
| v0.1 Pondasi (dibangun) | Notifier, 4 adapter, lisensi, README | Kerangka repo | 3 tes lokal lulus; kanal belum dites langsung |
| v0.2 Ronda CVE | Ambil cve-monitor; ambil KEV dan EPSS; penguncian file state; perbarui temuan yang berubah dan hapus entri prioritas lama; jadwal cron | Ronda harian | Scan contoh sampai ke Discord, Telegram, Slack; dua proses bersamaan tidak kirim dobel |
| v0.3 Audit | Ambil skill OWASP; konverter hasil ke format temuan | Audit masuk notifier | Audit aplikasi uji menghasilkan alert tanpa rahasia terbuka |
| v0.4 Blue team | Pastikan izin atau tulis ulang skill; triage dan analisis malware; URLScanner opt-in | Laporan insiden | Tanpa opt-in, tidak ada indikator keluar |
| v0.5 WhatsApp | Template disetujui; uji Cloud API; dokumentasi setup | Kanal WhatsApp | Pesan uji diterima; kegagalan bisa dikirim ulang |
| v0.6 Vigil | Koneksi MCP; Docker Compose; versi Vigil dikunci; alur persetujuan | Case di Vigil | Temuan menjadi case; aksi tertahan sampai disetujui |
| v1.0 Rilis | Installer, CI, SBOM, panduan dua bahasa, panduan upgrade | Rilis bertag | Semua butir di bagian 6 terpenuhi |

## 6. Daftar periksa rilis v1.0
- [ ] Pemasangan dari mesin bersih berhasil dengan satu perintah
- [ ] Tes otomatis lulus di CI (Linux, versi Python yang didukung)
- [ ] Empat kanal diuji ke layanan sungguhan
- [ ] Uji gagal: kanal mati, file state rusak, sumber data tidak terjangkau
- [ ] Sumber gagal diperiksa tidak pernah dilaporkan sebagai "aman"
- [ ] Heartbeat terbukti memicu peringatan saat ronda berhenti
- [ ] Uji prompt injection pada input berisi perintah palsu
- [ ] Tidak ada rahasia di repo maupun log
- [ ] Lisensi dan NOTICE semua kode upstream lengkap, commit asal tercatat
- [ ] README dan panduan tersedia dalam Inggris dan Indonesia
- [ ] SECURITY.md, CHANGELOG, dan tag v1.0.0 tersedia
- [ ] Dicoba minimal satu orang selain pembuat

## 7. Risiko
| Risiko | Penanganan |
|---|---|
| Upstream berubah atau ditinggalkan | Kunci ke commit/rilis, tinjau sebelum memperbarui |
| Lisensi blue-team tidak jelas | Minta LICENSE ke pembuat atau tulis ulang |
| False positive | Fitur abaikan dengan alasan |
| Rahasia bocor ke chat | Sensor, pesan singkat, jangan kirim log mentah |
| Ruang lingkup membengkak | Vigil tetap opsional |

## 8. Ukuran keberhasilan
- Waktu dari data celah tersedia sampai alert terkirim
- Persentase alert yang ditindaklanjuti
- Jumlah ronda gagal yang tidak ketahuan (target: nol)
