# skill-manager

Registry skill lokal dengan sinkronisasi langsung antar perangkat. Satu binary Rust. Registry
privat menyimpan `SKILL.md` dan asetnya, mem-pin SHA-256 setiap berkas, mencatat izin per agen,
dan menyalin berkas ke folder tujuan yang Anda sebut sendiri. Perangkat yang sudah dipasangkan
bertukar registry langsung satu sama lain melalui koneksi terenkripsi; tidak ada akun dan tidak
ada server milik proyek ini.

Setelah satu pemasangan manual, sebuah daemon latar boleh menyimpan kedua perangkat tetap sama:
ia mengawasi registry dan folder skill, memberi tahu anggota lain lewat topik gossip privat, dan
mengambil perubahan tanpa `pull`. Versi ini menulis ulang versi Python sebelumnya. Format
penyimpanan lokal tetap sama, jadi data lama langsung terbaca. Lihat [Batas migrasi](#batas-migrasi).

## Bangun dan pasang

```sh
cd skill-manager-rs
cargo build --release
install -m 0755 target/release/skill-manager ~/.local/bin/skill-manager
```

Butuh Rust 1.91 atau lebih baru. Daemon sinkronisasi otomatis bersifat pilihan; tanpa daemon
semua perintah manual tetap berjalan seperti sebelumnya.

## Alur dasar

### Satu perangkat

```sh
skill-manager init --name laptop        # buat identitas perangkat dan vault
skill-manager add ./my-skill            # validasi, pin, simpan
skill-manager list
skill-manager verify
skill-manager allow claude my-skill
skill-manager sync claude my-skill --to ~/agen/skills
skill-manager revoke claude my-skill
```

Folder skill butuh `SKILL.md` dengan frontmatter `name` dan `description`, plus lisensi
(`license:` di frontmatter, berkas `LICENSE`, atau `--license`).

### Dua perangkat

Di perangkat yang sudah punya vault:

```sh
skill-manager devices add               # menampilkan satu kode, lalu menunggu
```

Di perangkat baru:

```sh
skill-manager join <kode> --name ponsel
```

Kode memuat id perangkat, token acak, dan (pada `--offline`) alamat langsung. Kode hanya berlaku sekali dan kedaluwarsa
setelah 300 detik (`--wait` untuk mengubah). Setelah itu perangkat baru memegang salinan vault
dan satu slot kunci yang dibungkus untuk kuncinya sendiri.

Untuk bertukar skill:

```sh
# di perangkat A: tunggu sesi sinkronisasi
skill-manager devices serve --wait 300

# di perangkat B: tarik dari semua anggota yang alamatnya diketahui
skill-manager pull
skill-manager pull <id-perangkat>@192.168.1.10:50000   # alamat eksplisit
```

`pull` membaca dan mengirim katalog skill, menggabungkannya, lalu menulis yang menang. Dua
perangkat menghitung gabungan yang sama dari dua katalog yang sama, jadi urutan kedatangan data
tidak mengubah hasil.

### Sinkronisasi otomatis (satu kali pasang, lalu diam)

```sh
# di tiap perangkat, di terminal sendiri
skill-manager daemon run                 # foreground; berhenti dengan Ctrl-C
skill-manager daemon run --interval 30   # putaran cadangan tiap 30 detik
skill-manager daemon status              # pid, heartbeat, epoch, jumlah anggota
```

Setelah itu tidak ada `pull` lagi. Daemon:

- mengawasi `registry.json`, `agents.json`, dan berkas di `skills/` setiap 200 ms;
- mengirim pemberitahuan bertanda tangan di topik gossip yang diturunkan dari kunci epoch, jadi
  hanya anggota yang dapat menghitung topiknya;
- menyegarkan `daemon.json` sebagai detak jantung dan menandai `pending.json` selama perubahan
  belum sampai ke semua anggota;
- mencoba ulang anggota yang gagal dengan jeda yang tumbuh (2 detik sampai 5 menit), dan
  mengejar semua perubahan sekaligus saat perangkat hidup kembali;
- menerima sesi yang dibuka anggota lain, jadi cukup satu sisi yang hidup.

Yang **tidak** dilakukan daemon: menyetujui apa pun untuk agen. Perubahan yang masuk ditulis dan
diverifikasi, tetapi izin lokal dicabut dan salinan terkelola yang masih cocok dengan versi lama
dihapus. Jalankan `allow` dan `sync` lagi setelah Anda meninjau isinya. Isi yang tidak cocok
dengan pin dibuang, bukan ditulis.

Hanya berkas yang berbeda yang dikirim: penerima meminta isi yang digest atau hash berkasnya
belum sama, dan pengirim melewati berkas yang sudah identik.

#### Hidup otomatis saat boot

Contoh unit systemd ada di `deploy/skill-manager-daemon.service`, dan **tidak** dipasang oleh
proyek ini. Untuk memakainya sendiri:

```sh
mkdir -p ~/.config/systemd/user
cp deploy/skill-manager-daemon.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now skill-manager-daemon.service
journalctl --user -u skill-manager-daemon -f      # lihat kerja daemon
```

Tanpa systemd, satu baris `cron`/`@reboot` yang menjalankan `skill-manager daemon run` juga
cukup. `daemon run --once` melakukan satu putaran lalu keluar, cocok untuk timer.

Perintah lokal dan daemon memakai satu kunci keadaan (`.state.lock`), jadi `add`, `update`,
`allow`, `sync`, `revoke`, `init`, dan setiap tulisan vault tidak dapat berjalan setengah jadi
bersamaan dengan sesi sinkronisasi.

### Mencabut perangkat

```sh
skill-manager devices list
skill-manager devices remove <id-atau-nama>
```

Perangkat itu keluar dari daftar anggota, dan kunci vault diputar ke epoch baru. Semua data yang
disegel setelah pencabutan tidak dapat dibuka lagi oleh perangkat tersebut. Data yang sudah
disalin sebelum pencabutan tetap ada di perangkat itu; lihat [Batas dan celah](#batas-dan-celah).

## Perintah

| Perintah | Arti |
|---|---|
| `add <folder> [--license] [--source]` | Validasi folder skill dan simpan |
| `update <folder> [--name] [--license]` | Ganti versi; izin lama dicabut |
| `list` | Isi registry dan agen yang diizinkan |
| `verify [nama]` | Hitung ulang semua pin |
| `allow <agen> <nama>` | Izinkan skill untuk satu agen |
| `sync <agen> <nama> --to <folder>` | Salin satu skill yang diizinkan |
| `revoke [agen] <nama>` | Cabut izin, hapus salinan terkelola yang masih utuh |
| `secret …` | Selalu ditolak dengan kode 4 |
| `init [--name]` | Buat identitas perangkat dan vault |
| `join <kode> [--name] [--offline]` | Masuk ke vault perangkat lain |
| `devices list` | Anggota vault, perangkat yang dicabut, dan epoch |
| `devices add [--wait] [--name] [--offline]` | Kode pemasangan sekali pakai, lalu menunggu |
| `devices remove <id\|nama>` | Cabut perangkat dan putar kunci vault |
| `devices serve [--wait] [--offline]` | Layani sesi sinkronisasi anggota |
| `pull [peer] [--offline]` | Tarik dan kirim katalog dengan satu atau semua anggota |
| `daemon run [--offline] [--interval] [--once] [--max-runtime]` | Jalankan sinkronisasi latar di foreground |
| `daemon status` | Apakah daemon hidup di sini, dan apa yang terakhir dilakukannya |

Kode keluar tetap: `0` berhasil, `1` salah pakai atau data tidak valid, `2` ditolak karena tidak
aman, `4` ditolak karena kebijakan (lisensi hilang, nilai rahasia, permintaan rahasia). Setiap
aksi dan penolakan menulis satu baris ke `log.jsonl`; tidak ada nilai rahasia di sana.

## Penyimpanan

```
~/.local/share/skill-manager/          # --root atau SKILL_MANAGER_ROOT untuk mengganti
  registry.json     # digest, hash per berkas, sumber, lisensi, waktu
  agents.json       # izin per agen + daftar folder salinan terkelola
  skills/<nama>/    # salinan isi skill
  log.jsonl         # jejak aksi
  .state.lock/      # kunci keadaan selama satu perintah menulis
  daemon.json       # pid, detak jantung, epoch, jumlah anggota
  pending.json      # ada perubahan yang belum sampai ke semua anggota
  p2p/
    device.seed     # 32 byte, 0600; identitas perangkat
    device.json     # nama perangkat, id, port loopback
    vault.json      # id vault, epoch, anggota, slot kunci, tanda tangan
```

Folder tujuan berisi `<nama>/.skill-manager.json` selama salinan itu dikelola. Jangan ubah berkas
di dalam salinan terkelola: `verify`, `sync`, dan `revoke` menolak menghapusnya dan melaporkannya
sebagai "kept modified copy".

## Batas migrasi

- Versi Rust membaca `registry.json`, `agents.json`, `skills/`, dan `log.jsonl` apa adanya. Tidak
  ada langkah konversi. `init` hanya menambah folder `p2p/`.
- Versi Python lama tetap ada di `../skill-manager` untuk rollback. Ia tidak membaca `p2p/`, jadi
  registry lokal tetap jalan. Perintah lokal (`add`, `list`, `verify`, `allow`, `sync`, `revoke`)
  berperilaku sama; sinkronisasi antar perangkat hanya ada di versi Rust.
- Jangan jalankan kedua versi pada root yang sama dalam waktu bersamaan: tidak ada berkas kunci.
  Hentikan satu sebelum memakai yang lain.
- Setelah rollback ke versi lama, skill yang masuk lewat `pull` tetap ada dan terverifikasi,
  karena format registry tidak berubah.
- Identitas perangkat, anggota vault, dan kunci epoch adalah hal baru. Vault tidak bisa
  dipindahkan dari versi lama; satu perangkat menjalankan `init`, perangkat lain `join`.
- `--root`/`SKILL_MANAGER_ROOT` berlaku untuk semua perintah, termasuk perintah perangkat.

## Keamanan

Ringkas; rincian dan daftar celah ada di [docs/keamanan.md](docs/keamanan.md).

- Identitas perangkat berasal dari satu seed 32 byte dengan dua kunci turunan terpisah: kunci
  Ed25519 untuk transport, kunci X25519 untuk menerima kunci vault.
- Setiap perangkat anggota memegang kunci epoch yang dibungkus untuk kuncinya sendiri
  (X25519 + XChaCha20-Poly1305). Pencabutan memutar kunci epoch.
- Katalog yang dikirim disegel di bawah kunci epoch dengan data tambahan id vault; perangkat
  bukan anggota tidak bisa membukanya, dan koneksi iroh sendiri sudah terenkripsi TLS.
- Dokumen vault ditandatangani. Perangkat hanya menerima vault yang ditandatangani oleh
  perangkat yang sudah dipercayainya, sehingga perangkat asing tidak dapat menulis dirinya masuk.
- Setiap koneksi diperiksa terhadap daftar anggota sebelum satu byte data dibaca; perangkat yang
  tidak berizin menerima penolakan dan tidak ada data.
- Isi skill diperiksa terhadap pin SHA-256 sebelum ditulis. Isi yang tidak cocok dibuang dan
  dilaporkan, bukan ditulis.
- Nama skill, jalur relatif, symlink, berkas bukan-regular, dan target di luar `--to` ditolak.
- Nilai rahasia tidak pernah disimpan, ditampilkan, atau diteruskan. Blok kunci privat dan
  kredensial literal di Markdown ditolak saat `add`/`update`.
- Pin bukan tanda tangan dan bukan persetujuan. Pin hanya menjawab "berkas ini sama seperti yang
  ditinjau". Isi instruksi tetap perlu ditinjau manusia.

## Uji

```sh
cargo test                 # unit dan integrasi
cargo fmt --check
cargo check --all-targets
cargo clippy --all-targets # tanpa peringatan
```

- `tests/cli.rs` — 19 tes regresi untuk perintah lokal: siklus `add`/`list`/`verify`, nama dan
  deskripsi, lisensi wajib, symlink, tamper, izin per agen, `sync` yang tidak menimpa berkas
  pengguna, `revoke` yang hanya menghapus salinan terkelola, `update` yang mencabut izin, dan
  penolakan nilai rahasia.
- `tests/p2p.rs` — 8 tes dengan dua peer terisolasi di loopback, tanpa relay dan tanpa layanan
  penemuan alamat: pemasangan, transfer skill dua arah, penolakan peer tidak berizin, penolakan
  setelah pencabutan, penolakan isi yang tidak cocok dengan pin, serta uji kriptografi.
- `tests/daemon.rs` — 6 tes ujung-ke-ujung dengan dua daemon sungguhan di loopback, root
  sementara, tanpa relay dan tanpa penemuan publik: perubahan sampai tanpa `pull`, anggota yang
  sempat mati mengejar ketinggalan saat hidup lagi, dua perubahan bersamaan menyimpan kedua versi,
  perubahan yang masuk mencabut izin agen lokal, perangkat yang dicabut tidak menerima apa pun
  meski daemonnya hidup, dan satu berkas berubah hanya mengirim berkas itu.

Tes berjalan dengan folder sementara sendiri dan tidak menyentuh registry nyata.

## Batas dan celah

- Daemon hanya berjalan saat Anda menjalankannya sendiri (foreground, systemd, atau cron). Proyek
  ini tidak memasang unit systemd dan tidak menyalakannya di mesin mana pun.
- Pemberitahuan gossip hanya mempercepat; jaring pengamannya putaran `--interval` dan percobaan
  ulang. Perangkat yang lama mati tetap butuh waktu sampai putaran berikutnya.
- Tanpa `--offline`, perangkat memakai relay publik dan penemuan alamat publik agar dapat dial
  lewat id saja. Itu membuat id perangkat dapat dicari publik. `--offline` hanya memakai loopback
  dan alamat langsung, dan daemon lalu hanya menghubungi alamat yang tersimpan di vault.
- Alamat anggota tersimpan saat pemasangan dan sesi terakhir. Alamat itu bisa kedaluwarsa
  (IP berubah, NAT); perangkat lain dapat menemukannya lagi lewat relay, atau Anda memberi
  `id@host:port` pada `pull`.
- Penggabungan memilih versi penerus lebih dulu: entri baru yang `prev`-nya adalah digest versi
  yang dipegang perangkat ini menang tanpa konflik. Bila kedua perangkat mengubah skill yang sama
  dari versi dasar yang sama, keduanya menyimpan kedua versi; yang kalah disimpan sebagai
  `<nama>-conflict-<8 digit digest>` dengan `conflict_of`. Pilihannya deterministik, jadi kedua
  perangkat berakhir dengan isi yang sama dan tidak ada versi yang hilang.
- Daemon menulis `daemon.json` setiap putaran; bila prosesnya mati tanpa membersihkan berkas itu,
  `daemon status` melihat pid-nya sudah tidak ada dan melaporkan `running: false`.
- Satu daemon per root. Dua proses yang memakai root sama akan berebut port loopback yang sama;
  proses kedua gagal mengikat dan keluar dengan pesan yang jelas.
- Data lokal (berkas skill dan metadata) tidak dienkripsi di disk; perlindungannya adalah izin
  berkas `0600`/`0700`. Yang dienkripsi adalah data yang berjalan antar perangkat.
- Pencabutan tidak menghapus data yang sudah diterima perangkat itu sebelumnya, dan tidak
  menghentikan salinan yang sudah ada di folder tujuan agen.
- Tidak ada UI, aplikasi seluler, atau ekstensi peramban.
