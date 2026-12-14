# Keamanan

Dokumen ini menjelaskan apa yang benar-benar dijamin, apa yang tidak, dan di mana batasnya.
Kalimat singkat: alat ini melindungi registry skill lokal dan data yang berjalan antar perangkat
Anda sendiri. Ia bukan sistem manajemen rahasia, dan ia tidak melindungi data yang sudah disalin
keluar.

## Identitas perangkat

Satu seed acak 32 byte per perangkat, disimpan di `p2p/device.seed` dengan izin `0600`. Dari seed
itu diturunkan dua kunci dengan konteks berbeda:

- kunci Ed25519 — identitas transport (id perangkat) dan penanda tangan dokumen vault;
- kunci X25519 — menerima kunci vault yang dibungkus.

Kunci berbeda untuk tugas berbeda, jadi kunci penanda tangan tidak pernah dipakai sebagai kunci
jaringan. Identitas ini persisten: semua perintah memakai seed yang sama, dan id perangkat tidak
berubah antar proses.

Yang tidak dilindungi: seed tidak dienkripsi dengan passphrase. Siapa pun yang bisa membaca berkas
itu (root, atau salinan cadangan Anda) memegang identitas perangkat itu. Perangkat yang hilang
harus dicabut dari vault lain; sampai itu terjadi, perangkat tersebut masih diterima.

## Vault, epoch, dan kunci

Vault berisi: id vault, epoch, daftar anggota (id, kunci X25519, nama, alamat terakhir), daftar
perangkat yang dicabut, dan slot kunci.

Kunci epoch adalah 32 byte acak. Setiap anggota menerima satu slot: kunci itu dibungkus untuk
kunci X25519 anggota tersebut memakai ECDH X25519 ephemeral, kunci turunan BLAKE3 yang mengikat
kunci ephemeral, kunci penerima, dan data tambahan `id-vault:epoch`, lalu XChaCha20-Poly1305
dengan nonce acak. Slot untuk anggota lain tidak berguna bagi Anda.

Pencabutan menghapus anggota, mencatatnya sebagai dicabut, menaikkan epoch, membuat kunci epoch
baru, dan membungkus ulang untuk anggota yang tersisa. Data yang disegel setelah itu tidak dapat
dibuka perangkat yang dicabut. Tidak ada forward secrecy: perangkat yang pernah memegang kunci
epoch lama tetap bisa membuka data lama yang sudah dimilikinya.

## Dokumen vault ditandatangani

`vault.json` ditandatangani perangkat yang menulisnya. Saat menerima dokumen vault dari peer,
perangkat hanya menerimanya bila:

1. tanda tangannya sah,
2. penanda tangannya adalah anggota yang sudah dikenal pada vault lokal,
3. penanda tangan itu tidak tercatat dicabut.

Bila tidak, vault lokal dipertahankan dan peer diperiksa terhadap daftar anggota lokal. Akibatnya
perangkat asing tidak bisa menulis dirinya masuk hanya dengan menyalin dokumen vault dan membuat
slot palsu. Ini penting karena dokumen vault bukan rahasia: slot yang dibungkus memang bisa
dibaca siapa saja, tetapi tidak berguna tanpa kunci anggota.

Setiap penulisan vault menandatangani ulang. Berkas vault yang diedit di luar alat ini ditolak
saat dimuat.

## Sinkronisasi

Alur satu sesi:

1. Pendial mengirim dokumen vault-nya, lalu kedua pihak mengadopsi vault yang lebih baru bila
   ditandatangani anggota yang dipercaya.
2. Kedua pihak memeriksa bahwa peer adalah anggota (dan bukan perangkat yang dicabut). Perangkat
   yang tidak berizin menerima pesan penolakan dan tidak ada data yang dikirim.
3. Masing-masing mengirim katalognya, disegel di bawah kunci epoch dengan data tambahan id vault.
   Hanya daftar berkas dan pin yang dikirim lebih dulu; isi berkas menyusul, juga disegel, dan
   hanya untuk berkas yang hash-nya belum sama di sisi penerima.
4. Sebelum menulis, penerima membaca ulang vault dan state-nya di disk. Pencabutan yang terjadi
   di tengah sesi karena itu berlaku, dan suntingan lokal yang terjadi selama sesi tidak tertimpa.
5. Keduanya menghitung gabungan yang sama, menulis hasilnya, lalu menutup sesi.

Bingkai dibatasi 96 MiB. Koneksi memakai QUIC/TLS iroh, jadi isi percakapan sudah terenkripsi;
penyegelan katalog adalah lapisan kedua yang membuat peer bukan-anggota tidak bisa membaca isi
walaupun ia bisa menyadap koneksi.

## Daemon latar

`daemon run` memakai jalur yang sama dengan perintah manual: sesi sinkronisasi, pemeriksaan
anggota, penyegelan katalog, dan pemeriksaan pin. Yang ditambahkan hanya pemicu dan pengulangan.

- **Topik gossip privat.** Topik diturunkan dari kunci epoch dengan `blake3::derive_key`
  (konteks `skill-manager gossip topic v1`). Perangkat bukan anggota tidak bisa menghitungnya, dan
  pencabutan memutar kunci sehingga topik lama ditinggalkan.
- **Pemberitahuan ditandatangani.** Setiap pesan gossip memuat id pengirim, digest registry, dan
  tanda tangan Ed25519. Penerima memeriksa tanda tangan terhadap **vault yang dibaca saat itu**,
  lalu menolak pengirim yang bukan anggota atau sudah dicabut. Pemberitahuan hanya mempercepat
  putaran; isi tetap lewat sesi yang diperiksa.
- **Tidak ada persetujuan otomatis.** Perubahan yang masuk ditulis dan diverifikasi, tetapi izin
  agen untuk skill itu dicabut dan salinan terkelola yang masih cocok dengan versi lama dihapus.
  Agen tidak pernah menerima isi yang belum Anda izinkan di perangkat ini.
- **Pencabutan saat koneksi hidup.** Daemon membaca vault setiap putaran; perangkat yang muncul di
  daftar dicabut langsung kehilangan sesi yang sedang berjalan, dan tidak ada data baru yang
  ditulis setelah pemeriksaan terakhir.
- **Satu kunci keadaan.** Perintah lokal dan tulisan vault memakai `.state.lock`. Dua proses tidak
  dapat menulis state yang sama setengah jadi.
- **Batas sumber daya.** Satu endpoint, satu watcher, satu sesi per anggota pada satu waktu, dan
  jeda percobaan ulang yang tumbuh sampai 5 menit. Tidak ada unggahan otomatis ke mana pun selain
  anggota vault.

Yang tidak dicegah daemon: perangkat yang dicabut tetap memegang data yang sudah diterimanya, dan
salinan yang sudah ada di folder agen tidak dihapus karena pencabutan.

## Integritas isi

Setiap skill di registry memuat SHA-256 per berkas dan satu digest gabungan. Sebelum isi dari peer
ditulis:

- setiap jalur relatif diperiksa (tidak absolut, tanpa `..`, tanpa garis miring terbalik),
- setiap byte di-hash ulang dan dibandingkan dengan pin,
- digest gabungan dihitung ulang,
- penulisan memakai folder sementara, diperiksa sekali lagi, lalu di-`rename`.

Isi yang tidak cocok dibuang dan dilaporkan sebagai peringatan; tidak ada yang ditulis. Katalog
yang dikirim juga hanya berisi skill yang lolos `verify` di sisi pengirim.

## Keselamatan berkas lokal

- Nama skill: `a-z`, `0-9`, `-`, maksimum 64, tanpa `-` di awal/akhir atau ganda.
- Symlink, berkas bukan-regular, dan folder kosong ditolak saat `add`.
- `sync` menolak folder tujuan yang symlink, menolak menimpa folder yang bukan salinan terkelola
  yang belum diubah, dan menolak target di luar `--to`.
- `revoke` dan `update` hanya menghapus salinan yang hash-nya masih sama dengan pin; salinan yang
  diubah pengguna dilaporkan dan dibiarkan.
- Berkas state ditulis lewat berkas sementara lalu `rename`. Folder state `0700`, berkas kunci di
  `p2p/` `0600`; `registry.json`, `agents.json`, dan `log.jsonl` mengandalkan izin folder itu.

## Rahasia

Alat ini tidak menyimpan, menampilkan, atau meneruskan nilai rahasia. `secret` selalu ditolak
dengan kode 4. Blok kunci privat di berkas apa pun ditolak, dan kredensial literal di Markdown
(`api_key=…`, `token: "…"`) ditolak saat `add`/`update`. Tulis nama variabel lingkungan atau
referensi ke penyimpan rahasia, lalu isi nilainya di tempat lain.

Pemindai hanya memeriksa teks saat `add`/`update`. Ia tidak bisa melihat nilai yang dirakit saat
skrip berjalan.

## Apa yang ditahan dan apa yang tidak

Ditahan:

- Penyadap pasif: TLS pada transport, ditambah katalog yang disegel kunci epoch.
- Perangkat bukan anggota yang mencoba sinkronisasi: ditolak sebelum data dikirim.
- Perangkat yang dicabut: tidak bisa lagi menerima data baru, juga tidak saat sesi sedang
  berjalan dan tidak lewat pemberitahuan gossip.
- Perangkat asing yang mengaku anggota dengan menyalin dokumen vault: ditolak, karena tanda tangan
  dan daftar anggota lokal.
- Isi skill yang diubah di jalan: ditolak, karena pin SHA-256.
- Symlink dan jalur yang keluar dari folder tujuan: ditolak.

Tidak ditahan:

- Penyerang yang memegang seed perangkat atau akses baca ke folder state Anda.
- Data yang sudah disalin: perangkat yang dicabut tetap punya skill lama, dan salinan di folder
  tujuan agen tetap ada sampai Anda menghapusnya.
- Rollback state lokal: bila penyerang bisa menulis ke folder state, ia bisa memakai vault lama
  yang sah. Tidak ada penghitung rollback berbasis perangkat keras.
- Kode skill: alat ini menyalin teks dan aset. Ia tidak menjalankan, memasang, atau memasang
  sandbox apa pun, dan tidak memeriksa apakah instruksi di dalam skill aman. Itu tugas tinjauan
  manusia.
- Metadata di disk: nama skill, deskripsi, dan isi skill tersimpan tanpa enkripsi lokal.

## Batas yang diketahui

- Tanpa `--offline`, id perangkat dipublikasikan ke layanan penemuan alamat publik agar peer bisa
  dial lewat id saja. Ini dapat dimatikan dengan `--offline`, tetapi saat itu peer harus punya
  alamat langsung.
- Token pemasangan adalah 16 byte acak di dalam kode. Kode hanya berlaku sekali dan kedaluwarsa,
  tetapi siapa pun yang membacanya dalam jendela itu bisa mencoba memasangkan perangkatnya sendiri.
  Periksa id perangkat yang tercetak setelah pemasangan.
- Tidak ada pencabutan berbasis waktu atau daftar pencabutan bersama ke peer lain: perangkat lain
  mengetahui pencabutan saat sinkronisasi berikutnya.
- Tidak ada pembatasan laju atau kuota per peer selain batas ukuran bingkai.
- Penggabungan mendahulukan penerus: entri yang `prev`-nya adalah digest versi lokal menang tanpa
  konflik. Bila dua perangkat mengubah skill yang sama dari dasar yang sama, keduanya menyimpan
  kedua versi dan yang kalah menjadi `<nama>-conflict-<8 digit digest>`. Pilihannya deterministik
  dan tidak ada versi yang hilang, tetapi ini tetap bukan penggabungan tiga arah: Anda yang
  memilih versi mana yang diteruskan.
- Pemberitahuan gossip bukan pengiriman data. Perangkat yang tidak bisa dihubungi tetap menunggu
  putaran berikutnya; tidak ada antrean yang disimpan di pihak ketiga.
