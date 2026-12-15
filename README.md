# SP-Scanner

SP-Scanner for Android は、USB でつないだ Android のスマートフォンを、ネットに出す前に調べるツールです。M5Stack CardputerZero では画面のアプリとして、Raspberry Pi Zero など画面のない機械ではコマンドとして使います。

安い Android の端末には、出荷の時点でマルウェアが入っているものがあります。SP-Scanner は、root を取らずに adb で端末のアプリと Android 本体のファイルを読み、ClamAV の Android 向けの定義で調べます。あわせて、ビルドの署名、特別な権限を持つアプリ、見慣れない名前のシステムのアプリを一覧にします。

Android is a trademark of Google LLC.

![一覧](screenshots/1-menu.png) ![スキャン中](screenshots/3-scanning.png) ![結果](screenshots/4-result.png)

## 調べること

| 調べ方 | 中身 |
|---|---|
| クイック | ビルドの情報(試験用の鍵での署名、セキュリティパッチの日付など)、特別な権限(ユーザー補助、通知の読み取り、端末の管理、ほかのアプリを入れる許可)、Play ストア以外から入ったアプリ、メーカーとも Google とも関係のない名前のシステムのアプリ。ファイルは調べない |
| ユーザー領域のみ | クイックの内容と、利用者が入れたアプリの APK |
| アプリ検査 | 選んだアプリの APK と、版、入れた元、注意の要る権限 |
| デフォルト | クイックの内容と、利用者のアプリ、見慣れない名前のシステムのアプリ、アプリの起動に使う Android 本体の主要なファイル(`/system/lib`・`lib64` の `libandroid_runtime.so` `libart.so` `libc.so` `libbinder.so` など数個、`app_process` `init` `linker` などの実行ファイル、`init.rc`) |
| ディープ | システムの領域のすべての APK と `/system/framework`、`/system` `/system_ext` `/vendor` `/product` `/odm` の `lib*` の `.so`(2 階層まで)、`bin` の実行ファイル(別名のリンクを除く)、`etc/init` の `*.rc` |

定義に当たらなくても、端末が安全とは限りません。定義に載っていないマルウェアは見つけられません。root でない adb では、読めないファイルがあります。読めなかったライブラリ・実行ファイルと、読めなかったアプリ(APK)は、種類を分けて結果に出します。これらは調べていないので、「当たりなし」を安全と読まないでください。

## microSD に書かない作り

- 端末には何も書きません(読み取りだけ)。ファイルは `adb exec-out cat` で、本体のメモリの上の `/tmp` に少しずつ取り出し(microSD には書きません)、バッチ(最大 128 MB。最初は 16 MB)ごとに `clamscan` を 1 回だけ動かして調べます。ファイルごとに ClamAV を起動して定義を読み直すことはありません。取り出したファイルは、終わっても、失敗しても、Ctrl-C で止めても消します(強制終了で残ったものは、次の実行のはじめに消します)。置き場所は環境変数 `SP_SCANNER_TMP` で変えられます。
- 一時の置き場所の `/tmp` が、メモリの上(tmpfs か ramfs)でないとき(ディスクや microSD の上のとき)は、ファイルを取り出さず、ファイル全体のハッシュだけで照らします(結果に理由を出します)。`SP_SCANNER_TMP` で置き場所を指定したときだけ、その場所を使います。検査中に microSD へ書くのは、利用者が `build-db` を実行したときの定義のファイル(約 5 MB)と、`freshclam` が更新する ClamAV の定義だけです。
- 32 MB を超えるファイルも、バイト列の定義で調べます。ただし、取り出したファイルと ClamAV 自身(定義の読み込み)とほかのアプリの余り(40 MB)が、いまの空きメモリと `/tmp` の空きに収まるときだけです。収まらない大きなファイル、取り出せなかったファイル、ClamAV が失敗したファイルは、ファイル全体のハッシュの定義(MD5 と SHA256)だけで照らし、その数と容量を結果に出します。ハッシュは端末の `md5sum` `sha256sum` で計算します。端末に `sha256sum` がなければ、ファイルを流してこの本体で SHA256 を計算します。SHA1 の定義は使いません。
- ClamAV の定義を全部読むと(約 350 万件)、CardputerZero のメモリ(352 MB)に入りません。ClamAV の定義のファイルから、名前で絞った定義だけを抜き出して使います。抜き出すときも、定義のファイルを展開せずにそのまま読みます。
  - `Andr.` `Android.` で始まる定義(約 1 万 4000 件。ClamAV が約 25 MB)。APK を含め、すべてのファイルに使います。
  - `Unix.` `Linux.` `Multios.` で始まる ELF 向けの定義(約 3 万 9000 件)。ライブラリ(`.so`)と `bin` の実行ファイルだけに使います。APK には使わないので、APK の誤検知は増えません。足すと ClamAV は約 59 MB、読み込みは約 0.4 秒です(ClamAV 1.5.5 で測定)。
  - メモリが足りないときは、ELF 向けを使わず、Android 向けだけで調べ、結果に「ELF 向けの定義を使わなかったファイルの数」を出します。
- 実機(CardputerZero、Android 16 の端末、802 ファイル 13.4 GB)のデフォルトの測定です。以前の方式(ファイルごとに ClamAV を起動、32 MB 超はハッシュだけ)は 1334 秒で、132 ファイル(11,609 MB)がハッシュだけの照合でした。いまの方式は 744 秒で、ハッシュだけの照合は 98 ファイル(96 ファイル 10,121 MB は置き場所に入らず、2 ファイルは取り出せないか ClamAV が失敗)です。ClamAV のメモリは最大 111 MB、本体の空きメモリは最も減って 37 MB、`/tmp` は最大 51 MB でした。どちらも当たりなしです。
- 限界:本体のメモリ(352 MB)では、約 50 MB を超えるファイルはバイト列の定義で調べられません(大きなファイルの検査は、メモリの大きい環境ほど広がります)。当たりなしは、安全の証明ではありません。

## つなぎ方(CardputerZero)

1. Android の「設定」→「デバイス情報」→「ビルド番号」を 7 回たたき、開発者向けオプションを出します。
2. 開発者向けオプションで「USB デバッグ」をオンにします。
3. CardputerZero の左側の USB Switch を Host 側(右/下)にします。
4. Android を、データを通す USB ケーブルで、本体の左側の USB-A につなぎます。右側の USB-C(充電にも使う口)ではつながりません。
5. Android に「USB デバッグを許可しますか」と出たら、許可します。
6. 画面の上の帯に機種名が緑で出たら、準備ができています。
7. 調べ終わるまで、Android は機内モードにしておくと安全です(調べるのに通信は要りません)。

## 入れ方

```sh
sudo apt install ./sp-scanner_0.2.2_arm64.deb
sudo freshclam                 # ClamAV の定義を取ってくる(画面の「定義」からもできます)
sp-scanner build-db            # Android 向けの定義を作る(画面の「定義」からもできます)
```

`adb`、`clamav`、`fonts-noto-cjk` はパッケージの依存として入ります。ClamAV の定義の自動の更新(`clamav-freshclam` のサービス)は、定義を確かめるときに全部をメモリに読むため、メモリの少ない本体では止めておくことをおすすめします。

## 追加の定義(同梱しません)

自分で用意した定義を足せます。何も同梱しておらず、置かなければ使いません。

- 置く場所は、環境変数 `SP_SCANNER_EXTRA_DB`、または設定ファイル(`~/.config/sp-scanner/sp-scanner.conf`、`/etc/sp-scanner.conf`)の `extra_db=/path/to/dir` で指定します。
- 形式は ClamAV の `.hdb` `.hsb` `.ldb` `.ndb` と、YARA の `.yar` `.yara`(ClamAV が読める範囲)です。
- `sp-scanner build-db` が検査して、読み込めた件数を出します。画面の「定義」にも件数が出ます。壊れた行やファイルだけを理由つきで無視して、全体は止めません。空のファイルは使いません(ClamAV は空の定義ファイルで読み込み全体が失敗するため)。
- 追加の定義は、APK にもネイティブのファイルにも使います。誤検知は、置いた定義の質で決まります。

## コマンド(画面のない機械)

```sh
sp-scanner status                                   # Android の状態
sp-scanner scan                                     # デフォルトで調べる
sp-scanner scan --mode quick|user|app|default|deep  # 調べ方を選ぶ
sp-scanner scan --mode app --package com.example.app
sp-scanner scan --json                              # 結果を JSON で
sp-scanner packages                                 # 入っているアプリ
sp-scanner build-db                                 # Android 向けと ELF 向けの定義を作る(追加の定義も取り込む)
```

進み具合と推定の残り時間は、標準エラー出力に出します。Ctrl-C で取り消せます。終了コードは、定義に当たったら 2、失敗したら 3、取り消したら 130 です。

## 画面のアプリの操作

| キー | 動作 |
|---|---|
| ↑ ↓(F / X) | 選ぶ、送る |
| Enter | 始める |
| ESC | 戻る |
| ESC の長押し | 調べるのを取り消す、アプリを閉じる |

一覧には、調べ方の 5 つのほかに、つなぎ方、端末の情報、定義(件数と日付、ClamAV の定義の更新)、言語(日本語 / English)があります。

## ビルド

```sh
./scripts/build-aarch64.sh   # arm64 の Docker で試験とビルド
./scripts/build-deb.sh       # dist/ に .deb を作る
```

## ライセンス

MIT License(`LICENSE`)
