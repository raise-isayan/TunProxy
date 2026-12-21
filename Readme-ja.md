Android 通信 Proxy 設定ツール
=============

Language/[English](https://github.com/raise-isayan/TunProxy/blob/master/Readme.md)

このツールは、Android の VPNService 機能を利用した Proxy 設定ツールです。
指定したアプリからの通信のみを取得することが可能です。

## 使用方法

ユーザ証明書領域に信頼させたい Root CA がない場合はインストールします。

TunProxyアプリを起動すると以下の画面が起動します。

![Tun Proxy](images/TunProxy.png)

* Proxy Profile 選択
  * 選択したプロファイルを適用します。
  * Manual
    * 手動で設定します。

* Proxy address (host:port)
  * 接続先のプロキシサーバを ** host:port ** の形式で指定します。IPv6アドレスは ** [2001:db8::1]:8080 ** のように角括弧で囲みます。
     IPアドレスの場合はIPv4形式で記載する必要があります。

* Proxy Type
  * HTTP
     HTTPプロキシとして接続します。
  * SOCKS5
     SOCKS5プロキシとして接続します。
  * SOCKS4
     SOCKS4プロキシとして接続します。(ホスト名が判明している場合は SOCKS4a として接続します)

* Authentication method
  * None
     認証なし
  * Username/Password
     ユーザ/パスワード指定

* DNS resolution
  * Proxy
     プロキシ側で名前解決します。端末からDNSサーバへの問い合わせは行わず、ホスト名をプロキシに渡します。
     アプリには仮のIPアドレス (198.18.0.0/15) を返します。このアドレス宛のUDP通信 (QUICなど) とpingは利用できません。
     A / AAAA / HTTPS 以外のレコード (MX, TXT, SRVなど) は解決できません。
  * Custom DNS (デフォルト)
     DNS setting の設定に従います。Use Custom DNS が無効の場合は端末のDNSサーバを使用します。

* [Start] ボタン
  * 接続を開始します。
* [Stop] ボタン
  * 接続を停止します。

## メニュー

画面上部のメニューアイコン(![Menu](images/Menu.png))からアプリケーションの設定ができます。

## Settings

VPNの接続設定を行います。

![Menu Settings](images/Menu-Settings.png) ⇒ ![Menu Settings](images/Menu-Settings-app.png)

Disallowed Application と Allowed Application の２つのモードがありますが、同時に指定することはできません。
このためどちらのモードで動作させたいかを選択する必要があります。
デフォルトは **Disallowed Application** が選択された状態です。

## VPN connection setting

* Disallowed Application
  * VPN通信から除外したいアプリを選択する。
    選択したアプリはVPN通信を経由されなくなり、VPNを利用しない場合と同じ挙動となります。

* Allowed Application
  * VPN通信を行いたいアプリを選択する。
    選択したアプリはVPN通信を経由するようになります。
    選択されていないアプリは、VPNを利用しない場合と同じ挙動になります。
    なお、一つも選択されていない場合は、すべてのアプリの通信がVPNを経由します。

* Clear all selection
  * Allowed / Disallowed Application のすべての選択をクリアします。

### Settings 検索

![Menu Settings](images/Menu-Settings-Search.png) / ![Menu Settings](images/Menu-Settings-Menu.png)

画面上部の検索アイコン(![Menu](images/Search.png))から、アプリケーションを絞り込めます。
アプリケーション名または、パッケージ名に指定したキーワードを含むアプリケーションのみが表示されます。

アプリケーションリストは、画面上部のメニューアイコン(![Menu](images/Menu.png))からソートできます。

### Settings Menu

アプリ一覧の表示方法を変更します。

* show system app
  * システムアプリを表示します。

#### sort by

* app name
  * アプリケーション名でアプリケーションリストを並べ替えます。

* package name
  * パッケージ名でアプリケーションリストを並べ替えます。

#### order by

* ascending
  * 昇順にソートします

* descending
  * 降順にソートします

#### filter by

* app name
  * アプリケーション名に指定したキーワードを含むものを検索します。

* package name
  * パッケージ名に指定したキーワードを含むものを検索します。

## Proxy setting
  有効な場合、開始する前にプロキシの接続状態を確認します。

## DNS setting

DNSサーバの設定を行います。

* Use Custom DNS
  * 有効な場合カスタムDNSサーバを指定します。

* Primary DNS
  * プライマリDNSを指定します。

* Secondary DNS
  * セカンダリDNSを指定します。

## Profile Settings

### Profile List

プロファイルの一覧が表示されます。

![New Profile](images/Menu-Profile-List.png)

### New Profile

(![New Button](images/profile_add.png)) からプロファイルを新規作成します。

![New Profile](images/Menu-Profile-New.png)

### Edit Profile

(![Edit Button](images/profile_edit.png)) からプロファイルを編集します。

![Profile Edit](images/Menu-Profile-Edit.png)

### Delete Profile

(![Del Button](images/profile_del.png)) からプロファイルを削除します。

![Delete Profile](images/Menu-Profile-Delete.png)

## About

アプリケーションバージョンを表示します。

## MITM (SSL 復号化)

TunProxyはSSL復号化を実行しません。TunProxyは透過プロキシのように機能します。

SSL復号化を実行するには、Burp suite や Fiddler などのSSLを復号化可能なローカルプロキシツールのIPをTunProxyのIPに設定します

SSLを復号化可能なローカルプロキシツールとしては次に記載するものがあります。

* Burp suite
  * https://portswigger.net/burp

* Fiddler
  * https://www.telerik.com/fiddler

* ZAP Proxy
  * https://www.zaproxy.org/


SSLを復号化するには、ローカルプロキシツールのRoot証明書をAndroid端末のユーザ証明書にインストールしてください。
ただし、Android 7.0 以降において、デフォルトではユーザ証明書を信頼しなくなっています。

* https://android-developers.googleblog.com/2016/07/changes-to-trusted-certificate.html

解決策として次のWebサイトを参照してください。

* Android 7 Nougatおよび認証局
  * https://blog.jeroenhd.nl/article/android-7-nougat-and-certificate-authorities

## 動作環境 

* Android 6.0 (API Level 23) 以降
* ネイティブライブラリ対応ABI: armeabi-v7a, arm64-v8a, x86, x86_64
  * Android Emulator (x86 / x86_64 / arm64 システムイメージ、16KBページサイズのイメージを含む) でも動作します
  * エミュレータからホストPC上のProxy (Burp Suite等) に接続する場合は、Proxyホストに `10.0.2.2` を指定してください

### ビルド

 gradlew build

## ライセンス

[MIT License](LICENSE)

`res/drawable` 配下のうち Android Open Source Project の表記があるアイコンは Apache License 2.0 です。

## 経緯

本アプリは tun2http (https://github.com/forbe/tun2http) のforkとして開始しました。
パケット処理(ネイティブコード)とVPNサービスは v1.6.2 より後に書き直しています。
v1.6.2 以前には tun2http およびそのベースとなったプロジェクトのコードが含まれるため、上記ライセンスの対象外です。

## 開発環境

* JRE(JDK) 1.8以上(Open JDK)
* AndroidStudio 2026.1.1 (https://developer.android.com/studio/index.html)
