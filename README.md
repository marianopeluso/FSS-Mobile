# FSS3 Mobile

**FSS3 Mobile** is a free and open source Android app that encrypts messages and files with a password. It is the companion of [File Secure Suite 3](https://github.com/marianopeluso/FileSecureSuite) for the desktop and uses the same **FSS3** format. What you encrypt on the phone opens on the computer, and the other way round.

There are no accounts, no servers, no telemetry and no Internet permission.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Android](https://img.shields.io/badge/Android-8.0%2B-green.svg)
![Status](https://img.shields.io/badge/status-preliminary%20(0.x)-orange.svg)

> Secret is what you hide. Private is what you choose to reveal. Privacy is the power to selectively reveal oneself to the world. You don't need something to hide to need privacy.
>
> Inspired by Eric Hughes, *A Cypherpunk's Manifesto*, 1993

## Before you use it

- **This is a preliminary release.** It has been tested on few phones. If you install it, please [tell us your phone model and how it went](https://github.com/marianopeluso/FSS3-Mobile/issues/new/choose).
- **It has not had a formal independent security audit.** See [SECURITY.md](SECURITY.md#review-status).
- **There is no password recovery.** If you lose the password, nobody can recover the data.

## Main features

- **Encrypt** a message, a file up to 25 MB, or both together. A message alone becomes a block of text to copy into any chat or email. With a file you save one `.fss3` file to send.
- **Decrypt** a block of text or a `.fss3` file. You can paste it, or send it to the app from a chat with *Share* or *Open with*.
- **Password only.** Use your own password of 12 to 128 characters or let the app generate one. There are no keys and no contacts to manage.
- **Nothing is saved.** Messages, files and passwords are never stored by the app. Files are saved only when you choose to, in a folder you pick.
- **App lock** with fingerprint, face or PIN. The app locks after 2, 3 or 5 minutes without use, and locking clears everything in it.
- **Screenshots blocked.** The recent apps screen shows no preview.
- **Clipboard cleared.** Decrypted text that you copy is removed from the clipboard after 15 seconds.
- **No Google services needed.**

## FSS Mobile and FSS3 Mobile

This repository was called FSS-Mobile and contained **FSS Mobile**, the companion of File Secure Suite 2. It now contains **FSS3 Mobile**, a new app for File Secure Suite 3.

| | FSS3 Mobile | FSS Mobile |
|---|---|---|
| Version | 0.5.4 and later | [0.5.3](https://github.com/marianopeluso/FSS3-Mobile/releases/tag/v0.5.3) |
| Works with | File Secure Suite 3 | File Secure Suite 2 |
| Format | FSS3 | FSS2 |
| Encrypts with | a password | RSA keys |
| Updates | Yes | No |

- They are two separate apps. FSS3 Mobile does not update or replace FSS Mobile, and you can install both.
- FSS3 Mobile cannot open content created with FSS Mobile. File Secure Suite 3 on the desktop can, with your RSA private key.
- **Before you uninstall FSS Mobile, export your private key and back up your contacts.** Uninstalling deletes them permanently.

## Install

Android 8.0 or later is required.

1. Download `FSS3_Mobile_0.5.4.apk` from the [Releases](https://github.com/marianopeluso/FSS3-Mobile/releases) page.
2. Verify the download as described below.
3. Open the APK on the phone. Android asks you to allow the installation from your browser or file manager.

Google Play Protect may show a warning because the app does not come from the Play Store. This is expected for an app distributed on GitHub. You do not need to turn off Play Protect.

New versions install over the previous one.

### Verify the download

Each release contains three files.

| File | Content |
|---|---|
| `FSS3_Mobile_0.5.4.apk` | The app |
| `FSS3_Mobile_0.5.4.apk.sha256` | The SHA-256 checksum of the app |
| `FSS3_Mobile_0.5.4.apk.sha256.asc` | The GPG signature of the checksum |

The GPG key is [`filesecuresuite.asc`](filesecuresuite.asc), the same key used for File Secure Suite. Its fingerprint is:

```
0FD9 7EB8 55F7 C5BB 1048 D424 F204 94B9 FAB5 3C10
```

On Windows, in PowerShell:

```powershell
# 1. The two values must be identical
(Get-FileHash FSS3_Mobile_0.5.4.apk -Algorithm SHA256).Hash
Get-Content FSS3_Mobile_0.5.4.apk.sha256

# 2. The signature must be good and the fingerprint must match (requires GnuPG)
gpg --import filesecuresuite.asc
gpg --fingerprint mariano@peluso.me
gpg --verify FSS3_Mobile_0.5.4.apk.sha256.asc FSS3_Mobile_0.5.4.apk.sha256
```

On Linux and macOS:

```bash
shasum -a 256 -c FSS3_Mobile_0.5.4.apk.sha256
gpg --import filesecuresuite.asc
gpg --fingerprint mariano@peluso.me
gpg --verify FSS3_Mobile_0.5.4.apk.sha256.asc FSS3_Mobile_0.5.4.apk.sha256
```

GnuPG reports a good signature and may add that the key is not certified. This is expected. What matters is that the fingerprint matches.

Every official APK is also signed with the same Android certificate, already used for FSS Mobile. You can check it with `apksigner verify --print-certs`. Its SHA-256 fingerprint is:

```
05:F3:80:A3:CC:34:0C:EA:32:53:2E:9B:9D:0C:B0:75:8B:A3:9F:0C:0D:0B:4F:BA:17:01:B1:D6:E3:86:87:7F
```

## Quick start

**Encrypt**

1. Open **Encrypt** and write a message, attach a file, or do both.
2. Enter a password or press **Generate**. Write the password down, because the app does not store it.
3. Press **Encrypt**.
4. For a message alone, press **Copy** or **Share**. With a file, choose where to save the `.fss3` file and send it as a document.
5. Give the password to the recipient through a different and secure channel.

**Decrypt**

1. Open **Decrypt** and choose **Text** or **File**.
2. Paste the block or load the `.fss3` file.
3. Enter the password and press **Decrypt**.
4. Read or copy the text, or press **Save file** for the files.

**Clear all** at the end of each page empties the page, password included.

## Working with File Secure Suite 3

| Content | Phone to desktop | Desktop to phone |
|---|---|---|
| Message encrypted with a password | Yes | Yes |
| File encrypted with a password | Yes | Yes, up to 25 MB |
| Message with files | Yes, with one file | Yes, up to 5 files and 25 MB in total |
| Content encrypted with keys | Not available | No, open it on the desktop |
| Old FSS1 and FSS2 content | Not available | No, open it on the desktop |

The app also reads the text of QRVaultLink QR codes and the packets of SonarLink.

The format is described byte by byte in [FORMAT_SPECIFICATIONS.md](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md).

## Permissions

The app has one permission, `USE_BIOMETRIC`, used to open it with fingerprint, face or PIN. It has no permission for Internet, storage or camera. Files are read and written only through the Android file picker and the share menu.

## Build from source

The app is built with one script, without Gradle or Android Studio. You need JDK 21, `android.jar` for API 34 and the Android build tools (`aapt2`, `d8`, `zipalign`).

```bash
cd source
JDK=/path/to/jdk-21 \
ANDROID_JAR=/path/to/android-sdk/platforms/android-34/android.jar \
BUILD_TOOLS=/path/to/android-sdk/build-tools/34.0.0 \
./build.sh
```

The result is an unsigned APK. Sign it with a key of your own before you install it. Android does not install it over the official app, because the signature is different.

All the code in the app is in this repository, including the two libraries it uses. See [CONTRIBUTING.md](CONTRIBUTING.md#source-code).

## Documents

| Document | Content |
|---|---|
| [SECURITY.md](SECURITY.md) | What the app protects, its limits, how to report a vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to report a problem, contribute and read the source code |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |

## Responsible use

FSS3 Mobile protects private conversations and personal data. Use it responsibly, within the law and with respect for the privacy of others. The software is provided as is, without warranty. The author is not liable for how it is used.

## Support the project

You can support the development with a Lightning Network donation.

```
lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhwm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq
```

## License

[MIT License](LICENSE). The app also contains [Bouncy Castle](https://www.bouncycastle.org) (MIT License) for Argon2id and HKDF, and [ZXing](https://github.com/zxing/zxing) 3.5.3 ([Apache License 2.0](source/res/raw/license_zxing_apache2.txt)) for the donation QR code.
