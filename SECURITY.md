# Security

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.5.4 | Yes |
| FSS Mobile 0.5.3 | No. It is a different app, for File Secure Suite 2. |

## Report a vulnerability

Please do not open a public issue for a security problem. Use the **Security** tab of this repository and choose **Report a vulnerability**. The report is visible only to the author until a fix is ready.

Include the app version, the phone model, the Android version and the steps to reproduce the problem. Never include real passwords or private content.

## Review status

FSS3 Mobile is a preliminary release and has not had a formal independent security audit.

The encryption was tested against File Secure Suite 3.5.0 in both directions, with messages, files up to 25 MB, messages with files, international characters in passwords and names, wrong passwords and altered data.

## Encryption

FSS3 Mobile uses the password mode of the FSS3 format.

| Purpose | Algorithm |
|---|---|
| Key from the password | Argon2id with 64 MiB of memory, 3 passes and 4 lanes |
| Separate keys and check value | HKDF-SHA-256 |
| Encryption and integrity | AES-256-GCM |

Each encryption uses a new random salt and a new random nonce. AES comes from Android. Argon2id and HKDF come from Bouncy Castle.

The complete format is in the [FSS3 specification](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md).

## What the app protects

- **Confidentiality.** Content can be read only with the password.
- **Integrity.** If the encrypted content is changed or damaged, the app refuses to open it.
- **File name and type.** They are encrypted together with the content.

## What the app does not protect

- **A weak or shared password.** The protection depends on the password. Send it through a different and secure channel.
- **An infected or rooted phone.** Malware or an app with accessibility access can read what is on the screen.
- **The keyboard.** The app asks the keyboard not to learn from what you type, but the keyboard decides whether to respect the request. Use one you trust.
- **A phone without a screen lock.** The app then opens without asking for anything.
- **Who writes to whom.** The chat or email service still sees the sender, the recipient, the time and the size.
- **The identity of the sender.** There are no digital signatures. Anyone who knows the password can create valid content.
- **Saved and shared content.** A decrypted file that you save, or a decrypted text that you share, is no longer encrypted.
- **Name of the encrypted file.** When you encrypt only a file, the suggested name contains the original name, for example `contract.pdf_2026-12-23_09-30-00.fss3`. Change it when you save if the name must stay private.
- **Dangerous files.** The app does not scan for viruses. Open only files you expected.

## Protection on the phone

- The app has no Internet permission.
- Messages, files and passwords are never written to the phone by the app. It stores only two settings, the lock delay and whether the introduction was shown.
- The app locks after 2, 3 or 5 minutes without use, or that long after you leave it. While a file picker or the share menu is open, the delay is at least 3 minutes. Locking clears every field.
- Screenshots and screen recording are blocked, and the recent apps screen shows no preview.
- Copied decrypted text is removed from the clipboard after 15 seconds, or when the app locks. Android 13 and later do not show its preview. A keyboard with its own clipboard history may keep a copy, and Android may not run the removal if the app is closed by force.
- App data is excluded from cloud backup and from the transfer to a new phone.

Android and Java do not guarantee that passwords and texts are removed from memory immediately. The app releases them when it locks.

## Good practice

1. Use a generated password, or a long one that you do not use elsewhere.
2. Send the password through a different channel from the encrypted content.
3. Keep a screen lock on the phone and keep Android up to date.
4. Install only an APK that you have verified. See [README.md](README.md#verify-the-download).
