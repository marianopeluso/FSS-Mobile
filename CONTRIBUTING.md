# Contributing

Reports, ideas and pull requests are welcome. For a security problem, follow [SECURITY.md](SECURITY.md#report-a-vulnerability) and do not open a public issue.

## Tell us about your phone

The app has been tested on few phones, so this is the most useful contribution. Open a [device report](https://github.com/marianopeluso/FSS3-Mobile/issues/new/choose) with:

- phone model and Android version
- app version
- what you tried, for example text, file, sharing from a chat, fingerprint, exchange with the desktop
- what worked and what did not

A short "everything works" is useful too.

## Report a problem

Describe the steps, what you expected and what happened. **Never include real passwords, private messages or personal files.** Use invented content to reproduce the problem.

## Source code

The app is written in Java and has no other dependencies.

| Path | Content |
|---|---|
| `source/src/.../FssCrypto.java` | Encryption engine, password mode of the FSS3 format |
| `source/src/.../Eco.java` | Reading of QRVaultLink and SonarLink texts |
| `source/src/.../MainActivity.java` | Interface |
| `source/src/.../Qr.java` | Donation QR code |
| `source/res` | Icon, colours, backup rules, licenses |
| `source/third_party/bouncycastle-b6f84e2.zip` | Source files of Bouncy Castle needed for Argon2id and HKDF, opened by the build script |
| `source/third_party/zxing-core-3.5.3.zip` | Source files of ZXing needed for the QR code, opened by the build script |
| `source/build.sh` | Build script |

The files inside the two archives in `third_party` are unmodified copies of the official sources. Those of Bouncy Castle come from commit [`b6f84e2`](https://github.com/bcgit/bc-java/tree/b6f84e2d1e39666f0c9927b9ed7c6ffa3353a4cb) of [bcgit/bc-java](https://github.com/bcgit/bc-java).

Build instructions are in [README.md](README.md#build-from-source).

## Rules for changes

- Do not change the FSS3 format. The app must stay compatible with File Secure Suite 3.
- Keep encryption in `FssCrypto.java`, separate from the interface.
- Do not add permissions, network access or new libraries without discussing it first.
- Do not write messages, files or passwords to the phone or to the system log.
- Test encryption and decryption in both directions with the desktop program.
- Describe each visible change in [CHANGELOG.md](CHANGELOG.md).

## License

By contributing you agree that your contribution is released under the [MIT License](LICENSE).
