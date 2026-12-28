# ΤΟ ΨΗΦΙΑΚΟ ΜΟΥ ΧΡΗΜΑΤΟΚΙΒΩΤΙΟ

Native Android application built with Kotlin and Jetpack Compose. The application stores vault data locally and works without Internet access.

## Security

- AES-256-GCM encryption for vault records.
- Random 256-bit master key, wrapped with PIN-derived and recovery-key-derived keys.
- PBKDF2-HMAC-SHA256 with 600,000 iterations.
- Optional strong biometric unlock through Android Keystore, only when supported by the device.
- Automatic lock after two minutes of inactivity and when the app moves to the background.
- Screenshot and app-preview protection with FLAG_SECURE.
- Android cloud backup disabled; no Internet permission.
- Exported backups contain encrypted metadata and encrypted records.

## Features

- PIN setup and unlock, recovery key.
- Credential, note, banking, document and personal-information entries.
- Search, edit, delete, password visibility.
- Light and dark themes.
- Encrypted backup export and restore with confirmation.

## Build

Requires JDK 17, Android SDK API 35, and Gradle 8.9.

```bash
gradle --no-daemon assembleDebug
```

The GitHub Actions workflow at `.github/workflows/build-apk.yml` builds a debug APK and publishes it as the `DigitalVault-debug-apk` artifact.

## Validation

This development build must compile successfully and be tested on a physical Android device before storing real sensitive information. Verify PIN/recovery unlock, biometric enrollment and invalidation, automatic locking, backup export and restore with disposable test data first.

Package: `gr.digitalvault.app`
Version: `1.1.0`
