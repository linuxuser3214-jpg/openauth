# 🔑 OpenAuth — Minimal Self-Hosted Licensing & Authentication Engine

A self-hosted, secure, high-performance authentication and software licensing API for desktop applications, SaaS tools, and game client protections. Built in **Go 1.25** using **Go Fiber**, **SQLite / GORM**, **SHA-256 HWID Pre-Hashing**, and **JWT Sessions**.

---

## 🌟 Key Features

- 🔐 **Cryptographic License Key Generation**: Generates 25-character `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` keys.
- 🛡️ **SHA-256 Pre-Hashed HWID Binding**: Pre-hashes client HWIDs using SHA-256 before database storage to eliminate privacy risks and raw hardware identifier storage.
- ⏳ **Lifetime & Subscription Modes**: Supports permanent keys and time-limited subscription keys with automatic expiration calculation.
- 🔄 **Configurable HWID Reset Quotas**: Enforces HWID reset counters for self-service or admin device transfers.
- 📦 **Remote App Variable Vault**: Securely serve encrypted or public configuration keys (`APP_VERSION`, `SECRET_KEY`) to validated clients.
- 📜 **Security Audit Logging**: Full audit trail of validations, login attempts, HWID mismatches, and key revocations.
- 💻 **Cross-Language SDK Support**: Drop-in client integration snippets for Python, C# (.NET), C++, and Rust.

---

## 🚀 Quick Start

### 1. Build and Run Directly
```bash
cd /root/projects/openauth
go build -o openauth cmd/server/main.go
./openauth
```

### 2. Deploy with Docker Compose
```bash
docker compose up -d
```

---

## 📡 REST API Reference

### Validate License Key
`POST /api/v1/licenses/validate`
```json
{
  "license_key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
  "hwid": "RAW_CLIENT_HWID_OR_HASH"
}
```

### Reset HWID Binding
`POST /api/v1/licenses/reset-hwid`
```json
{
  "license_key": "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
}
```

---

## 📄 License
MIT License.
