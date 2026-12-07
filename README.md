# ⚛ TernaryMessanger (TM)
### Sovereign Post-Quantum Cryptographic E2EE Messaging Platform
**Powered by TernaryShield-V2 (Radix-3 Balanced Ternary ML-KEM-768)**  
**Polygonal Research and Development Lab Pvt Ltd, Thrissur, Kerala, India**  
**Production Domain:** `https://tm.polygonal.in` (Netcup RS 2000 Server)

---

## 🛡️ Core Innovation: Post-Quantum Resilience
Unlike WhatsApp and Telegram which rely on classical elliptic-curve Diffie-Hellman (Curve25519) that is vulnerable to Shor's algorithm on quantum computers, **TernaryMessanger** protects users against **"Harvest Now, Decrypt Later" (HNDL)** attacks by employing:

1. **Radix-3 Balanced Ternary Bijection & 3-Plane Decomposition:**
   Decomposes coefficients into $T \in \{-1, 0, +1\}$ spanning $[-13, +13]$ across 3 ternary planes ($3^3 = 27$ states).
2. **192-Byte Compressed Twisted Möbius Negacyclic Automorphism:**
   Enables 256× key compression and multiplication-free polynomial evaluation with zero hardware multiplications.
3. **IND-CCA2 Fujisaki-Okamoto Transform (ML-KEM-768):**
   Produces a 32-byte post-quantum shared secret (`ss32`) paired with AES-256-GCM authenticated encryption.
4. **Zero-Knowledge Blind Relay:**
   The server on `tm.polygonal.in` acts strictly as an untrusted ciphertext switch. Private keys, prekeys, and plaintexts exist solely in client memory.

---

## 📁 Repository Structure

```
TernaryMessanger/
├── crypto/
│   ├── ternaryshield_v2.cpp       # Multi-architecture C++ core (Portable, AVX2, AVX-512)
│   ├── ternaryshield_v2.h         # C-API exports header
│   ├── ternaryshield_wasm.cpp     # Standalone Zero-Libc WebAssembly implementation
│   ├── ternaryshield.wasm         # Compiled 11 KB WebAssembly binary
│   ├── libternaryshield_v2.so     # Native shared library for Linux x86_64
│   └── tm_crypto.py               # Python CFFI/ctypes cryptographic abstraction
├── server/
│   ├── app.py                     # FastAPI WebSocket blind message relay & REST API
│   ├── database.py                # SQLite WAL zero-knowledge schema & sessions
│   ├── connection_manager.py      # Real-time WebSocket connection router
│   ├── nginx-tm.conf              # Production Nginx reverse-proxy config for tm.polygonal.in
│   ├── ternarymessanger.service   # Systemd service unit for Netcup RS 2000
│   └── deploy_to_netcup.sh        # Automated deployment script for Netcup RS 2000
├── web/                           # Web Client (Served directly at tm.polygonal.in)
│   ├── index.html                 # Modern cyber-quantum Web Messenger UI
│   ├── styles.css                 # Dark mode glassmorphic styling
│   ├── app.js                     # Real-time Web controller & WebSocket client
│   ├── tm_crypto.js               # Browser WebAssembly & WebCrypto integration
│   └── ternaryshield.wasm         # 11 KB client-side PQC execution engine
├── mobile/
│   └── android/                   # Standalone Android APK project
│       ├── app/src/main/
│       │   ├── AndroidManifest.xml
│       │   ├── java/in/polygonal/ternarymessanger/MainActivity.java
│       │   ├── assets/            # Bundled offline Web + WASM assets
│       │   └── res/               # Android drawables, colors, styles
│       ├── app/build.gradle
│       ├── build.gradle
│       └── settings.gradle
├── docs/
│   └── TM_PROTOCOL.md             # Wire protocol & cryptographic specification
└── tests/
    ├── test_crypto.py             # Cryptographic unit test suite
    └── test_integration.py        # End-to-end multi-client WebSocket relay test
```

---

## 🚀 Quickstart & Verification

### 1. Run Cryptographic Unit Tests
```bash
python3 tests/test_crypto.py
```
*Validates key generation, PQC KEM encapsulation/decapsulation, AES-256-GCM encryption, and tamper rejection.*

### 2. Run End-to-End WebSocket Integration Test
```bash
python3 tests/test_integration.py
```
*Simulates Alice and Bob generating post-quantum keys, connecting via WebSockets, performing KEM handshakes, exchanging encrypted messages, and acknowledging read receipts.*

### 3. Run Web Messenger Locally
```bash
python3 -m uvicorn server.app:app --host 0.0.0.0 --port 8095
```
Visit `http://localhost:8095` in any browser to open the Web client!

---

## 🌐 Production Deployment on Netcup RS 2000

To deploy to `tm.polygonal.in` on your Netcup RS 2000 server:
```bash
sudo bash server/deploy_to_netcup.sh
```
This script automatically:
1. Syncs the codebase to `/var/www/tm.polygonal.in`.
2. Sets up the Python environment with Uvicorn.
3. Installs and starts the `ternarymessanger.service` daemon.
4. Links the Nginx vhost for `tm.polygonal.in` with WebSocket support.
5. Verifies and provisions Let's Encrypt SSL certificates.
