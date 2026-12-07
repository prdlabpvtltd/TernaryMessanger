# TernaryMessanger (TM) Cryptographic Wire Protocol Specification
**Version:** 1.0 (Draft)  
**Authors:** Vibin Varghese & Deepak Singh  
**Organization:** Polygonal Research & Development Lab Pvt Ltd  

---

## 1. Executive Summary & Security Objectives
TernaryMessanger (TM) is an end-to-end encrypted (E2EE) messaging protocol designed from first principles to be resilient against **"Harvest Now, Decrypt Later" (HNDL)** quantum adversaries. TM replaces traditional classical elliptic-curve Diffie-Hellman handshakes (e.g. X25519/ECDH) with **TernaryShield-V2**, an IND-CCA2 Fujisaki-Okamoto Module-LWE Key Encapsulation Mechanism accelerated by **Radix-3 Balanced Ternary Bijection** and a **192-Byte Twisted Möbius Negacyclic Automorphism**.

### Core Guarantees:
1. **Post-Quantum Confidentiality:** Plaintexts cannot be recovered by classical adversaries or cryptanalytically relevant quantum computers (CRQCs) running Shor's algorithm.
2. **Zero-Knowledge Blind Relay:** The messaging server (`tm.polygonal.in`) acts strictly as an untrusted ciphertext switch. The server has no access to private keys or shared secrets.
3. **Asynchronous Session Establishment:** Users can initiate secure conversations even when the recipient is offline, utilizing pre-published Post-Quantum One-Time Pre-Keys (OPKs).
4. **Forward Secrecy & Break-in Recovery:** Compromising an ephemeral session key does not expose past or future conversations.

---

## 2. Cryptographic Primitives

| Component | Primitive | Parameters / Standard |
| :--- | :--- | :--- |
| **PQC KEM** | TernaryShield-V2 | $R_q = \mathbb{Z}_q[X]/(X^{256} + 1)$, $q = 3329$, $k = 3$ (ML-KEM-768 regime) |
| **Symmetric AEAD** | AES-256-GCM | 256-bit derived key, 96-bit random IV, 128-bit authentication tag |
| **Key Derivation** | HKDF-SHA256 | Domain salt: `TernaryMessanger-V2-AEAD-Salt`, Info: `TM-AES-256-GCM-Session-Key` |
| **Fingerprint** | SHA-256 | Truncated to 64 bits formatted as `TS2-XXXX-XXXX-XXXX-XXXX` |

### Key Sizes:
* **Public Key:** 6,144 bytes ($\mathbf{A} \in R_q^{3 \times 3} = 4,608$ bytes, $\mathbf{b} \in R_q^3 = 1,536$ bytes)
* **Ciphertext:** 2,112 bytes ($\mathbf{u} \in R_q^3$, $\mathbf{v} \in R_q$, 32-bit hash tag $\text{kh\_tag}$)
* **Shared Secret:** 32 bytes (256 bits of entropy)

---

## 3. Key Management & Pre-Key Bundles

Each TM client generates and maintains:
1. **Identity Keypair ($IK$):** Permanent client identity key.
2. **Signed Pre-Key ($SPK$):** Medium-term key rotated weekly.
3. **One-Time Pre-Keys ($OPK_1, \dots, OPK_n$):** A pool of 50–100 single-use keys uploaded to the server directory.

### Pre-Key Registration API:
```json
POST /api/v1/keys/upload
{
  "user_id": "alice@polygonal.in",
  "identity_key": "<base64_encoded_6144B>",
  "signed_prekey": "<base64_encoded_6144B>",
  "one_time_prekeys": [
    { "key_id": 101, "key": "<base64_encoded_6144B>" },
    { "key_id": 102, "key": "<base64_encoded_6144B>" }
  ]
}
```

---

## 4. Message Transmission Protocol

```
   ALICE (Sender)                                                BOB (Recipient)
       |                                                               |
       | 1. Fetch Bob's Bundle                                         |
       +----------------------------> [ TM Server ]                    |
       <----------------------------+                                  |
       |  (IK_bob, OPK_bob_101)                                        |
       |                                                               |
       | 2. PQC Encapsulation                                          |
       |    (SS, CT) = ts_encaps(OPK_bob_101)                          |
       |    AES_Key = HKDF(SS)                                         |
       |    Envelope = AES_GCM(AES_Key, IV, Plaintext)                 |
       |                                                               |
       | 3. Send Message Packet                                        |
       +----------------------------> [ Message Relay ]                |
       |                              (Stored Ephemerally)             |
       |                                       |                       |
       |                                       | 4. Deliver Packet     |
       |                                       +---------------------->|
       |                                                               |
       |                                          5. PQC Decapsulation |
       |                                             SS = ts_decaps(CT, OPK_priv)
       |                                             AES_Key = HKDF(SS)
       |                                             Plaintext = Decrypt(Envelope)
       |                                                               |
       |                                          6. Send Read Receipt |
       |<--------------------------------------------------------------+
```

### Encrypted Wire Envelope Schema:
```json
{
  "v": 1,
  "msg_id": "urn:uuid:6c31a78e-...",
  "sender": "alice@polygonal.in",
  "recipient": "bob@polygonal.in",
  "key_id": 101,
  "ct_pqc": "<base64_2112_bytes>",
  "iv": "<base64_12_bytes>",
  "ciphertext": "<base64_encrypted_payload>",
  "sent_at": 1794988800000,
  "ephemeral_ttl": 0
}
```

---

## 5. Message Lifecycle & Receipts
1. **SENT (`✓`):** The client has transmitted the message and the server acknowledged receipt into the relay queue.
2. **DELIVERED (`✓✓`):** The recipient's active WebSocket or Push Gateway received the ciphertext envelope.
3. **READ (`✓✓` in Cyan):** The recipient's client successfully decrypted the envelope with `ts_decaps` and displayed it to the user.
4. **EXPIRED:** If `ephemeral_ttl > 0`, the client securely wipes the plaintext from local memory and IndexedDB/SQLite storage after the timeout expires.
