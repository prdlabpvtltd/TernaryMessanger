/**
 * TernaryMessanger Web Cryptographic Engine
 * Executes TernaryShield-V2 WebAssembly (WASM) & Browser WebCrypto (AES-256-GCM)
 * Polygonal Research & Development Lab Pvt Ltd
 */

class TMCrypto {
    constructor() {
        this.wasm = null;
        this.memory = null;
        this.isReady = false;
        this.ctxBytes = 0;
        this.ctBytes = 0;
    }

    async init(wasmUrl = "/static/ternaryshield.wasm") {
        if (this.isReady) return;

        const response = await fetch(wasmUrl);
        const bytes = await response.arrayBuffer();
        const wasmModule = await WebAssembly.instantiate(bytes, {
            env: {
                memory: new WebAssembly.Memory({ initial: 256, maximum: 512 }),
            }
        });

        this.wasm = wasmModule.instance.exports;
        this.memory = this.wasm.memory || wasmModule.instance.exports.memory;
        this.ctxBytes = this.wasm.ts_wasm_ctx_bytes();
        this.ctBytes = this.wasm.ts_wasm_ct_bytes();
        this.isReady = true;
        console.log(`[TM-PQC] TernaryShield-V2 WASM Core initialized. Context: ${this.ctxBytes}B, CT: ${this.ctBytes}B`);
    }

    // Helper: Base64 encoding/decoding for Uint8Array
    toBase64(uint8Arr) {
        let binary = '';
        const len = uint8Arr.byteLength;
        for (let i = 0; i < len; i++) {
            binary += String.fromCharCode(uint8Arr[i]);
        }
        return window.btoa(binary);
    }

    fromBase64(base64) {
        const binary = window.atob(base64);
        const len = binary.length;
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    // Computes human-verifiable security fingerprint
    async computeFingerprint(publicKeyBytes) {
        const hashBuffer = await crypto.subtle.digest("SHA-256", publicKeyBytes);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        const p1 = hashHex.slice(0, 4);
        const p2 = hashHex.slice(4, 8);
        const p3 = hashHex.slice(8, 12);
        const p4 = hashHex.slice(12, 16);
        return `TS2-${p1}-${p2}-${p3}-${p4}`;
    }

    // Generates a fresh Post-Quantum Keypair
    generateKeyPair(customSeed = null) {
        if (!this.isReady) throw new Error("TMCrypto WASM not initialized");

        this.wasm.tm_reset_allocator();
        const ctxPtr = this.wasm.tm_alloc(this.ctxBytes);
        const seed = customSeed || (BigInt(Date.now()) ^ (BigInt(Math.floor(Math.random() * 10000000)) << 32n));

        this.wasm.ts_wasm_keygen(ctxPtr, seed);

        const memView = new Uint8Array(this.wasm.memory.buffer);
        const fullCtx = memView.slice(ctxPtr, ctxPtr + this.ctxBytes);
        // Public key is first 6144 bytes
        const publicKey = fullCtx.slice(0, 6144);

        return {
            publicKey: publicKey,
            privateContext: fullCtx,
            publicKeyB64: this.toBase64(publicKey),
            privateContextB64: this.toBase64(fullCtx),
        };
    }

    // Encapsulate shared secret for a recipient
    encapsulate(recipientPublicKeyBytes) {
        if (!this.isReady) throw new Error("TMCrypto WASM not initialized");
        if (recipientPublicKeyBytes.length < 6144) {
            throw new Error(`Invalid recipient public key length: ${recipientPublicKeyBytes.length}`);
        }

        this.wasm.tm_reset_allocator();
        const ctxPtr = this.wasm.tm_alloc(this.ctxBytes);
        const ctPtr = this.wasm.tm_alloc(this.ctBytes);
        const ssPtr = this.wasm.tm_alloc(32);
        const msgPtr = this.wasm.tm_alloc(32);

        // Zero out context and copy recipient's public key (A & b)
        this.wasm.tm_memset(ctxPtr, 0, this.ctxBytes);
        const memView = new Uint8Array(this.wasm.memory.buffer);
        memView.set(recipientPublicKeyBytes.slice(0, 6144), ctxPtr);

        // Random 32-byte message seed
        const randomMsg = crypto.getRandomValues(new Uint8Array(32));
        memView.set(randomMsg, msgPtr);

        this.wasm.ts_wasm_encaps(ctPtr, ssPtr, msgPtr, ctxPtr);

        const sharedSecret = memView.slice(ssPtr, ssPtr + 32);
        const ciphertext = memView.slice(ctPtr, ctPtr + this.ctBytes);

        return {
            sharedSecret: sharedSecret,
            ciphertext: ciphertext,
            ciphertextB64: this.toBase64(ciphertext),
        };
    }

    // Decapsulate shared secret using private context
    decapsulate(ciphertextBytes, privateContextBytes) {
        if (!this.isReady) throw new Error("TMCrypto WASM not initialized");

        this.wasm.tm_reset_allocator();
        const ctxPtr = this.wasm.tm_alloc(this.ctxBytes);
        const ctPtr = this.wasm.tm_alloc(this.ctBytes);
        const ssPtr = this.wasm.tm_alloc(32);

        const memView = new Uint8Array(this.wasm.memory.buffer);
        memView.set(privateContextBytes, ctxPtr);
        memView.set(ciphertextBytes, ctPtr);

        this.wasm.ts_wasm_decaps(ssPtr, ctPtr, ctxPtr);

        const sharedSecret = memView.slice(ssPtr, ssPtr + 32);
        return sharedSecret;
    }

    // Derives AES-256-GCM CryptoKey using HKDF-SHA256
    async deriveAesKey(sharedSecret) {
        const keyMaterial = await crypto.subtle.importKey(
            "raw",
            sharedSecret,
            { name: "HKDF" },
            false,
            ["deriveKey"]
        );

        const salt = new TextEncoder().encode("TernaryMessanger-V2-AEAD-Salt");
        const info = new TextEncoder().encode("TM-AES-256-GCM-Session-Key");

        return await crypto.subtle.deriveKey(
            {
                name: "HKDF",
                hash: "SHA-256",
                salt: salt,
                info: info,
            },
            keyMaterial,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    // Encrypts plaintext message with AES-256-GCM
    async encryptMessage(sharedSecret, plaintext) {
        const aesKey = await this.deriveAesKey(sharedSecret);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encodedText = new TextEncoder().encode(plaintext);

        const encryptedBuffer = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: iv },
            aesKey,
            encodedText
        );

        return {
            iv: this.toBase64(iv),
            ciphertext: this.toBase64(new Uint8Array(encryptedBuffer)),
        };
    }

    // Decrypts ciphertext message with AES-256-GCM
    async decryptMessage(sharedSecret, ivB64, ciphertextB64) {
        const aesKey = await this.deriveAesKey(sharedSecret);
        const iv = this.fromBase64(ivB64);
        const encryptedBytes = this.fromBase64(ciphertextB64);

        const decryptedBuffer = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            aesKey,
            encryptedBytes
        );

        return new TextDecoder().decode(decryptedBuffer);
    }
}

// Export singleton
window.TMCrypto = new TMCrypto();
