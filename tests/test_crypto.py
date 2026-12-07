"""
Unit tests for TernaryMessanger Cryptographic Engine
"""

import sys
from pathlib import Path

# Add crypto path
sys.path.insert(0, str(Path(__file__).parent.parent / "crypto"))

from tm_crypto import (
    generate_keypair,
    encapsulate,
    decapsulate,
    encrypt_message,
    decrypt_message,
    PUBLIC_KEY_SIZE,
    CIPHERTEXT_SIZE,
)
from cryptography.exceptions import InvalidTag

def test_full_e2ee_flow():
    print("[TEST] 1. Generating TernaryShield-V2 keypairs for Alice and Bob...")
    alice_keys = generate_keypair()
    bob_keys = generate_keypair()

    print(f"       Alice PK length: {len(alice_keys.public_key)} bytes | Fingerprint: {alice_keys.fingerprint}")
    print(f"       Bob PK length:   {len(bob_keys.public_key)} bytes | Fingerprint: {bob_keys.fingerprint}")
    assert len(alice_keys.public_key) == PUBLIC_KEY_SIZE
    assert len(bob_keys.public_key) == PUBLIC_KEY_SIZE
    assert alice_keys.fingerprint.startswith("TS2-")

    print("[TEST] 2. Alice encapsulates a shared secret for Bob...")
    ss_alice, ct_for_bob = encapsulate(bob_keys.public_key)
    print(f"       Ciphertext size: {len(ct_for_bob)} bytes")
    print(f"       Alice Shared Secret: {ss_alice.hex()}")
    assert len(ct_for_bob) == CIPHERTEXT_SIZE
    assert len(ss_alice) == 32

    print("[TEST] 3. Bob decapsulates the ciphertext using his private context...")
    ss_bob = decapsulate(ct_for_bob, bob_keys.private_context)
    print(f"       Bob Shared Secret:   {ss_bob.hex()}")
    assert ss_alice == ss_bob, "Post-Quantum shared secrets do not match!"
    print("       --> PQC KEM Handshake: VERIFIED OK!")

    print("[TEST] 4. Alice encrypts an end-to-end confidential message for Bob...")
    secret_text = "Greetings Vibin! TernaryMessanger is 100% Post-Quantum Protected against HNDL attacks.".encode("utf-8")
    aad_data = b"TM-Envelope-Header-v1"
    envelope = encrypt_message(ss_alice, secret_text, aad=aad_data)
    print(f"       Encrypted IV: {envelope['iv']}")
    print(f"       Encrypted Ciphertext length: {len(envelope['ciphertext'])} chars (b64)")

    print("[TEST] 5. Bob decrypts Alice's message...")
    decrypted_bytes = decrypt_message(ss_bob, envelope, aad=aad_data)
    decrypted_text = decrypted_bytes.decode("utf-8")
    print(f"       Decrypted message: '{decrypted_text}'")
    assert decrypted_bytes == secret_text
    print("       --> E2EE Message Decryption: VERIFIED OK!")

    print("[TEST] 6. Testing Tamper-Detection (AEAD InvalidTag verification)...")
    tampered_envelope = envelope.copy()
    # Modify one byte in the ciphertext
    ct_bytes = bytearray(tampered_envelope["ciphertext"].encode("ascii"))
    ct_bytes[5] = ct_bytes[5] ^ 0x01
    tampered_envelope["ciphertext"] = ct_bytes.decode("ascii")

    try:
        decrypt_message(ss_bob, tampered_envelope, aad=aad_data)
        assert False, "Should have thrown InvalidTag on tampered message!"
    except (InvalidTag, ValueError):
        print("       --> Tamper Detection: PASSED (Tampered packet rejected!)")

    print("\nALL CRYPTOGRAPHIC TESTS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    test_full_e2ee_flow()
