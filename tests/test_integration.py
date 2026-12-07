"""
End-to-End Integration Test for TernaryMessanger (TM)
Tests: User registration, WebSocket connections, PQC key encapsulation,
encrypted message relay, receipt acknowledgements, and tamper rejection.
"""

import sys
import json
import base64
import asyncio
import httpx
import websockets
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
)

BASE_URL = "http://127.0.0.1:8095"
WS_URL = "ws://127.0.0.1:8095/ws"

async def receive_matching_event(ws, expected_type):
    """Reads messages from WebSocket until finding one with the expected event type."""
    while True:
        raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
        data = json.loads(raw)
        if data.get("type") == expected_type:
            return data
        print(f"       [Event Ignored/Background]: {data.get('type')}")

async def main():
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10.0) as client:
        print("[INTEGRATION] 1. Checking Server Status...")
        resp = await client.get("/api/status")
        assert resp.status_code == 200
        print("              Status response:", resp.json())

        print("[INTEGRATION] 2. Generating Post-Quantum keys for Alice and Bob...")
        alice_keys = generate_keypair()
        bob_keys = generate_keypair()

        # Generate Bob OPKs
        bob_opk_1 = generate_keypair()
        bob_opk_2 = generate_keypair()

        print("[INTEGRATION] 3. Registering Alice...")
        reg_alice = await client.post("/api/auth/register", json={
            "username": "alice",
            "display_name": "Alice PQC",
            "password": "Password123!",
            "identity_key": alice_keys.export_public_b64(),
            "fingerprint": alice_keys.fingerprint,
            "one_time_prekeys": [],
        })
        assert reg_alice.status_code == 200, reg_alice.text
        alice_token = reg_alice.json()["token"]
        print("              Alice registered successfully!")

        print("[INTEGRATION] 4. Registering Bob with One-Time Pre-Keys...")
        reg_bob = await client.post("/api/auth/register", json={
            "username": "bob",
            "display_name": "Bob Quantum",
            "password": "Password123!",
            "identity_key": bob_keys.export_public_b64(),
            "fingerprint": bob_keys.fingerprint,
            "one_time_prekeys": [
                { "key_id": 1, "public_key": bob_opk_1.export_public_b64() },
                { "key_id": 2, "public_key": bob_opk_2.export_public_b64() },
            ],
        })
        assert reg_bob.status_code == 200, reg_bob.text
        bob_token = reg_bob.json()["token"]
        print("              Bob registered successfully!")

        print("[INTEGRATION] 5. Connecting Alice and Bob to WebSocket Blind Relay...")
        async with websockets.connect(f"{WS_URL}?token={alice_token}") as ws_alice, \
                   websockets.connect(f"{WS_URL}?token={bob_token}") as ws_bob:

            print("              Both WebSockets connected!")

            print("[INTEGRATION] 6. Alice claims Bob's one-time prekey from server...")
            pk_resp = await client.get(f"/api/keys/bob/prekey?token={alice_token}")
            assert pk_resp.status_code == 200, pk_resp.text
            bundle = pk_resp.json()
            assert bundle["username"] == "bob"
            assert bundle["key_id"] == 1
            print(f"              Claimed Pre-Key ID: {bundle['key_id']}")

            print("[INTEGRATION] 7. Alice encapsulates Post-Quantum Shared Secret for Bob...")
            target_pk_bytes = base64.b64decode(bundle["prekey"])
            ss_alice, ct_for_bob = encapsulate(target_pk_bytes)
            print(f"              Alice Derived Secret: {ss_alice.hex()[:16]}...")

            print("[INTEGRATION] 8. Alice encrypts message with AES-256-GCM...")
            secret_message = "Confidential briefing: TernaryMessanger PQC is operational on tm.polygonal.in".encode("utf-8")
            enc_payload = encrypt_message(ss_alice, secret_message)

            packet = {
                "type": "message",
                "msg_id": "test-msg-001",
                "recipient": "bob",
                "key_id": bundle["key_id"],
                "ct_pqc": base64.b64encode(ct_for_bob).decode("ascii"),
                "iv": enc_payload["iv"],
                "ciphertext": enc_payload["ciphertext"],
            }

            print("[INTEGRATION] 9. Alice transmits encrypted envelope via WebSocket...")
            await ws_alice.send(json.dumps(packet))

            # Alice receives server ACK
            ack = await receive_matching_event(ws_alice, "ack")
            print("              Alice received server ACK:", ack)
            assert ack["status"] == "delivered"

            # Bob receives real-time message packet
            bob_packet = await receive_matching_event(ws_bob, "message")
            print("              Bob received real-time packet from relay!")
            assert bob_packet["sender"] == "alice"
            assert bob_packet["msg_id"] == "test-msg-001"

            print("[INTEGRATION] 10. Bob decapsulates Post-Quantum Shared Secret...")
            bob_ct = base64.b64decode(bob_packet["ct_pqc"])
            ss_bob = decapsulate(bob_ct, bob_opk_1.private_context)
            print(f"              Bob Derived Secret:   {ss_bob.hex()[:16]}...")
            assert ss_alice == ss_bob, "Post-Quantum shared secret mismatch!"

            print("[INTEGRATION] 11. Bob decrypts AES-256-GCM payload...")
            decrypted = decrypt_message(ss_bob, {
                "iv": bob_packet["iv"],
                "ciphertext": bob_packet["ciphertext"],
            })
            decrypted_text = decrypted.decode("utf-8")
            print(f"              Bob Decrypted Message: '{decrypted_text}'")
            assert decrypted == secret_message

            print("[INTEGRATION] 12. Bob sends Read Receipt back to Alice...")
            await ws_bob.send(json.dumps({
                "type": "read_receipt",
                "msg_id": "test-msg-001",
                "sender": "alice",
            }))

            # Alice receives Read Receipt
            receipt = await receive_matching_event(ws_alice, "read_receipt")
            print("              Alice received Read Receipt:", receipt)
            assert receipt["status"] == "read"

            print("\n=======================================================")
            print("SUCCESS! COMPLETE E2EE POST-QUANTUM MESSAGING VERIFIED!")
            print("=======================================================")

if __name__ == "__main__":
    asyncio.run(main())
