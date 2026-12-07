"""
TernaryMessanger (TM) Cryptographic Subsystem
Powered by TernaryShield-V2 (Radix-3 Balanced Ternary Post-Quantum Cryptography)
Polygonal Research & Development Lab Pvt Ltd
"""

import os
import ctypes
import hashlib
import base64
import json
from pathlib import Path
from typing import Tuple, Dict, Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

SO_PATH = Path(__file__).parent / "libternaryshield_v2.so"

# Domain separation constants
TM_HKDF_SALT = b"TernaryMessanger-V2-AEAD-Salt"
TM_HKDF_INFO = b"TM-AES-256-GCM-Session-Key"
PUBLIC_KEY_SIZE = 6144  # A[3][3] + b[3] polynomials: 9*512 + 3*512 = 6144 bytes
CIPHERTEXT_SIZE = 2112  # u[3] + v + kh_tag: 3*512 + 512 + 4 = 2052 bytes aligned to 2112

class TernaryShieldCore:
    _instance: Optional["TernaryShieldCore"] = None

    def __init__(self, lib_path: Optional[str] = None):
        target_path = Path(lib_path) if lib_path else SO_PATH
        if not target_path.exists():
            raise FileNotFoundError(f"TernaryShield-V2 shared library not found: {target_path}")

        self.lib = ctypes.CDLL(str(target_path))
        self._bind()
        self.lib.ts_init()

        self.ctx_bytes = self.lib.ts_ctx_bytes()
        self.ct_bytes = self.lib.ts_ct_bytes()

    def _bind(self):
        self.lib.ts_init.restype = None
        self.lib.ts_init.argtypes = []

        self.lib.ts_ctx_bytes.restype = ctypes.c_int
        self.lib.ts_ctx_bytes.argtypes = []

        self.lib.ts_ct_bytes.restype = ctypes.c_int
        self.lib.ts_ct_bytes.argtypes = []

        self.lib.ts_ctx_alloc.restype = ctypes.c_void_p
        self.lib.ts_ctx_alloc.argtypes = []

        self.lib.ts_ctx_free.restype = None
        self.lib.ts_ctx_free.argtypes = [ctypes.c_void_p]

        self.lib.ts_ct_alloc.restype = ctypes.c_void_p
        self.lib.ts_ct_alloc.argtypes = []

        self.lib.ts_ct_free.restype = None
        self.lib.ts_ct_free.argtypes = [ctypes.c_void_p]

        self.lib.ts_keygen.restype = ctypes.c_uint64
        self.lib.ts_keygen.argtypes = [ctypes.c_void_p, ctypes.c_uint64]

        self.lib.ts_encaps.restype = ctypes.c_uint64
        self.lib.ts_encaps.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]

        self.lib.ts_decaps.restype = ctypes.c_uint64
        self.lib.ts_decaps.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]

    @classmethod
    def get_instance(cls) -> "TernaryShieldCore":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

class KeyPair:
    """Represents a TernaryShield-V2 keypair (Public Key + Full Private Context)"""
    def __init__(self, public_key: bytes, private_context: bytes):
        self.public_key = public_key
        self.private_context = private_context

    @property
    def fingerprint(self) -> str:
        """Computes human-verifiable security number / fingerprint"""
        digest = hashlib.sha256(self.public_key).hexdigest().upper()
        # Format as groups of 4: TS2-XXXX-XXXX-XXXX-XXXX
        chunks = [digest[i:i+4] for i in range(0, 16, 4)]
        return f"TS2-{''.join(chunks)}"

    def export_public_b64(self) -> str:
        return base64.b64encode(self.public_key).decode("ascii")

    def export_private_b64(self) -> str:
        return base64.b64encode(self.private_context).decode("ascii")

    @classmethod
    def from_b64(cls, public_b64: str, private_b64: str) -> "KeyPair":
        return cls(
            public_key=base64.b64decode(public_b64),
            private_context=base64.b64decode(private_b64),
        )

def generate_keypair(seed: Optional[int] = None) -> KeyPair:
    """Generates a fresh TernaryShield-V2 Post-Quantum KeyPair"""
    core = TernaryShieldCore.get_instance()
    ctx_ptr = core.lib.ts_ctx_alloc()
    if not ctx_ptr:
        raise MemoryError("Failed to allocate memory for TernaryShield context")

    try:
        prng_seed = seed if seed is not None else int.from_bytes(os.urandom(8), "big")
        core.lib.ts_keygen(ctx_ptr, ctypes.c_uint64(prng_seed))

        # Copy context bytes
        full_ctx_bytes = ctypes.string_at(ctx_ptr, core.ctx_bytes)
        # Public key is the first 6144 bytes (A[3][3] + b[3])
        public_key_bytes = full_ctx_bytes[:PUBLIC_KEY_SIZE]

        return KeyPair(public_key=public_key_bytes, private_context=full_ctx_bytes)
    finally:
        core.lib.ts_ctx_free(ctx_ptr)

def encapsulate(recipient_public_key: bytes) -> Tuple[bytes, bytes]:
    """
    Encapsulates a shared secret for the given recipient public key.
    Returns (shared_secret_32: bytes, ciphertext_2112: bytes)
    """
    if len(recipient_public_key) < PUBLIC_KEY_SIZE:
        raise ValueError(f"Invalid public key length: expected {PUBLIC_KEY_SIZE}, got {len(recipient_public_key)}")

    core = TernaryShieldCore.get_instance()
    ctx_ptr = core.lib.ts_ctx_alloc()
    ct_ptr = core.lib.ts_ct_alloc()
    if not ctx_ptr or not ct_ptr:
        if ctx_ptr: core.lib.ts_ctx_free(ctx_ptr)
        if ct_ptr: core.lib.ts_ct_free(ct_ptr)
        raise MemoryError("Allocation failed")

    try:
        # Zero full context and copy recipient public key into A and b fields
        ctypes.memset(ctx_ptr, 0, core.ctx_bytes)
        ctypes.memmove(ctx_ptr, recipient_public_key[:PUBLIC_KEY_SIZE], PUBLIC_KEY_SIZE)

        msg32 = os.urandom(32)
        c_msg = (ctypes.c_uint8 * 32).from_buffer_copy(msg32)
        c_ss = (ctypes.c_uint8 * 32)()

        core.lib.ts_encaps(ct_ptr, ctypes.byref(c_ss), ctypes.byref(c_msg), ctx_ptr)

        shared_secret = bytes(c_ss)
        ciphertext = ctypes.string_at(ct_ptr, core.ct_bytes)
        return shared_secret, ciphertext
    finally:
        core.lib.ts_ctx_free(ctx_ptr)
        core.lib.ts_ct_free(ct_ptr)

def decapsulate(ciphertext: bytes, recipient_private_context: bytes, use_mobius: bool = True) -> bytes:
    """
    Decapsulates the shared secret using recipient's private context.
    Returns shared_secret_32: bytes
    """
    core = TernaryShieldCore.get_instance()
    if len(ciphertext) != core.ct_bytes:
        raise ValueError(f"Invalid ciphertext length: expected {core.ct_bytes}, got {len(ciphertext)}")
    if len(recipient_private_context) != core.ctx_bytes:
        raise ValueError(f"Invalid context length: expected {core.ctx_bytes}, got {len(recipient_private_context)}")

    ctx_ptr = core.lib.ts_ctx_alloc()
    ct_ptr = core.lib.ts_ct_alloc()
    if not ctx_ptr or not ct_ptr:
        if ctx_ptr: core.lib.ts_ctx_free(ctx_ptr)
        if ct_ptr: core.lib.ts_ct_free(ct_ptr)
        raise MemoryError("Allocation failed")

    try:
        ctypes.memmove(ctx_ptr, recipient_private_context, core.ctx_bytes)
        ctypes.memmove(ct_ptr, ciphertext, core.ct_bytes)

        c_ss = (ctypes.c_uint8 * 32)()
        mode = 1 if use_mobius else 0
        core.lib.ts_decaps(ctypes.byref(c_ss), ct_ptr, ctx_ptr, mode)
        return bytes(c_ss)
    finally:
        core.lib.ts_ctx_free(ctx_ptr)
        core.lib.ts_ct_free(ct_ptr)

def derive_aead_key(shared_secret: bytes, salt: bytes = TM_HKDF_SALT, info: bytes = TM_HKDF_INFO) -> bytes:
    """Derives a 256-bit AES-GCM symmetric key from the PQC shared secret via HKDF-SHA256"""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(shared_secret)

def encrypt_message(
    shared_secret: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> Dict[str, str]:
    """
    Encrypts plaintext with AES-256-GCM using key derived from PQC shared secret.
    Returns { 'iv': base64, 'ciphertext': base64 }
    """
    aes_key = derive_aead_key(shared_secret)
    iv = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    # Encrypt appends the 16-byte GCM authentication tag to ciphertext
    ct_with_tag = aesgcm.encrypt(iv, plaintext, aad)

    return {
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ct_with_tag).decode("ascii"),
    }

def decrypt_message(
    shared_secret: bytes,
    encrypted_payload: Dict[str, str],
    aad: bytes = b"",
) -> bytes:
    """
    Decrypts AES-256-GCM encrypted payload.
    Raises InvalidTag if tampered or corrupt.
    """
    aes_key = derive_aead_key(shared_secret)
    iv = base64.b64decode(encrypted_payload["iv"])
    ct_with_tag = base64.b64decode(encrypted_payload["ciphertext"])
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(iv, ct_with_tag, aad)
