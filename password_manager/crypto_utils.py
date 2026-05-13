# crypto_utils.py
"""
Cryptographic utilities for the Two‑Factor Password Manager.
- Argon2id key derivation (with keyfile as associated data)
- AES‑256‑GCM vault encryption
- X25519 ECIES sharing
- Have‑I‑Been‑Pwned k‑anonymity breach check
"""

import os
import json
import hashlib
import requests

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization, hashes


# 1. Key Derivation

def derive_key(master_password: str, salt: bytes, keyfile_data: bytes = None) -> bytes:
    """
    Derive a 256‑bit key from a master password, a random salt,
    and an optional keyfile (associated data).
    Without the correct keyfile, the same password yields a completely different key.
    """
    kdf = Argon2id(
        salt=salt,
        length=32,                 # AES‑256 key size
        iterations=3,              # low for a demo; raise to 10+ in real use
        lanes=4,                   # parallelism (threads)
        memory_cost=65536,         # 64 MB
        ad=keyfile_data,           # binds the key to the keyfile
    )
    return kdf.derive(master_password.encode())


# 2. Vault Encryption / Decryption (AES‑256‑GCM)

def encrypt_vault(data: dict, key: bytes) -> bytes:
    """
    Encrypt a Python dict (vault) with AES‑256‑GCM.
    Returns:  nonce (12 bytes) || ciphertext (includes auth tag)
    """
    plaintext = json.dumps(data).encode()
    nonce = os.urandom(12)                       # fresh nonce each encryption
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext

def decrypt_vault(encrypted_data: bytes, key: bytes) -> dict:
    """
    Decrypt bytes (nonce + ciphertext) back to a dict.
    Raises InvalidTag if the key or ciphertext is tampered with.
    """
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext)


# 3. Vault File I/O 
def load_vault(filepath: str, master_password: str, keyfile_data: bytes) -> dict:
    """
    Load and decrypt a vault from disk.
    File format:  salt (16 bytes) || encrypted_data (nonce + ciphertext)
    """
    with open(filepath, 'rb') as f:
        data = f.read()
    salt = data[:16]
    encrypted = data[16:]
    key = derive_key(master_password, salt, keyfile_data)
    return decrypt_vault(encrypted, key)

def save_vault(filepath: str, vault: dict, master_password: str, keyfile_data: bytes):
    """
    Encrypt the vault and write it to disk.
    A new random salt is generated on every save, so the same vault
    always produces a different ciphertext (even with the same password).
    """
    salt = os.urandom(16)
    key = derive_key(master_password, salt, keyfile_data)
    encrypted = encrypt_vault(vault, key)
    with open(filepath, 'wb') as f:
        f.write(salt + encrypted)


# 4. Secure Sharing (X25519 ECIES scheme)
def generate_keypair() -> tuple:
    """
    Generate a Curve25519 key pair for identity.
    Returns (private_hex, public_hex) – both strings of hex characters.
    """
    private = X25519PrivateKey.generate()
    public = private.public_key()

    priv_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_bytes = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return priv_bytes.hex(), pub_bytes.hex()

def encrypt_shared_entry(plaintext: str,
                         recipient_pub_hex: str,
                         sender_priv_hex: str) -> str:
    """
    Encrypt a password so that only the holder of the recipient's private key
    can decrypt it. Uses an ephemeral key pair for forward secrecy.

    Returns a hex string containing:
      ephemeral public key (32 bytes) || nonce (12 bytes) || ciphertext.
    """
    recipient_pub = X25519PublicKey.from_public_bytes(
        bytes.fromhex(recipient_pub_hex)
    )
    sender_priv = X25519PrivateKey.from_private_bytes(
        bytes.fromhex(sender_priv_hex)
    )

    # Ephemeral key pair – ensures forward secrecy
    ephemeral_priv = X25519PrivateKey.generate()
    ephemeral_pub = ephemeral_priv.public_key()

    # ECDH shared secret
    shared_key = ephemeral_priv.exchange(recipient_pub)

    # Derive a symmetric encryption key from the shared secret using HKDF
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'password-sharing',
    ).derive(shared_key)

    aesgcm = AESGCM(derived)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)

    # Serialize: ephemeral pub (32) + nonce (12) + ciphertext
    result = (
        ephemeral_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        ) +
        nonce +
        ciphertext
    )
    return result.hex()

def decrypt_shared_entry(encrypted_hex: str, recipient_priv_hex: str) -> str:
    """
    Decrypt a shared entry (from `encrypt_shared_entry`) using the recipient's
    private key. Returns the original plaintext string.
    """
    data = bytes.fromhex(encrypted_hex)
    ephemeral_pub_bytes = data[:32]
    nonce = data[32:44]
    ciphertext = data[44:]

    ephemeral_pub = X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
    recip_priv = X25519PrivateKey.from_private_bytes(
        bytes.fromhex(recipient_priv_hex)
    )

    # Recompute the same shared secret
    shared_key = recip_priv.exchange(ephemeral_pub)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'password-sharing',
    ).derive(shared_key)

    aesgcm = AESGCM(derived)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()


# 5. Breach Detection (Have I Been Pwned - k‑anonymity)

def check_password_pwned(password: str) -> int:
    """
    Check if a password appears in the Have‑I‑Been‑Pwned database.
    Uses k‑anonymity: only the first 5 characters of the SHA‑1 hash are sent.
    Returns the number of times the password has been seen in breaches
    (0 if not found).
    Raises an exception if the API is unreachable.
    """
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp = requests.get(url, timeout=10)
    if resp.status_code != 200:
        raise ConnectionError("Could not reach Have I Been Pwned API")

    for line in resp.text.splitlines():
        # Each line looks like: 0011A7…:12345
        hash_suffix, count_str = line.split(':')
        if hash_suffix == suffix:
            return int(count_str)

    return 0