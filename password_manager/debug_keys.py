# debug_keys.py (with detailed traceback)
import json, os, traceback
from crypto_utils import (
    load_vault,
    generate_keypair,
    encrypt_shared_entry,
    decrypt_shared_entry
)

# Load Alice's vault
alice_dir = input("Path to Alice's data folder (e.g., alice_data): ").strip()
alice_file = os.path.join(alice_dir, 'vault.enc')
alice_kf = os.path.join(alice_dir, 'creation.txt')
alice_pw = input("Alice's master password: ")

with open(alice_kf) as f:
    alice_key_data = bytes.fromhex(f.readlines()[-1].strip())
alice_vault = load_vault(alice_file, alice_pw, alice_key_data)

# Load Bob's vault
bob_dir = input("Path to Bob's data folder (e.g., bob_data): ").strip()
bob_file = os.path.join(bob_dir, 'vault.enc')
bob_kf = os.path.join(bob_dir, 'creation.txt')
bob_pw = input("Bob's master password: ")

with open(bob_kf) as f:
    bob_key_data = bytes.fromhex(f.readlines()[-1].strip())
bob_vault = load_vault(bob_file, bob_pw, bob_key_data)

print("\n--- Alice's public key (in vault):")
print(alice_vault['my_pub_key'])
print("\n--- Bob's public key (in vault):")
print(bob_vault['my_pub_key'])
print("\n--- Alice's contacts (Bob's key as stored):")
print(alice_vault.get('contacts', {}).get('Bob', 'Not found'))
print("\n--- Bob's contacts (Alice's key as stored):")
print(bob_vault.get('contacts', {}).get('Alice', 'Not found'))

# Test encryption/decryption using Bob's real public key directly
print("\n--- Test encryption/decryption ---")
test_msg = "test_secret_123"
try:
    enc = encrypt_shared_entry(
        test_msg,
        bob_vault['my_pub_key'],   # Bob's real public key
        alice_vault['my_priv_key']
    )
    print("Encrypted blob length:", len(enc))
    print("First 20 chars:", enc[:20])
    dec = decrypt_shared_entry(enc, bob_vault['my_priv_key'])
    print("Decrypted message:", dec)
    assert dec == test_msg
    print("SUCCESS: Encryption/Decryption works with direct keys.")
except Exception:
    print("FAILED with exception:")
    traceback.print_exc()