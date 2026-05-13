# server.py
"""
Multi‑user mock cloud server for the Two‑Factor Password Manager.
Stores encrypted vault files in a folder, keyed by vault ID.
The server is completely unaware of any keys or passwords.
"""

from flask import Flask, request, send_file
import os

app = Flask(__name__)
VAULT_DIR = 'cloud_vaults'

# Create storage directory on startup
os.makedirs(VAULT_DIR, exist_ok=True)

def vault_path(vault_id: str) -> str:
    # Basic sanitisation: only allow hex characters
    if not vault_id.isalnum() or len(vault_id) > 64:
        raise ValueError("Invalid vault ID")
    return os.path.join(VAULT_DIR, f'{vault_id}.enc')

@app.route('/upload/<vault_id>', methods=['PUT'])
def upload(vault_id):
    """Accept an encrypted vault for a specific vault ID."""
    try:
        path = vault_path(vault_id)
    except ValueError:
        return 'Invalid vault ID', 400
    with open(path, 'wb') as f:
        f.write(request.data)
    return 'OK', 200

@app.route('/download/<vault_id>', methods=['GET'])
def download(vault_id):
    """Return the encrypted vault for the given ID, if it exists."""
    try:
        path = vault_path(vault_id)
    except ValueError:
        return 'Invalid vault ID', 400
    if os.path.exists(path):
        return send_file(path, mimetype='application/octet-stream')
    return 'Vault not found', 404

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)