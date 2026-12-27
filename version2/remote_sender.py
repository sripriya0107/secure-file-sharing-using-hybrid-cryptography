from getpass import getpass
import io
import json
import zipfile
import hashlib
import secrets
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RECEIVER = "http://100.91.94.30:8001"
TOKEN = getpass("Enter receiver authorization token: ").strip()


def main():
    print("\n=== SECURE REMOTE FILE TRANSFER ===")

    response = requests.get(f"{RECEIVER}/public-key", timeout=10)
    response.raise_for_status()

    public_pem = response.json()["public_key"].encode()
    public_key = serialization.load_pem_public_key(public_pem)

    fingerprint = hashlib.sha256(
        public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()

    print("\nRecipient public-key fingerprint:")
    print(fingerprint)

    expected = input("\nEnter the fingerprint verified with Tejaswini: ").strip().lower()

    if not secrets.compare_digest(fingerprint, expected):
        print("Fingerprint mismatch. Transfer cancelled.")
        return

    file_path = Path(input("\nEnter the full file path: ").strip().strip('"'))

    if not file_path.is_file():
        print("File not found.")
        return

    if file_path.stat().st_size > 20 * 1024 * 1024:
        print("File exceeds the 20 MB test limit.")
        return

    file_data = file_path.read_bytes()

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    encrypted_file = AESGCM(aes_key).encrypt(nonce, file_data, None)

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    metadata = {
        "filename": file_path.name,
        "encryption": "AES-256-GCM",
        "key_encryption": "RSA-OAEP-SHA256"
    }

    package = io.BytesIO()

    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("encrypted_file.bin", encrypted_file)
        archive.writestr("encrypted_key.bin", encrypted_key)
        archive.writestr("nonce.bin", nonce)
        archive.writestr("metadata.json", json.dumps(metadata))

    print("\nUploading encrypted package...")

    result = requests.post(
        f"{RECEIVER}/receive",
        headers={"Authorization": f"Bearer {TOKEN}"},
        files={
            "package": (
                "secure_file_package.zip",
                package.getvalue(),
                "application/zip"
            )
        },
        timeout=60
    )

    if result.ok:
        print("\nTRANSFER SUCCESSFUL!")
        print(result.json())
    else:
        print("\nTRANSFER FAILED!")
        print(result.status_code, result.text)


if __name__ == "__main__":
    main()
