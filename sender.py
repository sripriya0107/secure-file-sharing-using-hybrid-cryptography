import io
import json
import zipfile
import hashlib
import os
from pathlib import Path
from getpass import getpass

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def fingerprint(public_key):
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


print("\n========== SECURE FILE SHARING SENDER ==========\n")

base_url = input("Enter your teammate's Cloudflare URL: ").strip().rstrip("/")
token = getpass("Enter the receiver authorization token: ").strip()
file_path = Path(
    input("Enter the full path of the file to send: ").strip().strip('"')
).expanduser()

if not base_url.startswith("https://"):
    raise SystemExit("Please enter the complete HTTPS Cloudflare URL.")

if not file_path.is_file():
    raise SystemExit("File not found. Check the file path and try again.")

if file_path.stat().st_size > 24 * 1024 * 1024:
    raise SystemExit("Choose a file smaller than 24 MB.")

print("\nFetching recipient public key...")

try:
    response = requests.get(base_url + "/public-key", timeout=20)
    response.raise_for_status()
    public_key_pem = response.json()["public_key"].encode("utf-8")
    recipient_public_key = serialization.load_pem_public_key(public_key_pem)
except Exception as error:
    raise SystemExit(f"Could not retrieve recipient public key: {error}")

actual_fingerprint = fingerprint(recipient_public_key)

print("\nRecipient public-key fingerprint:")
print(actual_fingerprint)

expected_fingerprint = input(
    "\nEnter the fingerprint your teammate communicated separately: "
).strip().lower().replace(":", "").replace(" ", "")

if actual_fingerprint.lower() != expected_fingerprint:
    raise SystemExit("FINGERPRINT MISMATCH. File was NOT sent.")

print("\nFingerprint verified. Encrypting file...")

original_data = file_path.read_bytes()
aes_key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)

encrypted_file = AESGCM(aes_key).encrypt(nonce, original_data, None)

encrypted_key = recipient_public_key.encrypt(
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

package_buffer = io.BytesIO()

with zipfile.ZipFile(package_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("encrypted_file.bin", encrypted_file)
    archive.writestr("encrypted_key.bin", encrypted_key)
    archive.writestr("nonce.bin", nonce)
    archive.writestr("metadata.json", json.dumps(metadata))

package_buffer.seek(0)

print("Encryption complete.")
print("Uploading encrypted package...")

try:
    upload_response = requests.post(
        base_url + "/receive",
        headers={"Authorization": f"Bearer {token}"},
        files={
            "package": (
                "secure_file_package.zip",
                package_buffer.getvalue(),
                "application/zip"
            )
        },
        timeout=120
    )

    if upload_response.status_code == 200:
        result = upload_response.json()
        print("\n========== TRANSFER SUCCESSFUL ==========")
        print("File:", result["filename"])
        print("Encryption:", result["encryption"])
        print("Recipient saved the decrypted file at:", result["saved_location"])
    else:
        print("\nTransfer failed.")
        print("HTTP status:", upload_response.status_code)
        print("Response:", upload_response.text)

except requests.RequestException as error:
    print("\nNetwork or upload error:", error)

