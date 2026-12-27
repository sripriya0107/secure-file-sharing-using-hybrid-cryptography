# Secure File Sharing Using Hybrid Cryptography

A Python-based secure file sharing application that combines **AES-256-GCM symmetric encryption** and **RSA-2048 asymmetric cryptography** to protect files during storage and remote transfer.

The project provides file encryption, decryption, RSA key generation, and remote file sharing through a private Tailscale network.

## Key Features

- **RSA-2048 Key Generation:** Generates public and private key pairs for secure key exchange.
- **AES-256-GCM Encryption:** Encrypts file contents using authenticated symmetric encryption.
- **RSA-OAEP Key Protection:** Encrypts the AES session key using the recipient's RSA public key with SHA-256.
- **Secure File Decryption:** Recovers the original file using the corresponding RSA private key.
- **Encrypted Package Generation:** Packages encrypted data, encrypted AES key, nonce, and metadata into a ZIP archive.
- **Public-Key Fingerprint Verification:** Uses SHA-256 fingerprints to verify the recipient's public key before remote transfer.
- **Remote File Sharing:** Transfers encrypted packages through a private Tailscale network.
- **Receiver Authentication:** Uses bearer-token authentication for remote transfer requests.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core implementation |
| Streamlit | Interactive user interface |
| FastAPI | Receiver-side API |
| AES-256-GCM | File encryption |
| RSA-2048 | Public/private key generation |
| RSA-OAEP with SHA-256 | AES key protection |
| SHA-256 | Public-key fingerprint verification |
| Tailscale | Private network connectivity |
| Requests | HTTP communication |
| Cryptography | Cryptographic operations |

## System Architecture

The system uses hybrid encryption to combine the efficiency of symmetric encryption with the secure key-exchange capabilities of asymmetric cryptography.

### Encryption Workflow

1. Generate an RSA-2048 public/private key pair.
2. Obtain the recipient's public key.
3. Generate a random 256-bit AES key.
4. Encrypt the selected file using AES-256-GCM with a 12-byte nonce.
5. Encrypt the AES key using the recipient's RSA public key with RSA-OAEP and SHA-256.
6. Package the encrypted file, encrypted AES key, nonce, and metadata into a ZIP archive.

### Decryption Workflow

1. Upload the encrypted ZIP package.
2. Provide the corresponding RSA private key.
3. Decrypt the AES key using RSA-OAEP.
4. Decrypt the file using AES-256-GCM.
5. Recover and download the original file.

### Remote File Sharing Workflow

1. The sender obtains the recipient's public key through the receiver API.
2. The sender verifies the public-key fingerprint using SHA-256.
3. The file is encrypted using AES-256-GCM.
4. The AES key is protected using RSA-OAEP.
5. The encrypted package is transferred through the private Tailscale network.
6. The receiver authenticates the request using a bearer token and processes the encrypted package.

## Encrypted Package Structure

Each encrypted ZIP package contains:

```text
secure_file_package.zip
│
├── encrypted_file.bin
├── encrypted_key.bin
├── nonce.bin
└── metadata.json
```

| File | Description |
|---|---|
| encrypted_file.bin | AES-256-GCM encrypted file |
| encrypted_key.bin | RSA-OAEP encrypted AES key |
| nonce.bin | Nonce used for AES-GCM |
| metadata.json | Original filename and encryption metadata |

## Project Structure

```text
secure-file-sharing/
│
├── app.py
├── sender.py
├── sample.txt
├── samplecns.txt
│
├── version2/
│   ├── app_v2.py
│   ├── app_v2_before_remote.py
│   └── remote_sender.py
│
├── backups/
│   └── working_version/
│       ├── app.py
│       └── sender.py
│
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/sripriya0107/secure-file-sharing-using-hybrid-cryptography.git
```

### 2. Navigate to the project directory

```bash
cd secure-file-sharing-using-hybrid-cryptography
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Ubuntu/Linux:

```bash
source venv/bin/activate
```

On Windows PowerShell:

```powershell
venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install streamlit cryptography requests
```

### 5. Run the Streamlit application

```bash
streamlit run version2/app_v2.py
```

The application will open in your browser.

## Remote Receiver Configuration

The remote-sharing functionality expects a separately running FastAPI receiver service.

The receiver must provide:

- `GET /public-key` — Returns the recipient's public key.
- `POST /receive` — Accepts the encrypted package and authenticates the sender.

Configure the receiver address, expected public-key fingerprint, and authentication token for your own environment before running remote transfers.

The receiver-side FastAPI implementation is maintained separately and is not included in the current repository files.

The remote sender can be run using:

```bash
python version2/remote_sender.py
```

## Security Considerations

- Never upload private RSA keys to GitHub.
- Never hardcode authentication tokens or passwords in source code.
- Share public keys only with intended communication partners.
- Verify public-key fingerprints before transferring files.
- Keep receiver authentication credentials confidential.
- Use a private network for remote communication.
- Configure device addresses and fingerprints for your own environment before deployment.

## Current Limitations

- The remote transfer implementation has a 20 MB test file-size limit.
- The remote receiver service must be configured and running separately.
- Remote network connectivity depends on Tailscale availability.
- The receiver endpoint and expected public-key fingerprint currently require environment-specific configuration.

## Future Enhancements

- Add a dedicated receiver-side FastAPI implementation to the repository.
- Introduce configurable environment-based settings.
- Add multi-user authentication and access control.
- Improve key management and secure key storage.
- Add transfer history and audit logging.
- Develop a deployment-ready interface for multiple users.

## Author

**Sripriya A H**

GitHub: [@sripriya0107](https://github.com/sripriya0107)

## Repository

[Secure File Sharing Using Hybrid Cryptography](https://github.com/sripriya0107/secure-file-sharing-using-hybrid-cryptography)
