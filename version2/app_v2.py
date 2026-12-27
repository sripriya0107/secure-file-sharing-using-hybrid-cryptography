import streamlit as st
import io
import zipfile
import json
import os
import secrets
import hashlib
import requests
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


st.set_page_config(
    page_title="Secure File Sharing System",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ---------------- CUSTOM PROFESSIONAL STYLING ----------------

st.markdown("""
<style>
    .stApp {
        background-color: #FFFFFF;
        color: #172033;
    }

    [data-testid="stHeader"] {
        background-color: #FFFFFF;
    }

    [data-testid="stAppViewContainer"] {
        background-color: #FFFFFF;
    }

    .block-container {
        max-width: 1200px;
        padding-top: 2.5rem;
        padding-bottom: 3rem;
    }

    h1 {
        color: #142B4A !important;
        font-size: 2.25rem !important;
        font-weight: 750 !important;
        letter-spacing: -0.8px;
    }

    h2, h3 {
        color: #142B4A !important;
        font-weight: 650 !important;
    }

    p, label, .stMarkdown {
        color: #344054;
        font-size: 1rem;
        line-height: 1.65;
    }

    .subtitle {
        color: #667085;
        font-size: 1.05rem;
        margin-top: -10px;
        margin-bottom: 25px;
    }

    .section-card {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 12px;
        padding: 22px;
        margin-bottom: 20px;
    }

    .stTextInput input,
    .stSelectbox div[data-baseweb="select"],
    [data-testid="stFileUploader"] section {
        min-height: 55px;
        font-size: 1rem;
        border-radius: 8px;
    }

    [data-testid="stFileUploader"] {
        border-radius: 10px;
    }

    [data-testid="stFileUploader"] section {
        border: 1px dashed #94A3B8;
        background: #F8FAFC;
        padding: 18px;
    }

    .stButton > button {
        background-color: #1D4ED8;
        color: #FFFFFF;
        border: none;
        border-radius: 8px;
        min-height: 48px;
        padding: 0.65rem 1.4rem;
        font-size: 1rem;
        font-weight: 600;
        width: 100%;
    }

    .stButton > button:hover {
        background-color: #1E40AF;
        color: #FFFFFF;
        border: none;
    }

    .stDownloadButton > button {
        background-color: #FFFFFF;
        color: #1D4ED8;
        border: 1px solid #1D4ED8;
        border-radius: 8px;
        min-height: 46px;
        font-size: 1rem;
        font-weight: 600;
        width: 100%;
    }

    .stDownloadButton > button:hover {
        background-color: #EFF6FF;
        color: #1E40AF;
        border: 1px solid #1E40AF;
    }

    button[data-baseweb="tab"] {
        font-size: 1.05rem !important;
        font-weight: 600 !important;
        padding: 16px 22px !important;
    }

    [data-testid="stMetric"] {
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        padding: 18px;
    }

    [data-testid="stAlert"] {
        border-radius: 9px;
    }

    hr {
        border-color: #E2E8F0;
        margin-top: 28px;
        margin-bottom: 28px;
    }

    .footer {
        color: #667085;
        font-size: 0.9rem;
        text-align: center;
        padding-top: 20px;
    }
</style>
""", unsafe_allow_html=True)



# BUTTON_VISIBILITY_FIX
st.markdown("""
<style>

/* Primary buttons */
.stButton > button,
.stButton > button p,
.stButton > button span {
    color: #FFFFFF !important;
}

/* Download buttons */
.stDownloadButton > button,
.stDownloadButton > button p,
.stDownloadButton > button span {
    color: #1D4ED8 !important;
}

/* Success messages */
div[data-testid="stAlert"][kind="success"] {
    background-color: #ECFDF3 !important;
    border: 1px solid #A6F4C5 !important;
}
div[data-testid="stAlert"][kind="success"] p {
    color: #067647 !important;
}

/* Warning messages */
div[data-testid="stAlert"][kind="warning"] {
    background-color: #FFFAEB !important;
    border: 1px solid #FEDF89 !important;
}
div[data-testid="stAlert"][kind="warning"] p {
    color: #93370D !important;
}

/* Error messages */
div[data-testid="stAlert"][kind="error"] p {
    color: #B42318 !important;
}

/* Information messages */
div[data-testid="stAlert"][kind="info"] p {
    color: #175CD3 !important;
}

</style>
""", unsafe_allow_html=True)

# ---------------- CRYPTOGRAPHIC FUNCTIONS ----------------

def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return private_pem, public_pem


def encrypt_file(file_data, filename, public_pem):
    public_key = serialization.load_pem_public_key(public_pem)

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    encrypted_data = AESGCM(aes_key).encrypt(
        nonce,
        file_data,
        None
    )

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    metadata = {
        "filename": filename,
        "encryption": "AES-256-GCM",
        "key_encryption": "RSA-OAEP-SHA256",
        "created_at": datetime.now().isoformat(),
        "encrypted_file_sha256": hashlib.sha256(
            encrypted_data
        ).hexdigest()
    }

    output = io.BytesIO()

    with zipfile.ZipFile(
        output, "w", zipfile.ZIP_DEFLATED
    ) as archive:
        archive.writestr("encrypted_file.bin", encrypted_data)
        archive.writestr("encrypted_key.bin", encrypted_key)
        archive.writestr("nonce.bin", nonce)
        archive.writestr(
            "metadata.json",
            json.dumps(metadata, indent=4)
        )

    return output.getvalue(), metadata


def decrypt_file(package_data, private_pem):
    private_key = serialization.load_pem_private_key(
        private_pem,
        password=None
    )

    with zipfile.ZipFile(io.BytesIO(package_data), "r") as archive:
        encrypted_data = archive.read("encrypted_file.bin")
        encrypted_key = archive.read("encrypted_key.bin")
        nonce = archive.read("nonce.bin")
        metadata = json.loads(archive.read("metadata.json"))

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    original_data = AESGCM(aes_key).decrypt(
        nonce,
        encrypted_data,
        None
    )

    return original_data, metadata


# ---------------- APPLICATION HEADER ----------------

st.title("Secure File Sharing Using Hybrid Cryptography")

st.markdown(
    '<div class="subtitle">'
    'A secure file encryption and decryption platform using '
    'AES-256-GCM and RSA-2048 cryptography.'
    '</div>',
    unsafe_allow_html=True
)

st.markdown("""
<div class="section-card">
    <h3>System Overview</h3>
    <p>
        This application implements hybrid encryption by combining
        symmetric and asymmetric cryptographic techniques.
        Files are encrypted using AES-256-GCM, while the AES
        encryption key is protected using RSA-OAEP.
    </p>
</div>
""", unsafe_allow_html=True)


# ---------------- MAIN TABS ----------------

tab1, tab2, tab3, tab4 = st.tabs([
    "Key Generation",
    "File Encryption",
    "File Decryption",
    "Remote File Sharing"
])


# ---------------- TAB 1: KEY GENERATION ----------------

with tab1:
    st.header("RSA Key Generation")

    st.write(
        "Generate an RSA-2048 public and private key pair "
        "for the intended recipient."
    )

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    if st.button("Generate RSA Key Pair", key="generate"):
        private_pem, public_pem = generate_keys()

        st.session_state["private_pem"] = private_pem
        st.session_state["public_pem"] = public_pem

        st.success("RSA key pair generated successfully.")

    if "public_pem" in st.session_state:
        st.markdown("#### Generated Key Pair")

        col1, col2 = st.columns(2)

        with col1:
            st.download_button(
                "Download Public Key",
                st.session_state["public_pem"],
                file_name="public_key.pem",
                mime="application/x-pem-file"
            )

        with col2:
            st.download_button(
                "Download Private Key",
                st.session_state["private_pem"],
                file_name="private_key.pem",
                mime="application/x-pem-file"
            )

        st.warning(
            "Keep the private key confidential. Share only the "
            "public key with the sender."
        )

    st.markdown('</div>', unsafe_allow_html=True)


# ---------------- TAB 2: FILE ENCRYPTION ----------------

with tab2:
    st.header("Secure File Encryption")

    st.write(
        "Upload the recipient's public key and select the file "
        "that needs to be encrypted."
    )

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    public_upload = st.file_uploader(
        "Upload Recipient's Public Key",
        type=["pem"],
        key="encrypt_public"
    )

    file_upload = st.file_uploader(
        "Select File to Encrypt",
        key="original_file"
    )

    if st.button("Encrypt and Package File", key="encrypt"):
        if public_upload is None or file_upload is None:
            st.error("Please upload both the public key and the file.")
        else:
            try:
                package, metadata = encrypt_file(
                    file_upload.getvalue(),
                    file_upload.name,
                    public_upload.getvalue()
                )

                st.session_state["package"] = package
                st.session_state["metadata"] = metadata

                st.success("File encrypted successfully.")

                col1, col2 = st.columns(2)

                col1.metric("File Encryption", "AES-256-GCM")
                col2.metric("Key Protection", "RSA-OAEP")

                st.write("Original filename:", file_upload.name)
                st.write("Encrypted package size:", f"{len(package):,} bytes")

            except Exception as error:
                st.error("Encryption failed: " + str(error))

    if "package" in st.session_state:
        st.download_button(
            "Download Encrypted Package",
            st.session_state["package"],
            file_name="secure_file_package.zip",
            mime="application/zip"
        )

    st.markdown('</div>', unsafe_allow_html=True)


# ---------------- TAB 3: FILE DECRYPTION ----------------

with tab3:
    st.header("Secure File Decryption")

    st.write(
        "Upload the corresponding private key and encrypted "
        "package to recover the original file."
    )

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    private_upload = st.file_uploader(
        "Upload Recipient's Private Key",
        type=["pem"],
        key="decrypt_private"
    )

    package_upload = st.file_uploader(
        "Upload Encrypted ZIP Package",
        type=["zip"],
        key="encrypted_package"
    )

    if st.button("Decrypt and Recover File", key="decrypt"):
        if private_upload is None or package_upload is None:
            st.error(
                "Please upload both the private key and encrypted package."
            )
        else:
            try:
                original_data, metadata = decrypt_file(
                    package_upload.getvalue(),
                    private_upload.getvalue()
                )

                st.success("File decrypted successfully.")

                st.markdown("#### Recovery Information")

                col1, col2 = st.columns(2)

                col1.metric("Encryption Algorithm", metadata["encryption"])
                col2.metric("Recovered File Size", f"{len(original_data):,} bytes")

                st.write("Original filename:", metadata["filename"])

                st.download_button(
                    "Download Recovered Original File",
                    original_data,
                    file_name=metadata["filename"],
                    mime="application/octet-stream"
                )

            except Exception:
                st.error(
                    "Decryption failed. Verify that the private key "
                    "matches the recipient's public key and that "
                    "the encrypted package is valid."
                )

    st.markdown('</div>', unsafe_allow_html=True)



# ---------------- TAB 4: REMOTE FILE SHARING ----------------

with tab4:
    st.header("Secure Remote File Sharing")

    st.write(
        "Send an encrypted file directly to Tejaswini's laptop "
        "through the private Tailscale network."
    )

    receiver_url = "http://100.91.94.30:8001"
    expected_fingerprint = (
        "d5421659419b7976706c84e96db575ab"
        "224ff3c251ebc632ae609dc5ed2fdc45"
    )

    st.markdown('<div class="section-card">', unsafe_allow_html=True)

    st.success("Recipient device: Tejaswini (100.91.94.30)")
    st.caption("Connection: Private Tailscale network")

    remote_token = st.text_input(
        "Receiver authentication token",
        type="password",
        key="remote_transfer_token"
    )

    remote_file = st.file_uploader(
        "Choose a file to send",
        key="remote_file_upload"
    )

    if st.button("Send Securely", key="remote_send"):
        if not remote_token:
            st.error("Enter the receiver authentication token.")
        elif remote_file is None:
            st.error("Please select a file first.")
        elif len(remote_file.getvalue()) > 20 * 1024 * 1024:
            st.error("The test transfer limit is 20 MB.")
        else:
            try:
                with st.spinner("Connecting to recipient..."):
                    key_response = requests.get(
                        f"{receiver_url}/public-key",
                        timeout=15
                    )
                    key_response.raise_for_status()

                    public_pem = key_response.json()["public_key"].encode()

                    public_key = serialization.load_pem_public_key(
                        public_pem
                    )

                    actual_fingerprint = hashlib.sha256(
                        public_key.public_bytes(
                            encoding=serialization.Encoding.DER,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo
                        )
                    ).hexdigest()

                    if not secrets.compare_digest(
                        actual_fingerprint,
                        expected_fingerprint
                    ):
                        st.error(
                            "Recipient public-key fingerprint mismatch. "
                            "Transfer cancelled."
                        )
                    else:
                        package, metadata = encrypt_file(
                            remote_file.getvalue(),
                            remote_file.name,
                            public_pem
                        )

                        result = requests.post(
                            f"{receiver_url}/receive",
                            headers={
                                "Authorization": f"Bearer {remote_token}"
                            },
                            files={
                                "package": (
                                    "secure_file_package.zip",
                                    package,
                                    "application/zip"
                                )
                            },
                            timeout=60
                        )

                        if result.ok and result.json().get("success"):
                            st.success("File transferred and decrypted successfully!")
                            st.write("**File:**", remote_file.name)
                            st.write("**Recipient:** Tejaswini")
                            st.write("**Encryption:** AES-256-GCM + RSA-OAEP-SHA256")
                            st.write(
                                "**Saved at:**",
                                result.json().get("saved_location", "Recipient device")
                            )
                        else:
                            st.error(
                                f"Transfer failed ({result.status_code}): "
                                f"{result.text}"
                            )

            except requests.RequestException as error:
                st.error(f"Could not connect to the recipient: {error}")
            except Exception as error:
                st.error(f"Transfer failed: {error}")

    st.markdown('</div>', unsafe_allow_html=True)


# ---------------- SECURITY INFORMATION ----------------

st.divider()

st.header("Cryptographic Components")

col1, col2, col3 = st.columns(3)

with col1:
    st.markdown("### AES-256-GCM")
    st.write(
        "Symmetric encryption for protecting file contents "
        "and providing authenticated encryption."
    )

with col2:
    st.markdown("### RSA-2048")
    st.write(
        "Asymmetric cryptography for generating public and "
        "private key pairs."
    )

with col3:
    st.markdown("### RSA-OAEP")
    st.write(
        "Securely encrypts the AES key using the recipient's "
        "public key with SHA-256."
    )

st.divider()

st.markdown("""
<div class="footer">
    Secure File Sharing Using Hybrid Cryptography<br>
    Built using Python, Streamlit and the Cryptography library
</div>
""", unsafe_allow_html=True)
