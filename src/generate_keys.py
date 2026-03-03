import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Get project root directory
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KEYS_DIR = os.path.join(BASE_DIR, "keys")

# Ensure keys directory exists
os.makedirs(KEYS_DIR, exist_ok=True)

# Encryption key pair (ECDH)
enc_private = ec.generate_private_key(ec.SECP256R1())
enc_public = enc_private.public_key()

# Signing key pair
sign_private = Ed25519PrivateKey.generate()
sign_public = sign_private.public_key()

# Save encryption private key
with open(os.path.join(KEYS_DIR, "enc_private.pem"), "wb") as f:
    f.write(enc_private.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        NoEncryption()
    ))

# Save encryption public key
with open(os.path.join(KEYS_DIR, "enc_public.pem"), "wb") as f:
    f.write(enc_public.public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo
    ))

# Save signing private key
with open(os.path.join(KEYS_DIR, "sign_private.pem"), "wb") as f:
    f.write(sign_private.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        NoEncryption()
    ))

# Save signing public key
with open(os.path.join(KEYS_DIR, "sign_public.pem"), "wb") as f:
    f.write(sign_public.public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo
    ))

print("Keys generated successfully.")