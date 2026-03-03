from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def load_sign_private(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_sign_public(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())

def sign_data(private_key, data):
    return private_key.sign(data)

def verify_signature(public_key, signature, data):
    public_key.verify(signature, data)