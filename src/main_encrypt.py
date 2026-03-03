import os
import time
import json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto.ecdh import *
from crypto.hkdf import *
from crypto.aes_gcm_stream import encrypt_file_stream
from crypto.signature import *
from cloud.s3_multipart import multipart_upload

BUCKET = "proposed-hybrid-crypto-bucket"

def main(input_file):

    print("\nENCRYPTION PROCESS STARTED")

    file_size = os.path.getsize(input_file)
    file_size_mb = file_size / (1024 * 1024)

    receiver_public = load_public_key("keys/enc_public.pem")
    signing_private = load_sign_private("keys/sign_private.pem")

    # Key Generation Time
    start = time.perf_counter()
    eph_private, eph_public = generate_ephemeral_key()
    key_generation_time = time.perf_counter() - start

    # Wrap Time (ECDH + HKDF)
    start = time.perf_counter()
    shared_secret = derive_shared_secret(eph_private, receiver_public)
    aes_key, salt = derive_aes_key(shared_secret)
    wrap_time = time.perf_counter() - start

    encrypted_file = "encrypted.bin"


    # Pipeline Encrypt Time (Streaming + Disk I/O)
    start = time.perf_counter()
    encrypt_file_stream(input_file, encrypted_file, aes_key)
    encrypt_time = time.perf_counter() - start
    throughput = file_size_mb / encrypt_time

    # AES-GCM encryption time and throughput
    with open(input_file, "rb") as f:
        file_data = f.read()

    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)

    start = time.perf_counter()
    aesgcm.encrypt(nonce, file_data, None)
    pure_encrypt_time = time.perf_counter() - start

    pure_throughput = file_size_mb / pure_encrypt_time

    # Signature Timing
    with open(encrypted_file, "rb") as f:
        encrypted_data = f.read()

    start = time.perf_counter()
    signature = sign_data(signing_private, encrypted_data)
    signature_time = time.perf_counter() - start

    # Metadata
    metadata = {
        "ephemeral_public": eph_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode(),
        "salt": salt.hex(),
        "signature": signature.hex()
    }

    with open("metadata.json", "w") as f:
        json.dump(metadata, f)

    # Upload Time
    start = time.perf_counter()
    multipart_upload(encrypted_file, BUCKET, "encrypted.bin")
    multipart_upload("metadata.json", BUCKET, "metadata.json")
    upload_time = time.perf_counter() - start

    print("\nENCRYPTION METRICS")
    print(f"Key Generation Time: {key_generation_time:.6f} s")
    print(f"Wrap Time: {wrap_time:.6f} s")
    print(f"Encrypt Time: {pure_encrypt_time:.6f} s")
    print(f"Encryption Throughput: {pure_throughput:.2f} MB/s")
    print(f"Upload Time: {upload_time:.6f} s")
    print(f"Signature Generation Time: {signature_time:.6f} s")

if __name__ == "__main__":
    import sys
    main(sys.argv[1])