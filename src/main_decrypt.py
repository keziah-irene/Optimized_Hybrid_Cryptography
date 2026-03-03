import json
import os
import time
from cryptography.hazmat.primitives import serialization
from crypto.ecdh import *
from crypto.hkdf import *
from crypto.aes_gcm_stream import decrypt_file_stream
from crypto.signature import *
from cloud.s3_download import download_file

BUCKET = "proposed-hybrid-crypto-bucket"

def main():

    print("\nDECRYPTION PROCESS STARTED")

    encrypted_file = "encrypted.bin"
    metadata_file = "metadata.json"

    # Download Timing
    start = time.perf_counter()
    download_file(BUCKET, "encrypted.bin", encrypted_file)
    download_file(BUCKET, "metadata.json", metadata_file)
    download_time = time.perf_counter() - start

    file_size = os.path.getsize(encrypted_file)
    file_size_mb = file_size / (1024 * 1024)

    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    KEYS_DIR = os.path.join(BASE_DIR, "keys")

    receiver_private = load_private_key(os.path.join(KEYS_DIR, "enc_private.pem"))
    signing_public = load_sign_public(os.path.join(KEYS_DIR, "sign_public.pem"))

    # Load Metadata
    with open(metadata_file, "r") as f:
        metadata = json.load(f)

    ephemeral_public = serialization.load_pem_public_key(
        metadata["ephemeral_public"].encode()
    )

    salt = bytes.fromhex(metadata["salt"])
    signature = bytes.fromhex(metadata["signature"])

    # Signature Verification
    with open(encrypted_file, "rb") as f:
        data = f.read()

    start = time.perf_counter()
    verify_signature(signing_public, signature, data)
    verify_time = time.perf_counter() - start

    # Key Exchange
    start = time.perf_counter()
    shared_secret = derive_shared_secret(receiver_private, ephemeral_public)
    key_exchange_time = time.perf_counter() - start

    # Key Derivation
    start = time.perf_counter()
    aes_key, _ = derive_aes_key(shared_secret, salt)
    key_derivation_time = time.perf_counter() - start

    unwrap_time = key_exchange_time + key_derivation_time

    # Decryption Timing
    start = time.perf_counter()
    decrypt_file_stream(encrypted_file, "decrypted_output", aes_key)
    decryption_time = time.perf_counter() - start

    decryption_throughput = file_size_mb / decryption_time

    print("\nDECRYPTION METRICS")  
    print(f"Download Time: {download_time:.6f} s")
    print(f"Unwrap Time: {unwrap_time:.6f} s")
    print(f"Decrypt Time: {decryption_time:.6f} s")
    print(f"Decryption Throughput: {decryption_throughput:.2f} MB/s")

if __name__ == "__main__":
    main()