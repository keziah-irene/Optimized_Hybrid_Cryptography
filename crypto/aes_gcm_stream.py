from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import struct

CHUNK_SIZE = 8 * 1024 * 1024  # 8MB (much faster than 1MB)

def encrypt_file_stream(input_path, output_path, aes_key):
    aesgcm = AESGCM(aes_key)

    # Generate one base nonce
    base_nonce = os.urandom(8)
    counter = 0

    with open(input_path, "rb") as infile, open(output_path, "wb") as outfile:

        # Write base nonce once
        outfile.write(base_nonce)

        while True:
            chunk = infile.read(CHUNK_SIZE)
            if not chunk:
                break

            nonce = base_nonce + struct.pack(">I", counter)
            counter += 1

            ciphertext = aesgcm.encrypt(nonce, chunk, None)
            outfile.write(ciphertext)


def decrypt_file_stream(input_path, output_path, aes_key):
    aesgcm = AESGCM(aes_key)

    with open(input_path, "rb") as infile, open(output_path, "wb") as outfile:

        base_nonce = infile.read(8)
        counter = 0

        while True:
            chunk = infile.read(CHUNK_SIZE + 16)  # +16 for GCM tag
            if not chunk:
                break

            nonce = base_nonce + struct.pack(">I", counter)
            counter += 1

            plaintext = aesgcm.decrypt(nonce, chunk, None)
            outfile.write(plaintext)