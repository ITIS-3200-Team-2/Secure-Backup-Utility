import os
import argparse
from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

load_dotenv()
HARDCODE_KEY = b"0123456789abcdef" # 16 bytes, used for ecb
NONCE_SIZE = 12 # 96 bit, for gcm

def get_gcmkey() -> bytes:
    hex_key = os.getenv("GCMKEY")
    if not hex_key:
        raise ValueError("GCMKEY is not set in .env, please add a hex key.")
    key = bytes.fromhex(hex_key.strip())
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    return key


def ecb_encryption (data: bytes) -> bytes:
    pad = padding.PKCS7(128).padder()
    pad_data = pad.update(data) + pad.finalize()

    enc = Cipher(algorithms.AES(HARDCODE_KEY), modes.ECB()).encryptor()
    return enc.update(pad_data) + enc.finalize()


def ecb_decryption(data: bytes):
    dec = Cipher(algorithms.AES(HARDCODE_KEY), modes.ECB()).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def gcm_encryption(data: bytes, key: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    gcm = AESGCM(key)

    ciphertext = gcm.encrypt(nonce, data, None)
    return nonce + ciphertext


def gcm_decryption(data: bytes, key: bytes):
    nonce = data[:NONCE_SIZE]
    ciphertext = data[NONCE_SIZE:]
    gcm = AESGCM(key)
    return gcm.decrypt(nonce, ciphertext, None)


def new_backup(key: bytes, input_path: str, output_path: str):
    with open(input_path, "rb") as f:
        plaintext = f.read()
    encrypted = gcm_encryption(plaintext, key)
    with open(output_path, "wb") as f:
        f.write(encrypted)


def decrypt_new_backup(key: bytes, input_path: str, output_path: str):
    with open(input_path, "rb") as f:
        encrypted = f.read()
    plaintext = gcm_decryption(encrypted, key)
    with open(output_path, "wb") as f:
        f.write(plaintext)


def old_backup(input_path: str, output_path: str):
    with open(input_path, "rb") as f:
        plaintext = f.read()
    encrypted = ecb_encryption(plaintext)
    with open(output_path, "wb") as f:
        f.write(encrypted)


def decrypt_old_backup(input_path: str, output_path: str):
    with open(input_path, "rb") as f:
        encrypted = f.read()
    plaintext = ecb_decryption(encrypted)
    with open(output_path, "wb") as f:
        f.write(plaintext)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_file")
    parser.add_argument("output_file", nargs="?")

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--old", action="store_true", help="Use AES-ECB.")
    mode_group.add_argument("--new", action="store_true", help="Use AES-GCM.")

    ed_group = parser.add_mutually_exclusive_group(required=True)
    ed_group.add_argument("--enc", action="store_true", help="Encryption.")
    ed_group.add_argument("--dec", action="store_true", help="Decryption.")

    args = parser.parse_args()
    input_file = args.input_file
    output_file = args.output_file
    if not output_file: output_file = "out_" + input_file

    if args.old:
        if args.dec:
            decrypt_old_backup(input_file, output_file)
            print(f"{input_file} has been decrypted to {output_file}")
            return
        
        old_backup(input_file, output_file)
    else:
        key = get_gcmkey()
        if args.dec:
            decrypt_new_backup(key, input_file, output_file)
            print(f"{input_file} has been decrypted to {output_file}")
            return
        
        new_backup(key, input_file, output_file)
    print(f"{input_file} has been backed up to {output_file}")


if __name__ == "__main__":
    main()
