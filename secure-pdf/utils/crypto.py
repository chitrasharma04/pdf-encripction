# utils/crypto.py
# Handles all AES-256 encryption and decryption logic

import os
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# --- Constants ---
CHUNK_SIZE = 64 * 1024  # 64KB chunks for streaming large files
IV_SIZE = 16            # AES IV is always 16 bytes
KEY_SIZE = 32           # AES-256 uses a 32-byte (256-bit) key


def generate_key() -> bytes:
    """Generate a cryptographically secure random 256-bit key."""
    return os.urandom(KEY_SIZE)


def load_or_create_key(key_path: str) -> bytes:
    """
    Load the server's master encryption key from disk.
    If the key file doesn't exist, generate a new one and save it.
    This key is used to encrypt ALL uploaded files on the server.
    
    SECURITY NOTE: In production, store this key in an environment variable
    or a secrets manager (AWS KMS, HashiCorp Vault, etc.), NOT on disk.
    """
    if os.path.exists(key_path):
        with open(key_path, 'rb') as f:
            key = f.read()
        if len(key) != KEY_SIZE:
            raise ValueError("Corrupted encryption key file.")
        return key
    else:
        # First run: generate and save a new key
        key = generate_key()
        # Set restrictive permissions before writing (owner read-only)
        with open(key_path, 'wb') as f:
            f.write(key)
        os.chmod(key_path, 0o600)
        return key


def encrypt_file(input_path: str, output_path: str, key: bytes) -> None:
    """
    Encrypt a file using AES-256 in CBC mode with a random IV.
    
    File format of the .enc output:
    [16 bytes IV] [8 bytes original file size] [encrypted data (padded to 16 bytes)]
    
    Args:
        input_path: Path to the plaintext PDF
        output_path: Path where the encrypted .enc file will be saved
        key: 32-byte AES-256 key
    """
    # Generate a fresh random IV for every file (critical for security)
    iv = os.urandom(IV_SIZE)

    # Get original file size (needed to strip padding during decryption)
    original_size = os.path.getsize(input_path)

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()

    with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
        # Write IV at the start of the output file
        fout.write(iv)
        # Write original file size so we can trim padding later
        fout.write(struct.pack('<Q', original_size))  # 8 bytes, little-endian uint64

        # Encrypt the file in chunks
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break

            # If this is the last chunk and it's not a multiple of 16, pad it
            if len(chunk) % 16 != 0:
                padding_len = 16 - (len(chunk) % 16)
                chunk += b'\x00' * padding_len

            fout.write(encryptor.update(chunk))

        # Finalize the encryptor (handles any internal buffering)
        fout.write(encryptor.finalize())


def decrypt_file(input_path: str, output_path: str, key: bytes) -> None:
    """
    Decrypt an AES-256 CBC encrypted .enc file back to a readable PDF.
    
    Reads the IV and original size from the file header, then decrypts
    and trims any padding to restore the exact original file.
    
    Args:
        input_path: Path to the .enc encrypted file
        output_path: Path where the decrypted PDF will be saved
        key: 32-byte AES-256 key (must match the key used to encrypt)
    """
    with open(input_path, 'rb') as fin:
        # Read IV from the first 16 bytes
        iv = fin.read(IV_SIZE)
        if len(iv) != IV_SIZE:
            raise ValueError("Invalid encrypted file: missing IV.")

        # Read original file size from the next 8 bytes
        size_bytes = fin.read(8)
        if len(size_bytes) != 8:
            raise ValueError("Invalid encrypted file: missing size header.")
        original_size = struct.unpack('<Q', size_bytes)[0]

        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()

        bytes_written = 0
        with open(output_path, 'wb') as fout:
            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break

                decrypted_chunk = decryptor.update(chunk)

                # On the final write, trim any padding bytes
                if bytes_written + len(decrypted_chunk) >= original_size:
                    decrypted_chunk = decrypted_chunk[:original_size - bytes_written]

                fout.write(decrypted_chunk)
                bytes_written += len(decrypted_chunk)

            fout.write(decryptor.finalize())
