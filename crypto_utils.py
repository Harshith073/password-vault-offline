"""
Encryption and decryption utilities using AES-256
"""
import base64
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


class CryptoManager:
    """Handles all encryption and decryption operations"""

    def __init__(self):
        self.backend = default_backend()

    def derive_key(self, master_password: str, salt: bytes) -> bytes:
        """
        Derive an encryption key from master password using PBKDF2

        Args:
            master_password: The master password
            salt: Salt for key derivation

        Returns:
            Derived encryption key
        """
        kdf = PBKDF2(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=self.backend
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
        return key

    def generate_salt(self) -> bytes:
        """Generate a random salt"""
        return os.urandom(16)

    def encrypt(self, data: str, key: bytes) -> str:
        """
        Encrypt data using Fernet (AES-128 in CBC mode)

        Args:
            data: Plain text to encrypt
            key: Encryption key

        Returns:
            Encrypted data as base64 string
        """
        f = Fernet(key)
        encrypted_data = f.encrypt(data.encode())
        return encrypted_data.decode()

    def decrypt(self, encrypted_data: str, key: bytes) -> str:
        """
        Decrypt data using Fernet

        Args:
            encrypted_data: Encrypted data as base64 string
            key: Decryption key

        Returns:
            Decrypted plain text
        """
        try:
            f = Fernet(key)
            decrypted_data = f.decrypt(encrypted_data.encode())
            return decrypted_data.decode()
        except Exception as e:
            raise ValueError("Decryption failed. Invalid password or corrupted data.") from e
