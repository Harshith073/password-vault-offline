"""
Database manager for storing encrypted credentials
"""
import sqlite3
import os
from typing import List, Tuple, Optional
from datetime import datetime


class DatabaseManager:
    """Manages SQLite database operations for password storage"""

    def __init__(self, db_path: str = "passwords.db"):
        """
        Initialize database manager

        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self.init_database()

    def init_database(self):
        """Initialize database tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Create master password table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS master (
                id INTEGER PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
        ''')

        # Create credentials table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                url TEXT,
                notes TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        ''')

        conn.commit()
        conn.close()

    def set_master_password(self, password_hash: str, salt: bytes) -> bool:
        """
        Set or update master password

        Args:
            password_hash: Hashed master password
            salt: Salt used for key derivation

        Returns:
            True if successful
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Check if master password exists
        cursor.execute("SELECT id FROM master WHERE id = 1")
        exists = cursor.fetchone()

        created_at = datetime.now().isoformat()

        if exists:
            cursor.execute(
                "UPDATE master SET password_hash = ?, salt = ?, created_at = ? WHERE id = 1",
                (password_hash, salt, created_at)
            )
        else:
            cursor.execute(
                "INSERT INTO master (id, password_hash, salt, created_at) VALUES (1, ?, ?, ?)",
                (password_hash, salt, created_at)
            )

        conn.commit()
        conn.close()
        return True

    def get_master_credentials(self) -> Optional[Tuple[str, bytes]]:
        """
        Get master password hash and salt

        Returns:
            Tuple of (password_hash, salt) or None if not set
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("SELECT password_hash, salt FROM master WHERE id = 1")
        result = cursor.fetchone()

        conn.close()
        return result

    def add_credential(self, service: str, username: str, password: str,
                      url: str = "", notes: str = "") -> int:
        """
        Add a new credential entry

        Args:
            service: Service name
            username: Username
            password: Encrypted password
            url: Optional URL
            notes: Optional notes

        Returns:
            ID of inserted record
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now().isoformat()

        cursor.execute(
            """INSERT INTO credentials (service, username, password, url, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (service, username, password, url, notes, now, now)
        )

        credential_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return credential_id

    def update_credential(self, credential_id: int, service: str, username: str,
                         password: str, url: str = "", notes: str = "") -> bool:
        """
        Update an existing credential

        Args:
            credential_id: ID of credential to update
            service: Service name
            username: Username
            password: Encrypted password
            url: Optional URL
            notes: Optional notes

        Returns:
            True if successful
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now().isoformat()

        cursor.execute(
            """UPDATE credentials
               SET service = ?, username = ?, password = ?, url = ?, notes = ?, updated_at = ?
               WHERE id = ?""",
            (service, username, password, url, notes, now, credential_id)
        )

        conn.commit()
        conn.close()
        return True

    def delete_credential(self, credential_id: int) -> bool:
        """
        Delete a credential

        Args:
            credential_id: ID of credential to delete

        Returns:
            True if successful
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("DELETE FROM credentials WHERE id = ?", (credential_id,))

        conn.commit()
        conn.close()
        return True

    def get_all_credentials(self) -> List[Tuple]:
        """
        Get all credentials

        Returns:
            List of credential tuples (id, service, username, password, url, notes, created_at, updated_at)
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id, service, username, password, url, notes, created_at, updated_at FROM credentials ORDER BY service"
        )
        credentials = cursor.fetchall()

        conn.close()
        return credentials

    def search_credentials(self, query: str) -> List[Tuple]:
        """
        Search credentials by service name or username

        Args:
            query: Search query

        Returns:
            List of matching credential tuples
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        search_pattern = f"%{query}%"
        cursor.execute(
            """SELECT id, service, username, password, url, notes, created_at, updated_at
               FROM credentials
               WHERE service LIKE ? OR username LIKE ?
               ORDER BY service""",
            (search_pattern, search_pattern)
        )
        credentials = cursor.fetchall()

        conn.close()
        return credentials

    def get_credential_by_id(self, credential_id: int) -> Optional[Tuple]:
        """
        Get a specific credential by ID

        Args:
            credential_id: ID of credential

        Returns:
            Credential tuple or None if not found
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id, service, username, password, url, notes, created_at, updated_at FROM credentials WHERE id = ?",
            (credential_id,)
        )
        credential = cursor.fetchone()

        conn.close()
        return credential
