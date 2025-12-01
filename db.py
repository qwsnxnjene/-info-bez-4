"""
Database module for challenge-response authentication system.
Uses SQLite with two tables: users and challenges.
"""

import sqlite3
import os
import hashlib
import secrets
import time
from datetime import datetime, timedelta


DB_PATH = 'auth.db'
CHALLENGE_EXPIRY_SECONDS = 20


def get_connection():
    """Get database connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database with required tables."""
    conn = get_connection()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            pass_hash TEXT NOT NULL
        )
    ''')
    
    # Create challenges table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ch_hash TEXT UNIQUE NOT NULL,
            login TEXT NOT NULL,
            expires REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (login) REFERENCES users(login)
        )
    ''')
    
    conn.commit()
    conn.close()


def sha1_hash(data):
    """Compute SHA1 hash of data."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha1(data).hexdigest()


def register_user(login, password):
    """
    Register a new user.
    Returns (success, message).
    """
    conn = get_connection()
    cursor = conn.cursor()
    
    try:
        pass_hash = sha1_hash(password)
        cursor.execute('INSERT INTO users (login, pass_hash) VALUES (?, ?)', 
                      (login, pass_hash))
        conn.commit()
        return True, f"User '{login}' registered successfully"
    except sqlite3.IntegrityError:
        return False, f"User '{login}' already exists"
    finally:
        conn.close()


def get_user(login):
    """Get user by login. Returns dict or None."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE login = ?', (login,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


MAX_CHALLENGE_RETRIES = 3


def create_challenge(login, _retry_count=0):
    """
    Create a new authentication challenge for user.
    Returns (ch_hash, expires) or (None, error_message).
    """
    # Check if user exists
    user = get_user(login)
    if not user:
        return None, "User not found"
    
    # Deactivate previous challenges for this user
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('UPDATE challenges SET active = 0 WHERE login = ?', (login,))
    
    # Generate random 128-bit challenge
    random_bytes = secrets.token_bytes(16)  # 128 bits = 16 bytes
    ch_hash = sha1_hash(random_bytes)
    
    # Set expiration time (current time + 20 seconds)
    expires = time.time() + CHALLENGE_EXPIRY_SECONDS
    
    try:
        cursor.execute('''
            INSERT INTO challenges (ch_hash, login, expires, active) 
            VALUES (?, ?, ?, 1)
        ''', (ch_hash, login, expires))
        conn.commit()
        return ch_hash, expires
    except sqlite3.IntegrityError:
        conn.close()
        # Very unlikely collision, retry with limit
        if _retry_count < MAX_CHALLENGE_RETRIES:
            return create_challenge(login, _retry_count + 1)
        return None, "Failed to generate unique challenge"
    finally:
        conn.close()


def get_active_challenge(login):
    """Get active challenge for user. Returns dict or None."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT * FROM challenges 
        WHERE login = ? AND active = 1 
        ORDER BY id DESC LIMIT 1
    ''', (login,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


def verify_challenge(login, super_hash):
    """
    Verify the challenge response.
    Server computes: SHA1(pass_hash + ch_hash) and compares with client's super_hash.
    Returns (success, message, server_super_hash).
    """
    user = get_user(login)
    if not user:
        return False, "User not found", None
    
    challenge = get_active_challenge(login)
    if not challenge:
        return False, "No active challenge", None
    
    # Check if challenge expired
    if time.time() > challenge['expires']:
        # Deactivate expired challenge
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute('UPDATE challenges SET active = 0 WHERE id = ?', 
                      (challenge['id'],))
        conn.commit()
        conn.close()
        return False, "Challenge expired", None
    
    # Compute server's super_hash
    pass_hash = user['pass_hash']
    ch_hash = challenge['ch_hash']
    server_super_hash = sha1_hash(pass_hash + ch_hash)
    
    if server_super_hash == super_hash:
        # Deactivate used challenge
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute('UPDATE challenges SET active = 0 WHERE id = ?', 
                      (challenge['id'],))
        conn.commit()
        conn.close()
        return True, "Authentication successful", server_super_hash
    else:
        return False, "Authentication failed - hash mismatch", server_super_hash


def get_all_users():
    """Get all users from database."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users ORDER BY id')
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_all_challenges():
    """Get all challenges from database."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM challenges ORDER BY id DESC')
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def clear_db():
    """Clear all data from database (for testing)."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM challenges')
    cursor.execute('DELETE FROM users')
    conn.commit()
    conn.close()


# Initialize database on module import
init_db()
