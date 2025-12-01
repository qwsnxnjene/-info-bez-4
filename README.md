# Challenge-Response Authentication System

A challenge-response authentication system using SHA1 hashing and socket communication.

## Components

- **K1 (Server)**: `server.py` / `server_gui.py` - Authentication server
- **K2 (Client)**: `client.py` / `client_gui.py` - Authentication client  
- **Database**: `db.py` - SQLite database with users and challenges tables

## Database Schema

**users table:**
- `login` (UNIQUE) - User login name
- `pass_hash` - SHA1 hash of password

**challenges table:**
- `ch_hash` (UNIQUE) - SHA1 hash of random 128-bit challenge
- `login` - User login
- `expires` - Expiration timestamp (+20 seconds)
- `active` - Challenge status

## Protocol

1. **Registration**: Client sends login/password → Server stores SHA1(password) in database
2. **Login Request**: Client sends login → Server generates 128-bit random, SHA1 hashes it, stores with 20s expiration → Returns ch_hash
3. **Client Computation**: `super_hash = SHA1(SHA1(entered_password) + ch_hash)`
4. **Server Verification**: Server computes `super_hash = SHA1(pass_hash + ch_hash)` and compares. Success if hashes match and challenge not expired.

## Usage

### Start Server (GUI)
```bash
python3 server_gui.py
```

### Start Client (GUI)
```bash
python3 client_gui.py
```

### Command Line Mode
```bash
# Start server
python3 server.py

# In another terminal, run client
python3 client.py
```

## Requirements

- Python 3.x
- tkinter (for GUI mode)
- hashlib (standard library)
- socket (standard library)
- sqlite3 (standard library)

## GUI Features

Both server and client GUIs display:
- Login/password input fields
- Data table showing: login, password, pass_hash, challenge hash, expiration, super_hash
- Event log with timestamps
- Real-time updates during authentication