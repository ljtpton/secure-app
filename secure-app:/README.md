# Secure Mission Document Exchange Platform

A secure document sharing web application built with Flask and file-based JSON persistence.

## Features

- User registration and authentication
- Encrypted document upload/download (data-at-rest using `cryptography` Fernet)
- Share documents with specific users
- Access control with app roles (`admin`, `user`, `guest`) and document roles (`owner`, `editor`, `viewer`)
- Document versioning and audit trail
- Password change workflow with complexity checks and session revocation
- Secure document deletion with encrypted blob wipe and metadata cleanup
- Admin security configuration panel (`/admin/security-config`)

## Security Controls

- Username, email, and password validation
- bcrypt password hashing (cost factor 12)
- Account lockout after 5 failed attempts for 15 minutes
- Login rate limiting (max 10 attempts per IP per minute)
- JWT-based session token in HTTP-only cookie plus active session tracking in `data/sessions.json`
- Suspicious token handling (invalid/expired/replayed tokens are logged and cookies are cleared)
- Whitelist file extension and MIME validation
- File upload size limits and basic malware signature screening
- Path traversal protection for document file access
- Security headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS, etc.)
- Security and access logging:
  - `logs/security.log`
  - `logs/access.log`
- Audit trail events in `data/audit_trail.json`
- Security configuration persistence in `data/security_config.json`

## Requirements

- Python 3.9+ recommended
- `pip`

## Quick Start

1. Go to the project directory:

2. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Run the app:
   ```bash
   python3 app.py
   ```

5. Open:
   - [http://localhost:5000](http://localhost:5000)

## If Port 5000 Is Busy (Common on macOS)

Run on another port:
```bash
PORT=5001 python3 app.py
```

Then open:
- [http://localhost:5001](http://localhost:5001)

## Usage Flow

1. Register the first account (it is automatically assigned the `admin` role).
2. Register additional users as `user` or `guest`.
3. Log in and upload documents.
4. Open a document and share it with another user as `viewer` or `editor`.
5. Upload newer versions to build version history.
6. Download any version you are authorized to access.
7. Use **Password** in the top navigation to rotate account credentials.
8. As Admin, use **Security** in the top navigation to update security settings.
9. As owner/admin, use **Delete Document** in document details to test secure deletion.

## Configuration (Environment Variables)

- `HOST` (default: `0.0.0.0`)
- `PORT` (default: `5000`)
- `FORCE_SECURE_COOKIES` (default: `false`)
- `ENFORCE_HTTPS` (default: `false`)

Examples:
```bash
export FORCE_SECURE_COOKIES=true
export ENFORCE_HTTPS=true
python3 app.py
```

## Notes

- `guest` users are limited to read-only access on documents shared with them.
- For local development over plain HTTP, keep secure-cookie and HTTPS enforcement settings off.
