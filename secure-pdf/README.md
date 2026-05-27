# 🔐 VaultPDF — Secure PDF Encryption Platform

A production-ready web app that silently encrypts every uploaded PDF with **AES-256-CBC** on the server.
Users never see a password prompt. Files are stored exclusively as encrypted `.enc` blobs.

---

## 📁 Project Structure

## 🚀 Quick Start

### 1. Create a virtual environment (recommended)
```bash
python -m venv venv
source venv/bin/activate        # macOS / Linux
venv\Scripts\activate           # Windows
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the server
```bash
python app.py
```

### 4. Open your browser
```
http://127.0.0.1:5000
```

That's it. On first run, the server automatically generates a random 256-bit
encryption key at `.server.key`. All uploads are encrypted with this key.

---

## 🔒 How Encryption Works

```
Upload Flow:
PDF → [server receives] → tempfile → AES-256-CBC encrypt → .enc file stored → tempfile deleted

Download Flow:
.enc file → AES-256-CBC decrypt → tempfile PDF → sent to browser → tempfile deleted
```

### .enc File Format
```
[ 16 bytes: random IV ] [ 8 bytes: original file size ] [ encrypted PDF data ]
```

- **IV is unique for every file** — encrypting the same PDF twice produces different output
- **Original file size is stored** so we can strip AES padding precisely during decryption
- **No plaintext ever persists** — temp files are deleted immediately after use

---

## 🛡️ Security Features

| Feature | Implementation |
|---------|---------------|
| Encryption | AES-256-CBC |
| IV | Unique random 16 bytes per file |
| Key storage | `.server.key` (chmod 600) |
| File storage | Only `.enc` encrypted files |
| Path traversal | UUID validation on all file IDs |
| Input validation | MIME type + magic bytes (`%PDF`) check |
| File size limit | 50 MB enforced server-side |
| Random filenames | UUID v4 for all stored files |
| Temp file cleanup | Deleted immediately after encrypt/decrypt |
| Direct folder access | `uploads/` not served by Flask |

---

## ⚙️ Configuration

| Setting | Default | Location |
|---------|---------|----------|
| Max upload size | 50 MB | `app.py` → `MAX_CONTENT_LENGTH` |
| Upload directory | `./uploads/` | `app.py` → `UPLOAD_DIR` |
| Key file path | `./.server.key` | `app.py` → `KEY_FILE` |
| Host / Port | `127.0.0.1:5000` | `app.py` → `app.run(...)` |

---

## 🏭 Production Deployment Notes

1. **Key management**: Move the server key to an environment variable or secrets manager:
   ```python
   import os, base64
   ENCRYPTION_KEY = base64.b64decode(os.environ['VAULT_ENCRYPTION_KEY'])
   ```

2. **HTTPS**: Always run behind HTTPS in production (nginx + Let's Encrypt).

3. **Debug mode**: Set `debug=False` and use a proper WSGI server:
   ```bash
   gunicorn -w 4 app:app
   ```

4. **Flask secret key**: Set via environment variable:
   ```python
   app.config['SECRET_KEY'] = os.environ['FLASK_SECRET_KEY']
   ```

---

## 📦 Dependencies

```
Flask==3.0.3          # Web framework
cryptography==42.0.8  # AES-256 via hazmat primitives
Flask-WTF==1.2.1      # CSRF protection utilities
Werkzeug==3.0.3       # Secure filename sanitization
```
