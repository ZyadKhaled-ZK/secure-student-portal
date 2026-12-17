# Secure Student Portal

A small web app built with Flask and SQLite for managing student accounts, personal details and academic records.
Students can register, log in, view their profile and update their phone number, address and national ID.
Administrators can add, edit, delete and search student records.

The project applies four main security controls:

1. **Input Validation:** every form field is validated on the server before it is used.
2. **Error Handling:** users only see a generic message; technical details are written to a protected log file.
3. **SQL Injection Prevention:** every database query uses parameterized statements.
4. **Cryptography:** passwords are stored as Argon2id hashes, and national IDs are encrypted with AES-256-GCM.

---

## Project Files

| File | Purpose |
|---|---|
| `app.py` | Site routes: register, login, logout, profile, edit profile, and the admin dashboard (add / edit / delete / search). |
| `validation.py` | All input validation functions: email, password, full name, student ID, national ID, phone, date of birth, address, department, level, GPA, credits and status. |
| `database.py` | SQLite table definitions and all database queries, using `?` placeholders. |
| `error_handling.py` | Logging setup (`instance/logs/portal.log`) and generic messages for error pages. |
| `crypto.py` | Password hashing with Argon2id and national ID encryption with AES-256-GCM. |
| `templates/` | HTML pages for the site. |
| `static/` | `style.css` for styling and a small `app.js` for delete confirmation. |
| `EXPLANATION.md` | A simple explanation of every file and the most important points in it. |
| `requirements.txt` | Required packages: Flask, argon2-cffi and cryptography. |

---

## Running the App (Windows PowerShell)

```powershell
# 1) Create a virtual environment (first time only)
python -m venv .venv

# 2) Install dependencies (first time only)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3) Start the app
.\.venv\Scripts\python.exe app.py
```

Then open: **http://127.0.0.1:5000**

### Demo Accounts

| Role | Email | Password |
|---|---|---|
| Administrator | `admin@example.com` | `Adm1n@Portal2026` |
| Student | `student@example.com` | `Stud3nt@Pass` |

Both accounts are listed on the login page with a one-click sign-in button.
Students can also create a new account from the **Register** page. The student ID must look like `STU-12345`.

---

## Optional Settings

| Variable | Default | Purpose |
|---|---|---|
| `PORTAL_DEMO_MODE` | `1` | Set to `0` to hide the demo accounts and disable one-click demo login |
| `PORTAL_PORT` | `5000` | Port the app runs on |
| `PORTAL_DB_PATH` | `instance\portal.db` | SQLite database file path |
| `PORTAL_KEY_FILE` | `%USERPROFILE%\.secure_student_portal\aes256gcm.key` | AES key file |
| `PORTAL_AES_KEY` | — | Alternative to the key file: base64-encoded 32-byte AES key |
| `PORTAL_SECRET_KEY` | Generated in `instance\secret.key` | Flask session signing key |

---

## Create a New Administrator (Optional)

```powershell
.\.venv\Scripts\python.exe -m flask --app app create-admin
```
