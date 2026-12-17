# Project Files Explained

This project is a small Flask + SQLite website for managing student accounts and records.
This file explains what each file in the project does and the important points inside it.

---

## `app.py`

- The main Flask file. It only contains the routes: register, login, logout, view profile, edit profile, and the admin dashboard (add / edit / delete / search students).
- Every route calls functions from the other files, so the security logic is not written here.
- `login_required` redirects anyone who tries to open the profile without logging in.
- `admin_required` returns a 403 error if a normal student tries to open admin pages.
- It has error handlers for error pages (403 / 404 / 405 / 500): the user sees a page with a generic message, while technical details go to the log file.
- It has a CLI command to create a new admin account: `flask --app app create-admin`.

## `validation.py`

- Contains all input validation functions. Each field has a `validate_<field>(text)` function that returns two things:
  - `(True, value)` if the input is valid.
  - `(False, message)` if the input is invalid, and the message is shown next to the field in the form.
- No function uses `print()` or `input()`.
- **Email:** checked with the regex `([A-Za-z0-9]+[.-_])*[A-Za-z0-9]+@[A-Za-z0-9-]+(\.[A-Z|a-z]{2,})+` using `re.fullmatch` so the whole string must match the pattern.
- **Password:** 8 to 20 characters, no spaces, and must contain an uppercase letter, a lowercase letter, a number and one of `$ @ # %`, using the pattern `(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[$@#%]).{8,20}`.
- **Full name:** 2 to 30 characters, letters and spaces only.
- **Student ID:** in the format `STU-12345`.
- **National ID:** exactly 14 digits.
- **Phone:** 10 to 15 digits, and may start with `+`.
- **Date of birth:** in `YYYY-MM-DD` format, must be a real date, and the age must be between 5 and 100 years.
- **Address:** 5 to 100 characters.
- **GPA:** a number from 0 to 4, **Credits:** a whole number from 0 to 160, and **Level:** from 1 to 4.
- **Department and status:** must be one of the allowed values only (Computer Science, Information Systems, ... and Active, Suspended, Graduated).
- **Search box:** extra spaces are removed and the text is trimmed to 50 characters.

## `database.py`

- Defines two SQLite tables:
  - `users`: email, password hash, role (student or admin), and created date.
  - `students`: student ID, full name, phone, address, encrypted national ID, date of birth, department, level, GPA, credits, status, and last updated date.
- Every function opens a connection with `sqlite3.connect`, runs the query, and closes the connection in `finally`.
- **Most important point:** every query that takes user data uses `?` placeholders and sends the values in a tuple, for example:

  ```python
  cursor.execute("SELECT id, email, password_hash, role FROM users WHERE email = ?", (email,))
  ```

  No SQL is built with `+` or f-strings, so a SQL Injection attempt like `' OR 1=1 --` is treated as normal text and does not work.
- Registration and admin "add student" insert into both tables together in the same transaction; if an error happens, it calls `rollback`.
- If a database error happens, the function raises `sqlite3.Error` to `app.py`, which logs it and shows a generic message to the user.

## `error_handling.py`

- Opens the log file `instance/logs/portal.log` and writes the technical details of every error (error type + traceback).
- Contains the generic message `GENERIC_ERROR` and the messages for the 400 / 403 / 404 / 405 / 500 error pages.
- The user never sees table names, SQL, or tracebacks; they only see a generic message.

## `crypto.py`

- **Password:** stored as an Argon2id hash. Hashing is one-way, so the original password cannot be recovered even if the database leaks.
- **National ID:** stored encrypted with AES-256-GCM, and every encryption uses a fresh random nonce. If someone modifies the encrypted data, decryption fails and raises `DecryptionError`.
- The AES key is stored in a file outside the database and outside the project: `%USERPROFILE%\.secure_student_portal\aes256gcm.key`.
- In the database the national ID is ciphertext; it is decrypted only when the student opens their own profile.

## `templates/` and `static/`

- `templates/` contains the HTML pages: login, register, profile, edit profile, admin dashboard, add/edit student form, and the error page.
- `static/style.css` contains the site styling, and `static/app.js` asks the user to confirm before deleting a student.
- The form has basic browser-side checks, but all real validation happens on the server in `validation.py`.

## `requirements.txt`

- The required packages: `Flask` for the web app, `argon2-cffi` for hashing, and `cryptography` for encryption.

## `.gitignore`

- Prevents uploading `.venv`, `instance/` (database, logs and session secret), `__pycache__`, and key files.

---

## Quick Questions & Answers

| Question | Answer |
|---|---|
| What is the difference between validation and sanitization? | Validation checks that input matches the rules and rejects it if not; sanitization removes or cleans dangerous parts from the input. This project uses validation with regex and allowed-value lists. |
| Why use `re.fullmatch` instead of `re.match`? | `match` only checks from the start of the string, while `fullmatch` checks that the whole string matches the pattern. |
| How is SQL Injection prevented? | Every query is parameterized with `?` and a tuple, and inputs are validated before they reach the database. |
| What happens if a database error occurs? | It is logged in `portal.log` with full details, and the user sees a generic message or a generic 500 page. |
| Why hash passwords instead of encrypting them? | Hashing is one-way and cannot be reversed to get the password; encryption uses a key and can be reversed. |
| How is the national ID protected? | It is encrypted with AES-256-GCM in the database, and the key is stored in a file outside the database and project. |
| Which packages are used? | Flask for the web app, sqlite3 for the database, argon2-cffi for hashing, and cryptography for encryption. |
