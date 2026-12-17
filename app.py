"""Secure Student Portal - Flask application (routes only).

Project files:
  * validation.py      -> input validation (regex + bounds checks)
  * database.py        -> database layer (parameterized queries with ?)
  * error_handling.py  -> error handling and logging (try/except/finally + protected log)
  * crypto.py          -> cryptography (Argon2id + AES-256-GCM)
  * app.py (this file) -> Flask routes: register / login / logout / profile / admin
"""

import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

import click
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException

import crypto
import database as db
import validation
from error_handling import GENERIC_ERROR, get_error_message, logger

# ---------------------------------------------------------------------------
# Application setup
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)


def _load_secret_key():
    """Session signing key: env var, or a generated file in instance/."""
    env_key = os.environ.get("PORTAL_SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
        if value:
            return value
    value = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(value)
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    MAX_CONTENT_LENGTH=64 * 1024,   # bounds check: reject oversized requests
    DEBUG=False,
    PROPAGATE_EXCEPTIONS=False,
)

# Database tables + encryption key (fails fast if the key file is invalid)
db.init_db()
crypto.get_cipher()

# --- Demo mode: demo accounts shown on the login page with one-click sign-in ---
# For the demo only. Set PORTAL_DEMO_MODE=0 to hide the panel.
DEMO_MODE = os.environ.get("PORTAL_DEMO_MODE", "1") != "0"

DEMO_ACCOUNTS = {
    "admin": {
        "role": "admin",
        "label": "Administrator",
        "email": "admin@example.com",
        "password": "Adm1n@Portal2026",
        "description": "Full access to the admin dashboard: add, edit, delete and search student records.",
    },
    "student": {
        "role": "student",
        "label": "Student",
        "email": "student@example.com",
        "password": "Stud3nt@Pass",
        "description": "Sample student profile (STU-10001): view details and update contact information.",
    },
}


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_demo_accounts():
    """Create the demo accounts on first run so one-click demo login works."""
    if not DEMO_MODE:
        return
    try:
        now = utcnow()
        admin = DEMO_ACCOUNTS["admin"]
        if not db.email_exists(admin["email"]):
            db.create_admin(admin["email"], crypto.hash_password(admin["password"]), now)
            logger.info("Demo admin account created: %s", admin["email"])

        student = DEMO_ACCOUNTS["student"]
        if not db.email_exists(student["email"]) and not db.student_id_exists("STU-10001"):
            db.create_student_account(
                student["email"], crypto.hash_password(student["password"]), "student",
                "STU-10001", "Sara Ahmed Mohamed", "+201001234567",
                "15 Tahrir Street, Cairo",
                crypto.get_cipher().encrypt("29905051234567"),
                "2002-08-20", "Computer Science", 2, 3.60, 36, "Active", now,
            )
            logger.info("Demo student account created: STU-10001")
    except sqlite3.Error:
        logger.exception("Database error while creating demo accounts")


if DEMO_MODE:
    ensure_demo_accounts()


# ---------------------------------------------------------------------------
# Request lifecycle + access control
# ---------------------------------------------------------------------------
@app.before_request
def load_current_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    try:
        user = db.find_user_by_id(user_id)
    except sqlite3.Error:
        logger.exception("Database error while loading the current user")
        session.clear()
        return
    if user is None:
        session.clear()     # account was deleted while the session was alive
        return
    g.user = user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            logger.warning("Forbidden admin access: user_id=%s path=%s", g.user["id"], request.path)
            abort(403)
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
COMMON_VALIDATORS = {
    "full_name": validation.validate_full_name,
    "email": validation.validate_email,
    "phone": validation.validate_phone,
    "national_id": validation.validate_national_id,
    "date_of_birth": validation.validate_date_of_birth,
    "address": validation.validate_address,
    "department": validation.validate_department,
}

ACADEMIC_VALIDATORS = {
    "level": validation.validate_level,
    "gpa": validation.validate_gpa,
    "credits": validation.validate_credits,
    "status": validation.validate_status,
}


def validate_form(form, validators):
    """Run every validator and split the result into clean data + error messages."""
    data = {}
    errors = {}
    for field, validator in validators.items():
        ok, result = validator(form.get(field, ""))
        if ok:
            data[field] = result
        else:
            errors[field] = result
    return data, errors


def _decrypt_national_id(ciphertext, record_id):
    try:
        return crypto.get_cipher().decrypt(ciphertext)
    except crypto.DecryptionError:
        logger.exception("Failed to decrypt national ID for student record id=%s", record_id)
        return "Unavailable"


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    if g.user is None:
        return redirect(url_for("login"))
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("profile"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("index"))

    form = {"department": validation.DEPARTMENTS[0]}
    errors = {}

    if request.method == "POST":
        form = {name: request.form.get(name, "") for name in (
            "full_name", "student_id", "email", "phone", "national_id",
            "date_of_birth", "address", "department",
        )}
        validators = {"student_id": validation.validate_student_id, **COMMON_VALIDATORS}
        data, errors = validate_form(request.form, validators)

        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        ok, result = validation.validate_password(password)
        if not ok:
            errors["password"] = result
        else:
            ok, result = validation.validate_confirm_password(password, confirm)
            if not ok:
                errors["confirm_password"] = result

        if not errors:
            try:
                if db.email_exists(data["email"]):
                    errors["email"] = "An account with this email already exists."
                elif db.student_id_exists(data["student_id"]):
                    errors["student_id"] = "This student ID is already registered."
                else:
                    now = utcnow()
                    db.create_student_account(
                        data["email"], crypto.hash_password(password), "student",
                        data["student_id"], data["full_name"], data["phone"],
                        data["address"], crypto.get_cipher().encrypt(data["national_id"]),
                        data["date_of_birth"], data["department"],
                        1, 0.0, 0, "Active", now,
                    )
                    logger.info("New student registered: %s", data["student_id"])
                    flash("Account created successfully. You can now log in.", "success")
                    return redirect(url_for("login"))
            except sqlite3.Error:
                logger.exception("Database error during registration")
                errors["form"] = GENERIC_ERROR

    return render_template(
        "register.html", form=form, errors=errors, departments=validation.DEPARTMENTS
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))

    email = ""
    error = None

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if email == "" or password == "":
            error = "Email and password are required."
        elif len(email) > 254 or len(password) > 200:
            error = "Invalid email or password."
        else:
            try:
                user = db.find_user_by_email(email)
            except sqlite3.Error:
                logger.exception("Database error during login lookup")
                abort(500)
            if user is not None and crypto.verify_password(user["password_hash"], password):
                session.clear()                 # new session on login
                session["user_id"] = user["id"]
                session.permanent = True
                logger.info("Login success: user_id=%s role=%s", user["id"], user["role"])
                return redirect(url_for("index"))
            logger.warning("Login failed: email=%s", email)
            error = "Invalid email or password."

    return render_template(
        "login.html", email=email, error=error,
        demo_accounts=list(DEMO_ACCOUNTS.values()) if DEMO_MODE else [],
    )


@app.post("/demo-login/<role>")
def demo_login(role):
    """One-click sign-in for the demo accounts shown on the login page."""
    if not DEMO_MODE:
        abort(404)
    if g.user is not None:
        return redirect(url_for("index"))
    account = DEMO_ACCOUNTS.get(role)
    if account is None:
        abort(404)

    try:
        user = db.find_user_by_email(account["email"])
    except sqlite3.Error:
        logger.exception("Database error during demo login")
        abort(500)

    if user is None or not crypto.verify_password(user["password_hash"], account["password"]):
        logger.error("Demo login unavailable (role=%s)", role)
        flash("This demo account is not available right now. Please log in manually.", "error")
        return redirect(url_for("login"))

    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True
    logger.info("Demo login success: role=%s user_id=%s", role, user["id"])
    return redirect(url_for("index"))


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Student routes
# ---------------------------------------------------------------------------
@app.get("/profile")
@login_required
def profile():
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    try:
        record = db.get_student_by_user_id(g.user["id"])
    except sqlite3.Error:
        logger.exception("Database error loading profile for user_id=%s", g.user["id"])
        abort(500)
    if record is None:
        logger.error("Student record missing for user_id=%s", g.user["id"])
        abort(500)
    national_id = _decrypt_national_id(record["national_id_enc"], record["id"])
    return render_template("profile.html", record=record, national_id=national_id)


@app.route("/profile/edit", methods=["GET", "POST"])
@login_required
def profile_edit():
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    try:
        record = db.get_student_by_user_id(g.user["id"])
    except sqlite3.Error:
        logger.exception("Database error loading profile for edit: user_id=%s", g.user["id"])
        abort(500)
    if record is None:
        logger.error("Student record missing for user_id=%s", g.user["id"])
        abort(500)

    national_id = _decrypt_national_id(record["national_id_enc"], record["id"])
    form = {
        "phone": record["phone"],
        "address": record["address"],
        "national_id": "" if national_id == "Unavailable" else national_id,
    }
    errors = {}

    if request.method == "POST":
        validators = {
            "phone": validation.validate_phone,
            "address": validation.validate_address,
            "national_id": validation.validate_national_id,
        }
        data, errors = validate_form(request.form, validators)
        form = {name: request.form.get(name, "") for name in validators}
        if not errors:
            try:
                db.update_student_contact(
                    record["id"], data["phone"], data["address"],
                    crypto.get_cipher().encrypt(data["national_id"]), utcnow(),
                )
                logger.info("Student updated contact details: user_id=%s", g.user["id"])
                flash("Your information has been updated.", "success")
                return redirect(url_for("profile"))
            except sqlite3.Error:
                logger.exception("Database error updating profile for user_id=%s", g.user["id"])
                errors["form"] = GENERIC_ERROR

    return render_template("profile_edit.html", record=record, form=form, errors=errors)


# ---------------------------------------------------------------------------
# Administrator routes
# ---------------------------------------------------------------------------
@app.get("/admin")
@admin_required
def admin_dashboard():
    query = validation.clean_search(request.args.get("q") or "")
    try:
        students = db.list_students(query)
        total_students = db.count_students()
    except sqlite3.Error:
        logger.exception("Database error listing students")
        abort(500)
    return render_template(
        "admin_dashboard.html", students=students, q=query, total_students=total_students
    )


@app.route("/admin/students/new", methods=["GET", "POST"])
@admin_required
def admin_student_new():
    form = {
        "student_id": "", "full_name": "", "email": "", "phone": "", "national_id": "",
        "date_of_birth": "", "address": "", "department": validation.DEPARTMENTS[0],
        "level": "1", "gpa": "0.00", "credits": "0", "status": "Active",
    }
    errors = {}

    if request.method == "POST":
        validators = {
            "student_id": validation.validate_student_id,
            **COMMON_VALIDATORS,
            **ACADEMIC_VALIDATORS,
        }
        data, errors = validate_form(request.form, validators)
        form = {name: request.form.get(name, "") for name in validators}

        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        ok, result = validation.validate_password(password)
        if not ok:
            errors["password"] = result
        else:
            ok, result = validation.validate_confirm_password(password, confirm)
            if not ok:
                errors["confirm_password"] = result

        if not errors:
            try:
                if db.email_exists(data["email"]):
                    errors["email"] = "An account with this email already exists."
                elif db.student_id_exists(data["student_id"]):
                    errors["student_id"] = "This student ID is already in use."
                else:
                    db.create_student_account(
                        data["email"], crypto.hash_password(password), "student",
                        data["student_id"], data["full_name"], data["phone"],
                        data["address"], crypto.get_cipher().encrypt(data["national_id"]),
                        data["date_of_birth"], data["department"],
                        data["level"], data["gpa"], data["credits"], data["status"], utcnow(),
                    )
                    logger.info("Admin created student: %s (admin user_id=%s)",
                                data["student_id"], g.user["id"])
                    flash("Student %s was added successfully." % data["student_id"], "success")
                    return redirect(url_for("admin_dashboard"))
            except sqlite3.Error:
                logger.exception("Database error creating student")
                errors["form"] = GENERIC_ERROR

    return render_template(
        "admin_student_form.html", mode="new", form=form, errors=errors, record=None,
        departments=validation.DEPARTMENTS, levels=(1, 2, 3, 4), statuses=validation.STATUSES,
    )


@app.route("/admin/students/<int:record_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_student_edit(record_id):
    try:
        record = db.get_student_by_id(record_id)
    except sqlite3.Error:
        logger.exception("Database error loading student record_id=%s", record_id)
        abort(500)
    if record is None:
        abort(404)

    national_id = _decrypt_national_id(record["national_id_enc"], record["id"])
    form = {
        "full_name": record["full_name"],
        "email": record["email"],
        "phone": record["phone"],
        "national_id": "" if national_id == "Unavailable" else national_id,
        "date_of_birth": record["date_of_birth"],
        "address": record["address"],
        "department": record["department"],
        "level": str(record["level"]),
        "gpa": "%.2f" % record["gpa"],
        "credits": str(record["credits"]),
        "status": record["status"],
    }
    errors = {}

    if request.method == "POST":
        validators = {**COMMON_VALIDATORS, **ACADEMIC_VALIDATORS}
        data, errors = validate_form(request.form, validators)
        form = {name: request.form.get(name, "") for name in validators}

        if not errors:
            try:
                if db.email_taken_by_other(data["email"], record["user_id"]):
                    errors["email"] = "Another account already uses this email address."
                else:
                    db.update_student_admin(
                        record["user_id"], record["id"],
                        data["email"], data["full_name"], data["phone"], data["address"],
                        crypto.get_cipher().encrypt(data["national_id"]),
                        data["date_of_birth"], data["department"],
                        data["level"], data["gpa"], data["credits"], data["status"], utcnow(),
                    )
                    logger.info("Admin updated student: %s (admin user_id=%s)",
                                record["student_id"], g.user["id"])
                    flash("Student %s was updated successfully." % record["student_id"], "success")
                    return redirect(url_for("admin_dashboard"))
            except sqlite3.Error:
                logger.exception("Database error updating student record_id=%s", record_id)
                errors["form"] = GENERIC_ERROR

    return render_template(
        "admin_student_form.html", mode="edit", form=form, errors=errors, record=record,
        departments=validation.DEPARTMENTS, levels=(1, 2, 3, 4), statuses=validation.STATUSES,
    )


@app.post("/admin/students/<int:record_id>/delete")
@admin_required
def admin_student_delete(record_id):
    try:
        record = db.get_student_by_id(record_id)
        if record is None:
            abort(404)
        db.delete_student_account(record["user_id"])
    except sqlite3.Error:
        logger.exception("Database error deleting student record_id=%s", record_id)
        abort(500)
    logger.info("Admin deleted student: %s (admin user_id=%s)", record["student_id"], g.user["id"])
    flash("Student %s was deleted." % record["student_id"], "success")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# Error handling: generic messages to users, technical details only in the log
# ---------------------------------------------------------------------------
def _render_error(code):
    title, message = get_error_message(code)
    return render_template("error.html", code=code, title=title, message=message), code


@app.errorhandler(HTTPException)
def handle_http_exception(error):
    code = error.code or 500
    if code >= 500:
        logger.error("HTTP %s on %s %s", code, request.method, request.path)
    return _render_error(code)


@app.errorhandler(Exception)
def handle_unexpected_exception(error):
    if isinstance(error, HTTPException):
        return handle_http_exception(error)
    logger.exception("Unhandled exception on %s %s", request.method, request.path)
    return _render_error(500)


# ---------------------------------------------------------------------------
# CLI: create an administrator account  (flask --app app create-admin)
# ---------------------------------------------------------------------------
@app.cli.command("create-admin")
@click.option("--email", prompt="Admin email")
@click.option("--password", prompt="Admin password", hide_input=True, confirmation_prompt=True)
def create_admin(email, password):
    """Create an administrator account."""
    ok, clean_email = validation.validate_email(email)
    if not ok:
        raise click.ClickException(clean_email)
    ok, result = validation.validate_password(password)
    if not ok:
        raise click.ClickException(result)

    try:
        if db.email_exists(clean_email):
            raise click.ClickException("An account with this email already exists.")
        db.create_admin(clean_email, crypto.hash_password(password), utcnow())
    except sqlite3.Error as error:
        logger.exception("Database error creating admin via CLI")
        raise click.ClickException("Could not create the admin account. Check the application log.") from error
    logger.info("Administrator account created: %s", clean_email)
    click.echo("Administrator account created for %s." % clean_email)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORTAL_PORT", "5000")), debug=False)
