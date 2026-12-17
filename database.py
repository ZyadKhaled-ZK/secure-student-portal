"""Database layer (SQLite).

  * sqlite3.connect(...) -> cursor -> cursor.execute(...) -> fetchone()/fetchall()
  * try ... finally: connection.close()
  * Every value that comes from the user is passed with ? placeholders and a tuple:
        cursor.execute("SELECT ... WHERE email = ?", (email,))
    SQL is NEVER built with + or f-strings (prevents SQL Injection).
  * db errors are raised to app.py, which logs them and shows a generic message.
"""

import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("PORTAL_DB_PATH") or os.path.join(BASE_DIR, "instance", "portal.db")

CREATE_USERS = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
"""

CREATE_STUDENTS = """
CREATE TABLE IF NOT EXISTS students (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL UNIQUE,
    student_id      TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    phone           TEXT NOT NULL,
    address         TEXT NOT NULL,
    national_id_enc TEXT NOT NULL,
    date_of_birth   TEXT NOT NULL,
    department      TEXT NOT NULL,
    level           INTEGER NOT NULL,
    gpa             REAL NOT NULL,
    credits         INTEGER NOT NULL,
    status          TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
"""

STUDENT_SELECT = """
SELECT s.id, s.user_id, s.student_id, s.full_name, s.phone, s.address,
       s.national_id_enc, s.date_of_birth, s.department, s.level, s.gpa,
       s.credits, s.status, s.updated_at, u.email
FROM students AS s
JOIN users AS u ON u.id = s.user_id
"""


def connect():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row      # so we can read columns by name
    return connection


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = None
    try:
        connection = sqlite3.connect(DB_PATH)
        cursor = connection.cursor()
        cursor.execute(CREATE_USERS)
        cursor.execute(CREATE_STUDENTS)
        connection.commit()
    finally:
        if connection:
            connection.close()


# ===========================================================================
# users
# ===========================================================================
def find_user_by_email(email):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT id, email, password_hash, role FROM users WHERE email = ?",
            (email,),
        )
        return cursor.fetchone()
    finally:
        connection.close()


def find_user_by_id(user_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT id, email, role FROM users WHERE id = ?", (user_id,))
        return cursor.fetchone()
    finally:
        connection.close()


def email_exists(email):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        return cursor.fetchone() is not None
    finally:
        connection.close()


def email_taken_by_other(email, user_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT id FROM users WHERE email = ? AND id <> ?",
            (email, user_id),
        )
        return cursor.fetchone() is not None
    finally:
        connection.close()


def student_id_exists(student_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT id FROM students WHERE student_id = ?",
            (student_id,),
        )
        return cursor.fetchone() is not None
    finally:
        connection.close()


def create_admin(email, password_hash, created_at):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (email, password_hash, "admin", created_at),
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


# ===========================================================================
# students
# ===========================================================================
def create_student_account(email, password_hash, role, student_id, full_name, phone,
                           address, national_id_enc, date_of_birth, department,
                           level, gpa, credits, status, updated_at):
    """Insert the user row and the student row in one transaction."""
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (email, password_hash, role, updated_at),
        )
        user_id = cursor.lastrowid
        cursor.execute(
            """
            INSERT INTO students (
                user_id, student_id, full_name, phone, address, national_id_enc,
                date_of_birth, department, level, gpa, credits, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, student_id, full_name, phone, address, national_id_enc,
             date_of_birth, department, level, gpa, credits, status, updated_at),
        )
        connection.commit()
        return user_id
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


def get_student_by_user_id(user_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(STUDENT_SELECT + " WHERE s.user_id = ?", (user_id,))
        return cursor.fetchone()
    finally:
        connection.close()


def get_student_by_id(record_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(STUDENT_SELECT + " WHERE s.id = ?", (record_id,))
        return cursor.fetchone()
    finally:
        connection.close()


def update_student_contact(record_id, phone, address, national_id_enc, updated_at):
    """Fields the student is allowed to change on their own profile."""
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            UPDATE students
            SET phone = ?, address = ?, national_id_enc = ?, updated_at = ?
            WHERE id = ?
            """,
            (phone, address, national_id_enc, updated_at, record_id),
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


def update_student_admin(user_id, record_id, email, full_name, phone, address,
                         national_id_enc, date_of_birth, department, level,
                         gpa, credits, status, updated_at):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
        cursor.execute(
            """
            UPDATE students
            SET full_name = ?, phone = ?, address = ?, national_id_enc = ?,
                date_of_birth = ?, department = ?, level = ?, gpa = ?, credits = ?,
                status = ?, updated_at = ?
            WHERE id = ?
            """,
            (full_name, phone, address, national_id_enc, date_of_birth, department,
             level, gpa, credits, status, updated_at, record_id),
        )
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


def delete_student_account(user_id):
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute("DELETE FROM students WHERE user_id = ?", (user_id,))
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.close()


def list_students(search=""):
    connection = connect()
    try:
        cursor = connection.cursor()
        if search == "":
            cursor.execute(STUDENT_SELECT + " ORDER BY s.student_id")
        else:
            pattern = "%" + search + "%"
            cursor.execute(
                STUDENT_SELECT
                + " WHERE s.student_id LIKE ? OR s.full_name LIKE ? OR u.email LIKE ?"
                + " ORDER BY s.student_id",
                (pattern, pattern, pattern),
            )
        return cursor.fetchall()
    finally:
        connection.close()


def count_students():
    connection = connect()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) AS total FROM students")
        row = cursor.fetchone()
        return row["total"]
    finally:
        connection.close()
