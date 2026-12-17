"""Input Validation - check every field in the server before using it.

Every function here:
  - takes the raw text from the form
  - returns (True, clean_value)  if the input is valid
  - or      (False, error_text)  if the input is invalid
No function uses print() or input().
"""

import re
from datetime import date, datetime

# ===========================================================================
# 1) Email  (from InputValidation (2).ipynb)
# ===========================================================================
# General-purpose email regex
EMAIL_PATTERN = r'([A-Za-z0-9]+[.-_])*[A-Za-z0-9]+@[A-Za-z0-9-]+(\.[A-Z|a-z]{2,})+'


def is_valid_email(email):
    """re.fullmatch returns a Match object or None."""
    return re.fullmatch(EMAIL_PATTERN, email) is not None


def validate_email(text):
    email = (text or "").strip().lower()
    if email == "":
        return False, "Email is required"
    if len(email) > 254:                        # bounds check
        return False, "Email is too long"
    if not is_valid_email(email):
        return False, "Invalid email address (example: name@example.com)"
    return True, email


# ===========================================================================
# 2) Password  (from InputValidation (2).ipynb)
# ===========================================================================
# 8-20 characters, no spaces, at least one digit, one lowercase, one uppercase,
# and one of the symbols $ @ # %
PASSWORD_PATTERN = r"(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[$@#%]).{8,20}"


def validate_password(password):
    password = password or ""
    if password == "":
        return False, "Password is required"
    if " " in password:
        return False, "Password must not contain spaces"
    if re.fullmatch(PASSWORD_PATTERN, password) is None:
        return False, (
            "Password must be 8-20 characters and contain at least one uppercase letter, "
            "one lowercase letter, one number and one of $ @ # %"
        )
    return True, password


def validate_confirm_password(password, confirm_password):
    if password != confirm_password:
        return False, "Passwords do not match"
    return True, confirm_password


# ===========================================================================
# 3) Full name  (2-30 characters, letters and spaces only)
# ===========================================================================
NAME_PATTERN = r"[A-Za-z\u0600-\u06FF ]{2,30}"


def validate_full_name(text):
    name = " ".join((text or "").split())       # remove extra spaces
    if name == "":
        return False, "Full name is required"
    if re.fullmatch(NAME_PATTERN, name) is None:
        return False, "Full name must be 2-30 characters: letters and spaces only"
    return True, name


# ===========================================================================
# 4) Student ID  (format validation: regex)
# ===========================================================================
STUDENT_ID_PATTERN = r"STU-\d{5}"


def validate_student_id(text):
    student_id = (text or "").strip().upper()
    if student_id == "":
        return False, "Student ID is required"
    if re.fullmatch(STUDENT_ID_PATTERN, student_id) is None:
        return False, "Student ID must be like STU-12345"
    return True, student_id


# ===========================================================================
# 5) National ID  (exactly 14 digits)
# ===========================================================================
NATIONAL_ID_PATTERN = r"\d{14}"


def validate_national_id(text):
    national_id = re.sub(r"[\s-]", "", text or "")
    if national_id == "":
        return False, "National ID is required"
    if re.fullmatch(NATIONAL_ID_PATTERN, national_id) is None:
        return False, "National ID must be exactly 14 digits"
    return True, national_id


# ===========================================================================
# 6) Phone  (10-15 digits, may start with +)
# ===========================================================================
PHONE_PATTERN = r"\+?[0-9]{10,15}"


def validate_phone(text):
    phone = re.sub(r"[\s\-()]", "", text or "")
    if phone == "":
        return False, "Phone number is required"
    if re.fullmatch(PHONE_PATTERN, phone) is None:
        return False, "Phone number must be 10-15 digits and may start with +"
    return True, phone


# ===========================================================================
# 7) Date of birth  (format YYYY-MM-DD + age must be between 5 and 100)
# ===========================================================================
DOB_PATTERN = r"\d{4}-\d{2}-\d{2}"


def validate_date_of_birth(text):
    value = (text or "").strip()
    if value == "":
        return False, "Date of birth is required"
    if re.fullmatch(DOB_PATTERN, value) is None:
        return False, "Date of birth must be YYYY-MM-DD"
    try:
        dob = datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:                          # e.g. 2002-13-45
        return False, "Date of birth is not a valid date"
    today = date.today()
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    if age < 5 or age > 100:
        return False, "Age must be between 5 and 100"
    return True, value


# ===========================================================================
# 8) Address  (5-100 chars, letters/numbers/spaces and . , ' / # -)
# ===========================================================================
ADDRESS_PATTERN = r"[A-Za-z0-9 ,.'/#-]{5,100}"


def validate_address(text):
    address = " ".join((text or "").split())
    if address == "":
        return False, "Address is required"
    if re.fullmatch(ADDRESS_PATTERN, address) is None:
        return False, "Address must be 5-100 characters (letters, numbers, spaces, . , ' / # -)"
    return True, address


# ===========================================================================
# 9) Fixed lists (whitelisting: only these values are accepted)
# ===========================================================================
DEPARTMENTS = [
    "Computer Science",
    "Information Systems",
    "Software Engineering",
    "Cyber Security",
    "Artificial Intelligence",
]
STATUSES = ["Active", "Suspended", "Graduated"]


def validate_department(text):
    value = (text or "").strip()
    if value not in DEPARTMENTS:
        return False, "Choose a valid department"
    return True, value


def validate_status(text):
    value = (text or "").strip()
    if value not in STATUSES:
        return False, "Choose a valid enrollment status"
    return True, value


# ===========================================================================
# 10) Academic fields  (regex for the format, then range check)
# ===========================================================================
def validate_level(text):
    value = (text or "").strip()
    if re.fullmatch(r"[1-4]", value) is None:
        return False, "Level must be a whole number from 1 to 4"
    return True, int(value)


GPA_PATTERN = r"[0-4](\.\d{1,2})?"


def validate_gpa(text):
    value = (text or "").strip()
    if re.fullmatch(GPA_PATTERN, value) is None:
        return False, "GPA must be a number from 0.00 to 4.00"
    gpa = float(value)
    if gpa < 0 or gpa > 4:
        return False, "GPA must be between 0.00 and 4.00"
    return True, gpa


CREDITS_PATTERN = r"[0-9]{1,3}"


def validate_credits(text):
    value = (text or "").strip()
    if re.fullmatch(CREDITS_PATTERN, value) is None:
        return False, "Credits must be a whole number from 0 to 160"
    credits = int(value)
    if credits > 160:
        return False, "Credits must be between 0 and 160"
    return True, credits


# ===========================================================================
# 11) Search box  (bounds check: limit the length before using it)
# ===========================================================================
MAX_SEARCH_LENGTH = 50


def clean_search(text):
    value = (text or "").strip()
    if len(value) > MAX_SEARCH_LENGTH:
        value = value[:MAX_SEARCH_LENGTH]
    return value
