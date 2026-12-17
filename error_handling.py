"""Error Handling - generic messages for users, technical details in a protected log.

Idea:
  * Wrap code that may raise an exception in try / except (specific type) / finally.
  * The user only sees a generic message - no table names, no SQL,
    no traceback, no file names.
  * Technical details (exception type + message + location) are written to a
    protected log file: instance/logs/portal.log
  * Catch specific exception types (sqlite3.Error, ValueError, HTTPException...)
    instead of a general Exception, except in the final 500 error handler.
"""

import logging
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "instance", "logs")
LOG_FILE = os.path.join(LOG_DIR, "portal.log")
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("portal")
logger.setLevel(logging.INFO)
if not logger.handlers:
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)

# Generic message shown to the user when a server or database error happens
GENERIC_ERROR = "Something went wrong while processing your request. Please try again later."

# Generic messages for HTTP error pages
ERROR_MESSAGES = {
    400: ("Bad Request", "The request could not be processed. Please check your input and try again."),
    403: ("Access Denied", "You do not have permission to view this page."),
    404: ("Page Not Found", "The page you are looking for does not exist."),
    405: ("Method Not Allowed", "That action is not allowed on this page."),
    500: ("Something Went Wrong", GENERIC_ERROR),
}


def get_error_message(code):
    """Return (title, generic message) for an HTTP status code."""
    if code in ERROR_MESSAGES:
        return ERROR_MESSAGES[code]
    if code < 500:
        return ERROR_MESSAGES[400]
    return ERROR_MESSAGES[500]
