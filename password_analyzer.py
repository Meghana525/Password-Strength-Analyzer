import re
import random
import string
import hashlib
import sqlite3

# -----------------------------
# DATABASE SETUP
# -----------------------------
conn = sqlite3.connect("password_history.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password_hash TEXT UNIQUE
)
""")
conn.commit()

# -----------------------------
# COMMON PASSWORDS
# -----------------------------
common_passwords = {
    "password",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "password123"
}

# -----------------------------
# HASH FUNCTION
# -----------------------------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# -----------------------------
# CHECK PASSWORD REUSE
# -----------------------------
def password_used_before(password):
    password_hash = hash_password(password)

    cursor.execute(
        "SELECT * FROM password_history WHERE password_hash=?",
        (password_hash,)
    )

    return cursor.fetchone() is not None

# -----------------------------
# SAVE PASSWORD
# -----------------------------
def save_password(password):
    password_hash = hash_password(password)

    try:
        cursor.execute(
            "INSERT INTO password_history(password_hash) VALUES(?)",
            (password_hash,)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        pass

# -----------------------------
# GENERATE STRONG PASSWORD
# -----------------------------
def generate_strong_password(length=12):
    characters = (
        string.ascii_uppercase +
        string.ascii_lowercase +
        string.digits +
        "!@#$%^&*"
    )

    while True:
        password = ''.join(
            random.choice(characters)
            for _ in range(length)
        )

        if (
            re.search(r"[A-Z]", password)
            and re.search(r"[a-z]", password)
            and re.search(r"\d", password)
            and re.search(r"[!@#$%^&*]", password)
        ):
            return password

# -----------------------------
# ANALYZE PASSWORD
# -----------------------------
def analyze_password(password):
    score = 0
    suggestions = []

    # Length
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        suggestions.append(
            "Increase password length to at least 12 characters."
        )

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        suggestions.append(
            "Add at least one uppercase letter."
        )

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        suggestions.append(
            "Add at least one lowercase letter."
        )

    # Number
    if re.search(r"\d", password):
        score += 1
    else:
        suggestions.append(
            "Add at least one number."
        )

    # Special Character
    if re.search(r"[!@#$%^&*]", password):
        score += 1
    else:
        suggestions.append(
            "Add at least one special character."
        )

    # Common Password Check
    if password.lower() in common_passwords:
        suggestions.append(
            "This is a commonly used password."
        )
        score -= 2

    # Reuse Check
    if password_used_before(password):
        suggestions.append(
            "You have used this password before."
        )
        score -= 2

    # Strength Rating
    if score <= 2:
        strength = "Weak"
    elif score <= 5:
        strength = "Moderate"
    else:
        strength = "Strong"

    return strength, suggestions

# -----------------------------
# MAIN PROGRAM
# -----------------------------
print("=" * 50)
print("PASSWORD STRENGTH ANALYZER")
print("=" * 50)

password = input("\nEnter a password: ")

strength, suggestions = analyze_password(password)

print("\nPassword Strength:", strength)

if suggestions:
    print("\nSuggestions:")
    for suggestion in suggestions:
        print("-", suggestion)

if strength != "Strong":
    print("\nSuggested Strong Password:")
    print(generate_strong_password())

save_password(password)

print("\nPassword recorded securely (hashed).")

conn.close()