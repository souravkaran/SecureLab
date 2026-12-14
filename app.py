from markupsafe import Markup
from flask import Flask, render_template, abort, request, redirect, url_for
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Database file will be created inside your project folder
DATABASE = Path(__file__).with_name("securelab.db")


# -----------------------------------------
# DATABASE CONNECTION
# -----------------------------------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# -----------------------------------------
# CREATE TABLES AND DEMO ACCOUNTS
# -----------------------------------------

def initialize_database():

    connection = get_db()
    cursor = connection.cursor()

    # Vulnerable table: plaintext passwords are used
    # ONLY with dummy accounts for this local demonstration.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS lab_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)

    # Secure table: passwords are stored as hashes.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS secure_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    # Add vulnerable demo account if table is empty
    cursor.execute("SELECT COUNT(*) FROM lab_users")

    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT INTO lab_users (username, password) VALUES (?, ?)",
            ("admin", "lab123")
        )

    # Add secure demo account if table is empty
    cursor.execute("SELECT COUNT(*) FROM secure_users")

    if cursor.fetchone()[0] == 0:
        password_hash = generate_password_hash("lab123")

        cursor.execute(
            "INSERT INTO secure_users (username, password_hash) VALUES (?, ?)",
            ("admin", password_hash)
        )

    connection.commit()
    connection.close()


# -----------------------------------------
# DASHBOARD
# -----------------------------------------

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


# -----------------------------------------
# MODE SELECTION
# -----------------------------------------

@app.route("/mode/<mode>")
def security_mode(mode):

    if mode not in ["vulnerable", "secure"]:
        abort(404)

    if mode == "vulnerable":
        title = "Vulnerable Mode"
    else:
        title = "Secure Mode"

    return render_template(
        "mode.html",
        mode=mode,
        title=title
    )


# -----------------------------------------
# LOGIN SYSTEM
# -----------------------------------------

@app.route("/login/<mode>", methods=["GET", "POST"])
def login(mode):

    if mode not in ["vulnerable", "secure"]:
        abort(404)

    message = None
    success = False

    if request.method == "POST":

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        connection = get_db()
        cursor = connection.cursor()

        if mode == "vulnerable":

            # INTENTIONALLY UNSAFE SQL:
            # Used only to demonstrate SQL Injection locally.
            query = (
                "SELECT * FROM lab_users WHERE username = '"
                + username
                + "' AND password = '"
                + password
                + "'"
            )

            try:
                cursor.execute(query)
                user = cursor.fetchone()

                if user:
                    success = True
                    message = "Login successful! Vulnerable authentication accepted the input."
                else:
                    message = "Login failed. Username or password is incorrect."

            except sqlite3.Error:
                message = "SQL query error. Check the input and try again."

        else:

            # SECURE SQL:
            # Parameterized query prevents SQL injection.
            cursor.execute(
                "SELECT * FROM secure_users WHERE username = ?",
                (username,)
            )

            user = cursor.fetchone()

            if user and check_password_hash(user["password_hash"], password):
                success = True
                message = "Secure login successful! Password hash verified."
            else:
                message = "Secure login failed. Invalid username or password."

        connection.close()

    return render_template(
        "login.html",
        mode=mode,
        title="Vulnerable Login" if mode == "vulnerable" else "Secure Login",
        message=message,
        success=success
    )


# -----------------------------------------
# START APPLICATION
# -----------------------------------------
@app.route("/search/<mode>")
def search_demo(mode):
    if mode not in ["vulnerable", "secure"]:
        abort(404)

    query = request.args.get("q", "")

    if mode == "vulnerable":
        display_query = Markup(query)
    else:
        display_query = query

    return render_template(
        "search.html",
        mode=mode,
        query=display_query
    )

def initialize_comments_table():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS lab_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mode TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)



# Initialize Stored XSS comments table
def initialize_comments_table():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS lab_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mode TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)


# Stored XSS demonstration
@app.route("/comments/<mode>", methods=["GET", "POST"])
def comments_demo(mode):

    if mode not in ["vulnerable", "secure"]:
        abort(404)

    initialize_comments_table()

    # Save submitted comment
    if request.method == "POST":

        content = request.form.get("content", "").strip()

        if content:
            with sqlite3.connect(DATABASE) as conn:
                conn.execute(
                    """
                    INSERT INTO lab_comments (mode, content)
                    VALUES (?, ?)
                    """,
                    (mode, content)
                )

        return redirect(url_for("comments_demo", mode=mode))

    # Retrieve saved comments
    with sqlite3.connect(DATABASE) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            """
            SELECT * FROM lab_comments
            WHERE mode = ?
            ORDER BY id DESC
            """,
            (mode,)
        ).fetchall()

    # Prepare comments for display
    comments = []

    for row in rows:
        comments.append({
            "id": row["id"],
            "content": row["content"],
            "created_at": row["created_at"]
        })

    return render_template(
        "comments.html",
        mode=mode,
        comments=comments
    )


# Start Flask application

# Security Comparison Page
@app.route("/comparison")
def comparison():
    return render_template("comparison.html")


# Start Flask application
if __name__ == "__main__":
    initialize_database()

    # Local machine only
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
