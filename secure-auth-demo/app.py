from flask import Flask, request, session, redirect, url_for, abort, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "CHANGE_ME_TO_A_RANDOM_SECRET"  # demo only; change in real systems

# Demo users (in real apps: store in DB)
USERS = {
    "alice": {
        "password_hash": generate_password_hash("Password123!"),
        "role": "user",
    },
    "admin": {
        "password_hash": generate_password_hash("AdminPass123!"),
        "role": "admin",
    },
}

LOGIN_PAGE = """
<!doctype html>
<html>
  <head><title>Secure Auth RBAC Demo</title></head>
  <body>
    <h2>Login</h2>
    {% if error %}<p style="color:red">{{ error }}</p>{% endif %}
    <form method="POST">
      <label>Username</label><br>
      <input name="username" autocomplete="username" /><br><br>
      <label>Password</label><br>
      <input name="password" type="password" autocomplete="current-password" /><br><br>
      <button type="submit">Login</button>
    </form>

    <hr>
    <p><b>Demo accounts</b></p>
    <ul>
      <li>alice / Password123! (role: user)</li>
      <li>admin / AdminPass123! (role: admin)</li>
    </ul>
  </body>
</html>
"""

HOME_PAGE = """
<!doctype html>
<html>
  <head><title>Home</title></head>
  <body>
    <h2>Home</h2>
    {% if user %}
      <p>Logged in as <b>{{ user }}</b> (role: <b>{{ role }}</b>)</p>
      <ul>
        <li><a href="{{ url_for('user_area') }}">User Area</a></li>
        <li><a href="{{ url_for('admin_area') }}">Admin Area</a></li>
        <li><a href="{{ url_for('logout') }}">Logout</a></li>
      </ul>
    {% else %}
      <p>You are not logged in.</p>
      <a href="{{ url_for('login') }}">Login</a>
    {% endif %}
  </body>
</html>
"""

USER_AREA_PAGE = """
<!doctype html>
<html>
  <head><title>User Area</title></head>
  <body>
    <h2>User Area</h2>
    <p>Only authenticated users can access this page.</p>
    <a href="{{ url_for('home') }}">Back</a>
  </body>
</html>
"""

ADMIN_AREA_PAGE = """
<!doctype html>
<html>
  <head><title>Admin Area</title></head>
  <body>
    <h2>Admin Area</h2>
    <p>Only <b>admin</b> can access this page.</p>
    <a href="{{ url_for('home') }}">Back</a>
  </body>
</html>
"""


def require_login():
    """Backend-first validation: never trust frontend links/buttons."""
    if "username" not in session:
        return redirect(url_for("login"))
    return None


def require_role(role: str):
    """Simple RBAC check."""
    if "username" not in session:
        return redirect(url_for("login"))
    if session.get("role") != role:
        abort(403)
    return None


@app.after_request
def set_security_headers(resp):
    # Minimal security headers (demo)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    # Basic CSP: allow only self resources (fine for this demo)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return resp


@app.route("/")
def home():
    return render_template_string(
        HOME_PAGE,
        user=session.get("username"),
        role=session.get("role"),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_PAGE, error=None)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    user = USERS.get(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return render_template_string(LOGIN_PAGE, error="Invalid credentials.")

    # Session-based auth
    session["username"] = username
    session["role"] = user["role"]
    return redirect(url_for("home"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/user")
def user_area():
    guard = require_login()
    if guard:
        return guard
    return render_template_string(USER_AREA_PAGE)


@app.route("/admin")
def admin_area():
    guard = require_role("admin")
    if guard:
        return guard
    return render_template_string(ADMIN_AREA_PAGE)


@app.errorhandler(403)
def forbidden(_):
    return (
        "<h2>403 Forbidden</h2><p>Access denied by backend authorization.</p>"
        "<p><a href='/'>Back</a></p>",
        403,
    )


if __name__ == "__main__":
    # Run: python app.py  (then open http://127.0.0.1:5000)
    app.run(debug=True)
