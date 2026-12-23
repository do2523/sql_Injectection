"""
INTENTIONALLY VULNERABLE login + blog app for learning SQL injection.
Do NOT deploy this anywhere. It only listens on 127.0.0.1.

Run:   python app.py
Open:  http://127.0.0.1:8000
"""
import sqlite3
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse
from html import escape

DB = "lab.db"
SESSIONS = {}  # session_id -> username


def init_db():
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS posts;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
        CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT, body TEXT, author TEXT);
        INSERT INTO users (username, password, role) VALUES
            ('admin', 'S3cr3t!Adm1n#2026', 'admin'),
            ('alice', 'alicepassword123', 'user'),
            ('bob',   'hunter2',          'user');
        INSERT INTO posts (title, body, author) VALUES
            ('Welcome to the blog', 'This is the first post. Glad you could log in!', 'admin'),
            ('Why I love SQLite', 'Tiny, fast, and lives in a single file.', 'alice'),
            ('Weekend hiking trip', 'Went up the mountain trail, the view was amazing.', 'bob');
    """)
    con.commit()
    con.close()


PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
 body {{ font-family: system-ui, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 16px; color:#222 }}
 form {{ display:flex; flex-direction:column; gap:10px; max-width:320px }}
 input, button {{ padding:8px; font-size:15px }}
 .post {{ border-bottom:1px solid #ddd; padding:12px 0 }}
 .err {{ color:#b00020 }}
 .sql {{ background:#f4f4f4; padding:8px; font-family:monospace; white-space:pre-wrap; font-size:13px }}
 nav {{ display:flex; justify-content:space-between; align-items:center }}
</style></head><body>{body}</body></html>"""


def login_page(error="", sql=""):
    body = "<h1>Login</h1>"
    if error:
        body += f'<p class="err">{escape(error)}</p>'
    if sql:
        body += f'<p>Query that ran:</p><div class="sql">{escape(sql)}</div>'
    body += """
    <form method="POST" action="/login">
      <input name="username" placeholder="Username" maxlength="20">
      <input name="password" type="password" placeholder="Password" maxlength="20">
      <button type="submit">Log in</button>
    </form>"""
    return PAGE.format(title="Login", body=body)


class Handler(BaseHTTPRequestHandler):
    def current_user(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie.get("session")
        return SESSIONS.get(sid.value) if sid else None

    def send_html(self, html, status=200, headers=None):
        data = html.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, headers=None):
        self.send_response(302)
        self.send_header("Location", location)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            return self.redirect("/blog" if self.current_user() else "/login")
        if path == "/login":
            return self.send_html(login_page())
        if path == "/logout":
            return self.redirect("/login", {"Set-Cookie": "session=; Max-Age=0; Path=/"})
        if path == "/blog":
            user = self.current_user()
            if not user:
                return self.redirect("/login")
            con = sqlite3.connect(DB)
            posts = con.execute("SELECT title, body, author FROM posts").fetchall()
            con.close()
            body = f'<nav><h1>The Blog</h1><span>Logged in as <b>{escape(user)}</b> · <a href="/logout">Log out</a></span></nav>'
            for title, text, author in posts:
                body += f'<div class="post"><h2>{escape(title)}</h2><p>{escape(text)}</p><small>by {escape(author)}</small></div>'
            return self.send_html(PAGE.format(title="Blog", body=body))
        self.send_html("Not found", 404)

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self.send_html("Not found", 404)
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        # !!! VULNERABLE: user input is pasted straight into the SQL string !!!
        sql = f"SELECT username FROM users WHERE username = '{username}' AND password = '{password}'"
        print("[SQL]", sql)

        con = sqlite3.connect(DB)
        try:
            row = con.execute(sql).fetchone()
        except sqlite3.Error as e:
            con.close()
            return self.send_html(login_page(f"Database error: {e}", sql), 500)
        con.close()

        if row:
            sid = secrets.token_hex(16)
            SESSIONS[sid] = row[0]
            return self.redirect("/blog", {"Set-Cookie": f"session={sid}; HttpOnly; Path=/"})
        return self.send_html(login_page("Invalid username or password.", sql), 401)


if __name__ == "__main__":
    init_db()
    print("Vulnerable lab running at http://127.0.0.1:8000  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
