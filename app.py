from dotenv import load_dotenv
load_dotenv()
from flask import Flask, render_template, redirect, url_for, flash, session, request
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from models import db, User
from config import Config
from google_auth_oauthlib.flow import Flow
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
import base64
import email


app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

with app.app_context():
    db.create_all()


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ---------------- Helper Functions ----------------

def scan_email_for_threats(body, subject=""):
    threats = []
    text = subject + " " + body

    if "http" in text and any(tld in text for tld in [".tk", ".ml", ".ga", ".cf", ".xyz"]):
        threats.append("Phishing URL detected")

    if "password" in text.lower():
        threats.append("Possible plaintext password leaked")

    return threats


def decode_email(msg_raw):
    msg_bytes = base64.urlsafe_b64decode(msg_raw.encode("ASCII"))
    mime_msg = email.message_from_bytes(msg_bytes)

    body = ""

    if mime_msg.is_multipart():
        for part in mime_msg.walk():
            if part.get_content_type() == "text/plain":
                body = part.get_payload(decode=True).decode(errors="ignore")
                break
    else:
        body = mime_msg.get_payload(decode=True).decode(errors="ignore")

    subject = mime_msg.get("Subject")
    return subject, body


# ---------------- Routes ----------------

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("inbox"))
    return redirect(url_for("login"))


# ---------------- Register ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email_input = request.form["email"].lower()
        name = request.form["name"]
        password = request.form["password"]

        if User.query.filter_by(email=email_input).first():
            flash("Email already exists")
            return redirect(url_for("register"))

        new_user = User(
            email=email_input,
            name=name,
            password=generate_password_hash(password)
        )
        db.session.add(new_user)
        db.session.commit()

        flash("Registered successfully. Login now.")
        return redirect(url_for("login"))

    return render_template("register.html")


# ---------------- Login ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email_input = request.form["email"].lower()
        password = request.form["password"]

        user = User.query.filter_by(email=email_input).first()

        if user and user.password and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for("inbox"))

        flash("Invalid credentials")

    return render_template("login.html")


# ---------------- Logout ----------------

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# ---------------- Google OAuth2 ----------------

@app.route("/connect_gmail")
@login_required
def connect_gmail():

    flow = Flow.from_client_config(
        client_config={
            "web": {
                "client_id": Config.GOOGLE_CLIENT_ID,
                "client_secret": Config.GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token"
            }
        },
        scopes=[
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.send"
        ],
        redirect_uri=Config.GOOGLE_REDIRECT_URI
    )

    auth_url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true"
    )

    session["oauth_state"] = state
    return redirect(auth_url)


@app.route("/oauth2callback")
@login_required
def oauth2callback():

    state = session["oauth_state"]

    flow = Flow.from_client_config(
        client_config={
            "web": {
                "client_id": Config.GOOGLE_CLIENT_ID,
                "client_secret": Config.GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token"
            }
        },
        scopes=[
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.send"
        ],
        state=state,
        redirect_uri=Config.GOOGLE_REDIRECT_URI
    )

    flow.fetch_token(authorization_response=request.url)
    creds = flow.credentials

    current_user.access_token = creds.token
    current_user.refresh_token = creds.refresh_token
    current_user.token_expiry = creds.expiry

    db.session.commit()

    flash("Gmail connected successfully")
    return redirect(url_for("inbox"))


# ---------------- Inbox ----------------

@app.route("/inbox")
@login_required
def inbox():

    if not current_user.access_token:
        flash("Connect Gmail first")
        return redirect(url_for("connect_gmail"))

    creds = Credentials(
        token=current_user.access_token,
        refresh_token=current_user.refresh_token,
        token_uri="https://oauth2.googleapis.com/token",
        client_id=Config.GOOGLE_CLIENT_ID,
        client_secret=Config.GOOGLE_CLIENT_SECRET
    )

    emails_list = []

    try:
        service = build("gmail", "v1", credentials=creds)
        results = service.users().messages().list(
            userId="me",
            maxResults=10
        ).execute()

        messages = results.get("messages", [])

        for msg in messages:
            msg_data = service.users().messages().get(
                userId="me",
                id=msg["id"],
                format="raw"
            ).execute()

            subject, body = decode_email(msg_data["raw"])
            threats = scan_email_for_threats(body, subject)

            emails_list.append({
                "subject": subject,
                "body": body[:200] + "..." if len(body) > 200 else body,
                "threats": threats,
                "risk": "CRITICAL" if threats else "SAFE"
            })

    except Exception as e:
        flash("Failed to fetch emails: " + str(e))

    return render_template("inbox.html", emails=emails_list)


# ---------------- Compose (placeholder) ----------------

@app.route("/compose", methods=["GET", "POST"])
@login_required
def compose():
    flash("Compose feature is under development.")
    return render_template("compose.html")


# ---------------- Run App ----------------
if __name__ == "__main__":
    app.run(debug=True)
