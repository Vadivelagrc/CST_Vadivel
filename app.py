import os
import uuid
from datetime import datetime, timezone

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, send_from_directory, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import (
    LoginManager, UserMixin, login_user,
    logout_user, login_required, current_user
)
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configuration
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "development-secret-change-this"
)

app.config["SQLALCHEMY_DATABASE_URI"] = (
    f"postgresql+psycopg2://{os.environ.get('DB_USER', 'admin')}:"
    f"{os.environ.get('DB_PASSWORD', 'admin123')}@"
    f"{os.environ.get('DB_HOST', 'db')}/"
    f"{os.environ.get('DB_NAME', 'fileupload_db')}"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = "/uploads"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

ALLOWED_EXTENSIONS = {
    "pdf", "txt", "doc", "docx",
    "jpg", "jpeg", "png", "xlsx", "csv"
}


# Database Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )

    files = db.relationship("UploadedFile", backref="user", lazy=True)


class UploadedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    upload_path = db.Column(db.String(500), nullable=False)
    uploaded_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    user_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False
    )


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# Home Page
@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))

        if len(username) > 80 or len(password) < 8:
            flash("Username must be <=80 characters and password >=8.")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.")
            return redirect(url_for("register"))

        password_hash = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        user = User(
            username=username,
            password_hash=password_hash
        )

        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please login.")
        return redirect(url_for("login"))

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        if user and bcrypt.check_password_hash(
            user.password_hash, password
        ):
            login_user(user)
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")


# Logout
@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


# Dashboard
@app.route("/dashboard")
@login_required
def dashboard():
    files = UploadedFile.query.filter_by(
        user_id=current_user.id
    ).order_by(UploadedFile.uploaded_at.desc()).all()

    return render_template("dashboard.html", files=files)


# File Upload
@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    if "file" not in request.files:
        flash("No file selected.")
        return redirect(url_for("dashboard"))

    file = request.files["file"]

    if file.filename == "":
        flash("Please select a file.")
        return redirect(url_for("dashboard"))

    if not allowed_file(file.filename):
        flash("File type not allowed.")
        return redirect(url_for("dashboard"))

    original_filename = secure_filename(file.filename)

    # Unique filename prevents overwriting existing files
    stored_filename = f"{uuid.uuid4().hex}_{original_filename}"

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"], stored_filename
    )

    file.save(file_path)

    record = UploadedFile(
        original_filename=original_filename,
        stored_filename=stored_filename,
        upload_path=file_path,
        user_id=current_user.id
    )

    db.session.add(record)
    db.session.commit()

    flash("File uploaded successfully.")
    return redirect(url_for("dashboard"))

# Download File
@app.route("/download/<int:file_id>")
@login_required
def download_file(file_id):
    record = db.session.get(UploadedFile, file_id)

    if not record or record.user_id != current_user.id:
        abort(404)

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        record.stored_filename,
        as_attachment=True,
        download_name=record.original_filename
    )


# Initialize Database
with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
