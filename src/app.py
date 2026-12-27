# Copyright © Devin B. Royal. All Rights Reserved.
"""JAVA1KIND™ AI Code Repair & Security Toolkit — J1K-CRS-003"""
import os, sys, secrets, shutil, tempfile
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from flask import (Flask, Blueprint, render_template, request,
                   redirect, url_for, flash, jsonify)
from flask_login import (LoginManager, UserMixin, login_required,
                         login_user, logout_user, current_user)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from core.code_repair import (CodeRepairScanner, PythonSyntaxAnalyzer,
                                   SecretScanner, BrokenImportDetector,
                                   InsecureConfigDetector, DependencyScanner,
                                   PreRepairBackupManager, RepairEngine)
    _scanner = CodeRepairScanner()
    _backup_mgr = PreRepairBackupManager()
    _HAS_ENGINE = True
except Exception:
    _HAS_ENGINE = False; _scanner = None; _backup_mgr = None

DATA_DIR = os.environ.get("DATA_DIR", str(Path.home() / ".java1kind" / "crs"))
Path(DATA_DIR).mkdir(parents=True, exist_ok=True)

app = Flask(__name__, template_folder="templates")
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    SQLALCHEMY_DATABASE_URI=f"sqlite:///{DATA_DIR}/app.db",
    SQLALCHEMY_TRACK_MODIFICATIONS=False, WTF_CSRF_TIME_LIMIT=None)
db = SQLAlchemy(app); csrf = CSRFProtect(app)
login_manager = LoginManager(app); login_manager.login_view = "auth.login"

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    email = db.Column(db.String(200), unique=True, nullable=False)
    password_hash = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    def set_password(self, p): self.password_hash = generate_password_hash(p)
    def check_password(self, p): return check_password_hash(self.password_hash, p)

class Repository(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    path = db.Column(db.String(500), default="")
    language = db.Column(db.String(50), default="python")
    status = db.Column(db.String(50), default="pending")
    total_findings = db.Column(db.Integer, default=0)
    critical = db.Column(db.Integer, default=0)
    high = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    findings = db.relationship("Finding", backref="repo", lazy="dynamic", cascade="all, delete-orphan")

class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    repo_id = db.Column(db.Integer, db.ForeignKey("repository.id"), nullable=False)
    category = db.Column(db.String(100), default="")
    severity = db.Column(db.String(20), default="info")
    title = db.Column(db.String(300), default="")
    description = db.Column(db.Text, default="")
    file_path = db.Column(db.String(500), default="")
    line_number = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(50), default="open")
    proposed_repair = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

@login_manager.user_loader
def load_user(uid): return db.session.get(User, int(uid))

auth = Blueprint("auth", __name__)

@auth.route("/setup", methods=["GET","POST"])
def setup():
    if User.query.first(): return redirect(url_for("auth.login"))
    if request.method == "POST":
        u = User(name=request.form["name"], email=request.form["email"])
        u.set_password(request.form["password"])
        db.session.add(u); db.session.commit(); login_user(u)
        flash("Account created!", "success"); return redirect(url_for("main.dashboard"))
    return render_template("setup.html")

@auth.route("/login", methods=["GET","POST"])
def login():
    if current_user.is_authenticated: return redirect(url_for("main.dashboard"))
    if not User.query.first(): return redirect(url_for("auth.setup"))
    if request.method == "POST":
        u = User.query.filter_by(email=request.form["email"]).first()
        if u and u.check_password(request.form["password"]):
            login_user(u); return redirect(request.args.get("next") or url_for("main.dashboard"))
        flash("Invalid credentials.", "error")
    return render_template("login.html")

@auth.route("/logout")
@login_required
def logout(): logout_user(); return redirect(url_for("auth.login"))

main = Blueprint("main", __name__)

@main.route("/")
@login_required
def dashboard():
    repos = Repository.query.count()
    findings = Finding.query.count()
    critical = Finding.query.filter_by(severity="critical").count()
    high = Finding.query.filter_by(severity="high").count()
    open_f = Finding.query.filter_by(status="open").count()
    recent = Repository.query.order_by(Repository.created_at.desc()).limit(5).all()
    return render_template("dashboard.html", repos=repos, findings=findings,
                           critical=critical, high=high, open_f=open_f, recent=recent)

@main.route("/repositories", methods=["GET","POST"])
@login_required
def repositories():
    if request.method == "POST":
        name = request.form.get("name","").strip()
        path = request.form.get("path","").strip()
        r = Repository(name=name, path=path)
        db.session.add(r); db.session.commit()
        flash(f"Repository '{name}' added.", "success")
        return redirect(url_for("main.repo_detail", rid=r.id))
    return render_template("repositories.html",
        repos=Repository.query.order_by(Repository.created_at.desc()).all())

@main.route("/repositories/<int:rid>")
@login_required
def repo_detail(rid):
    r = Repository.query.get_or_404(rid)
    findings = r.findings.order_by(Finding.severity.desc(), Finding.created_at.desc()).all()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings: sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    return render_template("repo_detail.html", repo=r, findings=findings, sev_counts=sev_counts)

@main.route("/repositories/<int:rid>/scan", methods=["POST"])
@login_required
def run_scan(rid):
    r = Repository.query.get_or_404(rid)
    if not _HAS_ENGINE:
        return jsonify({"ok": False, "error": "Scanner engine not available"}), 500
    path = r.path.strip()
    if not path or not Path(path).exists():
        return jsonify({"ok": False, "error": f"Path does not exist: {path}"}), 400
    try:
        report = _scanner.scan(path)
        # Clear old findings for this repo
        Finding.query.filter_by(repo_id=rid).delete()
        saved = 0
        for finding in report.findings:
            sev = finding.severity if isinstance(finding.severity, str) else finding.severity.value
            cat = finding.category if isinstance(finding.category, str) else finding.category.value
            f = Finding(
                repo_id=rid, category=cat, severity=sev,
                title=finding.title, description=finding.description,
                file_path=finding.file_path, line_number=finding.line_number,
                proposed_repair=finding.proposed_repair or ""
            )
            db.session.add(f); saved += 1
        r.total_findings = saved
        r.critical = sum(1 for f in report.findings if (f.severity if isinstance(f.severity,str) else f.severity.value) == "critical")
        r.high = sum(1 for f in report.findings if (f.severity if isinstance(f.severity,str) else f.severity.value) == "high")
        r.status = "scanned"
        r.language = ",".join(report.languages_detected) if hasattr(report,"languages_detected") else "python"
        db.session.commit()
        return jsonify({"ok": True, "findings": saved, "critical": r.critical, "high": r.high})
    except Exception as ex:
        r.status = "error"; db.session.commit()
        return jsonify({"ok": False, "error": str(ex)}), 500

@main.route("/findings/<int:fid>/dismiss", methods=["POST"])
@login_required
def dismiss_finding(fid):
    f = Finding.query.get_or_404(fid)
    f.status = "dismissed"; db.session.commit()
    return jsonify({"ok": True})

@main.route("/api/stats")
@login_required
def api_stats():
    return jsonify({"repos": Repository.query.count(),
                    "findings": Finding.query.count(),
                    "critical": Finding.query.filter_by(severity="critical").count(),
                    "engine_active": _HAS_ENGINE})

app.register_blueprint(auth); app.register_blueprint(main)

@app.after_request
def inject_csrf_cookie(response):
    try: response.set_cookie("csrf_token", generate_csrf(), httponly=False, samesite="Lax")
    except: pass
    return response

@app.before_request
def first_run_check():
    from flask import request as req
    allowed = ["auth.setup","auth.login","static"]
    if req.endpoint and not any(req.endpoint.startswith(e) for e in allowed):
        if not User.query.first(): return redirect(url_for("auth.setup"))

with app.app_context(): db.create_all()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", os.environ.get("FLASK_PORT", 5003)))
    print(f"JAVA1KIND™ Code Repair & Security — http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port)
# Copyright © Devin B. Royal. All Rights Reserved.
