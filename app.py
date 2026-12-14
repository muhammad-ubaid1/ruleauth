"""RuleAuth: rule-based CAPTCHA authentication (Flask)."""
import os
import re
import secrets
import sqlite3
import time

from dotenv import load_dotenv
from flask import (Flask, flash, jsonify, redirect, render_template, request,
                   session, url_for)

load_dotenv()
import mailer, models, rules  # noqa: E402

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

ROUNDS_REQUIRED = 2          # consecutive correct answers needed to log in
CHALLENGE_TTL = 120          # seconds a challenge stays valid
CHANGE_WINDOW = 300          # seconds allowed to finish "change rule" after re-check
USER_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
FAKE_RULE = {"filter": "x % 7 == 3", "map": "x", "agg": "sum"}

models.init_db()


def rule_from_form(form):
    return rules.validate_rule({"filter": form.get("filter"), "map": form.get("map"),
                                "agg": form.get("agg")})


def current_user():
    return models.get_user_by_id(session.get("user_id") or -1)


def new_challenge(rule):
    try:
        nums = rules.generate_challenge(rule)
    except rules.RuleError:
        nums = rules.make_numbers()
    return nums


@app.context_processor
def inject():
    return {"presets": rules.PRESETS, "aggs": rules.AGG_LABELS}


@app.route("/")
def home():
    return redirect(url_for("dashboard" if session.get("user_id") else "login"))


# ---------------- register ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        if not USER_RE.match(username):
            flash("Username: 3-20 letters, digits or underscore.", "error")
        elif not EMAIL_RE.match(email):
            flash("Enter a valid e-mail.", "error")
        else:
            try:
                rule = rule_from_form(request.form)
                models.create_user(username, email, rules.dumps(rule))
                flash("Account created. Log in with your rule.", "success")
                return redirect(url_for("login"))
            except rules.RuleError as e:
                flash(str(e), "error")
            except sqlite3.IntegrityError:
                flash("Username or e-mail already registered.", "error")
    return render_template("register.html")


@app.route("/api/test_rule", methods=["POST"])
def api_test_rule():
    try:
        rule = rules.validate_rule(request.get_json(force=True))
        nums = rules.generate_challenge(rule)
        ans, chosen = rules.apply_rule(rule, nums)
        return jsonify(ok=True, numbers=nums, selected=chosen, answer=ans,
                       description=rules.describe(rule))
    except rules.RuleError as e:
        return jsonify(ok=False, error=str(e)), 400


# ---------------- login ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        user = models.get_user(username)
        if not user:                                   # step 1: is the username valid?
            flash("Invalid username. Please check it or create an account.", "error")
            return render_template("login.html", username=username)
        if models.is_locked(user):
            flash("This account is temporarily locked after too many failed attempts. "
                  "Try again in a few minutes.", "error")
            return render_template("login.html", username=username)
        session.clear()
        session.update(pending_user=username, round=0)
        return redirect(url_for("challenge"))
    return render_template("login.html", username="")


@app.route("/challenge", methods=["GET", "POST"])
def challenge():
    username = session.get("pending_user")
    user = models.get_user(username) if username else None
    if not user:
        return redirect(url_for("login"))

    if request.method == "POST":
        nums, exp = session.pop("numbers", None), session.pop("expires", 0)
        if models.is_locked(user):
            session.clear()
            flash("Account temporarily locked. Try again in a few minutes.", "error")
            return redirect(url_for("login"))
        rule = rules.loads(models.decrypt_rule(user))
        if nums and time.time() <= exp and rules.verify(rule, nums, request.form.get("answer", "")):
            session["round"] += 1
            if session["round"] >= ROUNDS_REQUIRED:
                models.clear_failures(user["id"])
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("dashboard"))
            flash(f"Correct! Now round {session['round'] + 1} of {ROUNDS_REQUIRED}.", "success")
        else:
            models.register_failure(user["id"])
            session.clear()
            flash("Wrong answer or challenge expired. Please start again.", "error")
            return redirect(url_for("login"))

    rule = rules.loads(models.decrypt_rule(user))
    nums = new_challenge(rule)
    session["numbers"], session["expires"] = nums, time.time() + CHALLENGE_TTL
    return render_template("challenge.html", numbers=nums, round=session["round"] + 1,
                           total=ROUNDS_REQUIRED, heading="Solve the challenge",
                           sub="Apply your secret rule to these numbers.", step=True,
                           cancel=url_for("login"))


# ---------------- dashboard / change rule ----------------
@app.route("/dashboard")
def dashboard():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=user)


@app.route("/change-rule", methods=["GET", "POST"])
def change_rule():
    """Step 1: re-prove identity with ONE challenge on the current rule."""
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        nums, exp = session.pop("cr_numbers", None), session.pop("cr_expires", 0)
        rule = rules.loads(models.decrypt_rule(user))
        if nums and time.time() <= exp and rules.verify(rule, nums, request.form.get("answer", "")):
            session["cr_ok"] = time.time()
            return redirect(url_for("change_rule_new"))
        models.register_failure(user["id"])
        if models.is_locked(models.get_user_by_id(user["id"])):
            session.clear()
            flash("Too many failed attempts. Account locked for a few minutes.", "error")
            return redirect(url_for("login"))
        flash("Wrong answer. Try again.", "error")
    rule = rules.loads(models.decrypt_rule(user))
    nums = new_challenge(rule)
    session["cr_numbers"], session["cr_expires"] = nums, time.time() + CHALLENGE_TTL
    return render_template("challenge.html", numbers=nums, heading="Confirm it's you",
                           sub="Solve this with your CURRENT rule before you can change it.",
                           step=False, cancel=url_for("dashboard"))


@app.route("/change-rule/new", methods=["GET", "POST"])
def change_rule_new():
    """Step 2: choose the new rule (only within a few minutes of step 1)."""
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if time.time() - session.get("cr_ok", 0) > CHANGE_WINDOW:
        session.pop("cr_ok", None)
        return redirect(url_for("change_rule"))
    if request.method == "POST":
        try:
            models.set_rule(user["id"], rules.dumps(rule_from_form(request.form)))
            session.pop("cr_ok", None)
            flash("Your rule has been changed. Use the new rule next time you log in.", "success")
            return redirect(url_for("dashboard"))
        except rules.RuleError as e:
            flash(str(e), "error")
    return render_template("change_rule.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------- forgot rule ----------------
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        session.clear()
        if EMAIL_RE.match(email):
            user = models.get_user_by_email(email)
            if user:
                mailer.send_code(email, models.create_otp(user["id"]))
            session["reset_email"] = email
        flash("If that e-mail is registered, a 6-digit code has been sent.", "success")
        return redirect(url_for("verify_code"))
    return render_template("forgot.html")


@app.route("/verify-code", methods=["GET", "POST"])
def verify_code():
    email = session.get("reset_email")
    if not email:
        return redirect(url_for("forgot"))
    if request.method == "POST":
        user = models.get_user_by_email(email)
        if user and models.check_otp(user["id"], request.form.get("code", "")):
            session["reset_user"] = user["id"]
            session.pop("reset_email", None)
            return redirect(url_for("reset_rule"))
        flash("Invalid or expired code.", "error")
    return render_template("verify.html")


@app.route("/reset-rule", methods=["GET", "POST"])
def reset_rule():
    uid = session.get("reset_user")
    if not uid:
        return redirect(url_for("forgot"))
    if request.method == "POST":
        try:
            models.set_rule(uid, rules.dumps(rule_from_form(request.form)))
            session.clear()
            flash("Rule updated. Log in with your new rule.", "success")
            return redirect(url_for("login"))
        except rules.RuleError as e:
            flash(str(e), "error")
    return render_template("reset.html")


if __name__ == "__main__":
    app.run(debug=False)
