"""Send the recovery code through Gmail SMTP.

Tries port 587 (STARTTLS) first, then port 465 (SSL), because some college /
office networks block one of them. On failure the real reason is printed in the
terminal, and (unless DEV_PRINT_CODE=0) the code is printed too so you can keep
testing.
"""
import os
import smtplib
import ssl
from email.message import EmailMessage


def _deliver(sender, password, msg):
    ctx = ssl.create_default_context()
    # WARNING: MAIL_DEBUG=1 prints your login (base64) to the terminal. Never share that output.
    debug = 1 if os.environ.get("MAIL_DEBUG") == "1" else 0
    errors = []
    for mode in ("587-starttls", "465-ssl"):
        try:
            if mode == "587-starttls":
                with smtplib.SMTP("smtp.gmail.com", 587, timeout=20, local_hostname="localhost") as s:
                    s.set_debuglevel(debug)
                    s.ehlo(); s.starttls(context=ctx); s.ehlo()
                    s.login(sender, password); s.send_message(msg)
            else:
                with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=ctx,
                                      local_hostname="localhost") as s:
                    s.set_debuglevel(debug)
                    s.login(sender, password); s.send_message(msg)
            return True, ""
        except smtplib.SMTPAuthenticationError:
            return False, ("Gmail rejected the login. Use a 16-character App Password "
                           "(2-Step Verification must be ON) and the same Gmail address.")
        except Exception as e:  # network / firewall / TLS problems
            errors.append(f"port {mode}: {type(e).__name__}: {e}")
    if errors and all("Disconnected" in e for e in errors):
        return False, ("Gmail closed the connection during login. This almost always means "
                       "GMAIL_APP_PASSWORD is not a valid 16-character App Password for the "
                       "GMAIL_ADDRESS account (a normal Gmail password will not work). "
                       "Details: " + " | ".join(errors))
    return False, " | ".join(errors)


def send_code(to_email, code):
    sender = os.environ.get("GMAIL_ADDRESS", "").strip()
    password = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "")
    show_code = os.environ.get("DEV_PRINT_CODE", "1") != "0"

    if not sender or not password:
        print(f"\n[DEV MODE - no Gmail configured] Recovery code for {to_email}: {code}\n")
        return True

    msg = EmailMessage()
    msg["Subject"] = "Your RuleAuth recovery code"
    msg["From"] = f"RuleAuth <{sender}>"
    msg["To"] = to_email
    msg.set_content(f"Your RuleAuth recovery code is: {code}\n\n"
                    "It expires in 10 minutes and works once.\n"
                    "If you did not request this, ignore this e-mail.")
    ok, err = _deliver(sender, password, msg)
    if ok:
        print(f"[mail] Code sent to {to_email}")
        if show_code:
            print(f"[DEV] Recovery code for {to_email}: {code}")
        return True
    print(f"\n[MAIL FAILED] {err}")
    if show_code:
        print(f"[DEV FALLBACK] Recovery code for {to_email}: {code}\n")
    return False