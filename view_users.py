"""Show saved users.   python view_users.py              (usernames + e-mails)
                       python view_users.py --show-rules  (also decrypt the rules)
For lab/demo use only: it needs the same encryption key the app uses."""
import sys
import time
from dotenv import load_dotenv
load_dotenv()
import models
import rules

show = "--show-rules" in sys.argv
with models.db() as con:
    users = con.execute("SELECT * FROM users ORDER BY id").fetchall()

if not users:
    sys.exit("No users registered yet.")
for u in users:
    print("-" * 60)
    print(f"ID        : {u['id']}")
    print(f"Username  : {u['username']}")
    print(f"E-mail    : {u['email']}")
    print(f"Created   : {time.strftime('%Y-%m-%d %H:%M', time.localtime(u['created_at']))}")
    print(f"Locked    : {'yes' if models.is_locked(u) else 'no'}")
    if show:
        try:
            r = rules.loads(models.decrypt_rule(u))
            print(f"Rule      : {rules.describe(r)}")
        except Exception:
            print("Rule      : (cannot decrypt - wrong or missing encryption key)")
    else:
        print(f"Rule (enc): {bytes(u['rule_enc'])[:40].decode(errors='replace')}...")
print("-" * 60)