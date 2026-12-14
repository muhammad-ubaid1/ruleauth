"""Check your Gmail settings:  python test_mail.py your_other_address@gmail.com"""
import sys
from dotenv import load_dotenv
load_dotenv()
import mailer

to = sys.argv[1] if len(sys.argv) > 1 else None
if not to:
    sys.exit("Usage: python test_mail.py recipient@example.com")
print("Result:", "SENT" if mailer.send_code(to, "123456") else "FAILED (see message above)")
