# IOCL Karnal Gate Pass – Django starter

Milestone 1 includes email/password login, vendor registration, unique vendor code, operations handled, Plant Manager role, and Gmail OTP password reset.

## Setup (Windows PowerShell)
```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python manage.py makemigrations accounts
python manage.py migrate
python manage.py seed_operations
python manage.py createsuperuser
python manage.py runserver
```
Open http://127.0.0.1:8000/.

## Gmail SMTP
Use a Google App Password (requires 2-Step Verification), not your normal Gmail password. Set `EMAIL_HOST_USER` and `EMAIL_HOST_PASSWORD` in your environment. For local testing, set `EMAIL_BACKEND=django.core.mail.backends.console.EmailBackend` to print OTP emails in the runserver terminal.

## Roles and safeguards
- Login uses email; the role is taken from the database, never selected by the user.
- Vendor self-registration creates a Vendor user and profile, generates `IOCL-KBP-V00001` style code, links selected operations, and sets status to Pending verification.
- Plant Manager accounts are not publicly registrable. Create the first manager with `createsuperuser`; superusers receive Plant Manager role.
- OTPs are hashed, expire in 10 minutes, have a 5-attempt limit and resend/request limits, and are single-use.
- Vendor profile approval UI is not included yet; use Django Admin for this initial milestone. The next step is a custom Plant Manager vendor-review screen.

## IOCL logo
Templates load `static/images/iocl-logo.jpg`. Add an IOCL-approved logo asset at that path. The fallback text mark appears if the image is absent. Obtain appropriate approval before production use. Official logo information: https://www.iocl.com/corporate-logo

## Production checklist
Use PostgreSQL, HTTPS, production secrets, secure cookies, private object storage for documents, backups, monitoring, email delivery testing, proxy-level rate limiting, security review, and approved retention rules before entering real plant/vendor data.
