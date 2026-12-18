# SpendWise (Flask + SQLite)

Expense management: employees submit claims, managers approve/reject, admins oversee.

Stack: Python 3.10+, Flask, SQLite (stdlib), Jinja templates, plain CSS. No JavaScript build step.

## Run
    python -m venv venv
    source venv/bin/activate        # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py                   # http://127.0.0.1:5000

The database (`spendwise.db`) is created and seeded on first run.

## Demo accounts
- Employee: employee@spendwise.com / employee123
- Manager:  manager@spendwise.com / manager123
- Admin:    admin@spendwise.com / admin123
Self-registration always creates an EMPLOYEE.

## Tests
    python test_app.py

## Layout
- app.py            routes, business rules, SQLite access
- templates/        Jinja pages (employee, manager, admin)
- static/style.css  styling
- test_app.py       checks for every business rule

## Production notes
Set `SECRET_KEY` to a long random value and run behind a real WSGI server (e.g. `gunicorn app:app`).
Delete `spendwise.db` to reset to the seed data.
