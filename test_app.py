"""Checks every business rule. Run: python test_app.py"""
import os, tempfile, unittest

os.environ["SPENDWISE_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
import app as spendwise  # noqa: E402


def q(sql):
    with spendwise.app.app_context():
        return spendwise.query(sql, one=True)


class Rules(unittest.TestCase):
    def client(self, email=None, pw=None):
        c = spendwise.app.test_client()
        with c.session_transaction() as s:
            s["csrf"] = "t"
        if email:
            c.post("/login", data={"email": email, "password": pw, "csrf": "t"})
            with c.session_transaction() as s:
                s["csrf"] = "t"
        return c

    def post(self, c, url, **data):
        return c.post(url, data={"csrf": "t", **data}, follow_redirects=True)

    def good(self, **kw):
        return {"amount": "500", "category": "Meals", "expense_date": "2026-11-25",
                "description": "Lunch", **kw}

    def test_all_rules(self):
        emp = self.client("employee@spendwise.com", "employee123")
        mgr = self.client("manager@spendwise.com", "manager123")
        adm = self.client("admin@spendwise.com", "admin123")
        # amount must be > 0
        for bad in ("0", "-5", "abc"):
            self.assertIn(b"greater than zero", self.post(emp, "/expenses", **self.good(amount=bad)).data)
        # submit starts as PENDING
        self.post(emp, "/expenses", **self.good(description="Rule test"))
        eid = q("SELECT id FROM expenses WHERE description='Rule test'")["id"]
        # employees only access their own expenses
        other = self.client("ravi@spendwise.com", "ravi123")
        self.assertEqual(other.get(f"/expenses/{eid}/edit").status_code, 404)
        # pending can be edited
        self.assertIn(b"Changes saved", self.post(emp, f"/expenses/{eid}/edit", **self.good(amount="750")).data)
        # rejection reason is mandatory
        self.assertIn(b"rejection reason is required", self.post(mgr, f"/manager/{eid}/reject", reason=" ").data)
        # role checks
        self.assertEqual(emp.get("/manager").status_code, 403)
        self.assertEqual(self.post(emp, f"/manager/{eid}/approve").status_code, 403)
        self.assertEqual(mgr.get("/admin").status_code, 403)
        # reject with reason, then it is locked
        self.assertIn(b"rejected", self.post(mgr, f"/manager/{eid}/reject", reason="Not allowed").data)
        self.assertIn(b"Only pending expenses can be edited", self.post(emp, f"/expenses/{eid}/edit", **self.good()).data)
        self.assertIn(b"Only pending expenses can be approved", self.post(mgr, f"/manager/{eid}/approve").data)
        # admin filters and employee list
        self.assertIn(b"Not allowed", adm.get("/admin?status=REJECTED").data)
        self.assertIn(b"Ravi Kumar", adm.get("/admin/employees").data)
        # CSRF is enforced
        self.assertEqual(emp.post("/expenses", data=self.good()).status_code, 400)

    def test_register_creates_employee(self):
        c = self.client()
        self.post(c, "/register", name="New Hire", email="new@x.com", password="secret1")
        u = q("SELECT role FROM users WHERE email='new@x.com'")
        self.assertEqual(u["role"], "EMPLOYEE")


if __name__ == "__main__":
    unittest.main()
