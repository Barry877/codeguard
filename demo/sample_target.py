"""
Demo target code - deliberately contains security vulnerabilities, quality issues,
and performance problems for CodeGuard agents to detect.

DO NOT USE THIS CODE IN PRODUCTION. It is intentionally flawed for testing purposes.
"""

import os
import pickle
import hashlib
import sqlite3
import json
from typing import Any


# ============================================================
# SECURITY VULNERABILITIES
# ============================================================

# CWE-798: Hardcoded credentials
DB_PASSWORD = "admin123!"
API_SECRET = "sk-1234567890abcdef"
ADMIN_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.dGVzdA"

# CWE-327: Weak cryptography (MD5 for password hashing)
def hash_password_md5(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

# CWE-89: SQL injection vulnerability
def get_user(username: str) -> dict | None:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    if row:
        return {"id": row[0], "username": row[1], "password": row[2]}
    return None

# CWE-78: Command injection
def ping_host(host: str) -> str:
    return os.popen(f"ping -c 1 {host}").read()

# CWE-502: Unsafe deserialization
def load_user_data(data: bytes) -> Any:
    return pickle.loads(data)

# CWE-22: Path traversal
def read_file(filename: str) -> str:
    base = "/var/www/app/data/"
    path = base + filename
    with open(path) as f:
        return f.read()

# CWE-200: Information exposure via error messages
def authenticate(username: str, password: str) -> bool:
    try:
        conn = sqlite3.connect("users.db")
        cursor = conn.execute(
            f"SELECT password FROM users WHERE username = '{username}'"
        )
        row = cursor.fetchone()
        if not row:
            raise Exception(f"User '{username}' not found in database")
        return row[0] == password
    except Exception as e:
        print(f"Auth error: {e}")
        return False


# ============================================================
# CODE QUALITY ISSUES
# ============================================================

# Code smell: God class doing too many things
class UserManager:
    def __init__(self):
        self.users = []
        self.logs = []
        self.cache = {}

    def create_user(self, name, email, password, role, department, manager_id, phone, address, city, country, zip_code):
        user = {
            "name": name, "email": email, "password": password, "role": role,
            "department": department, "manager_id": manager_id, "phone": phone,
            "address": address, "city": city, "country": country, "zip_code": zip_code,
        }
        self.users.append(user)
        self.logs.append(f"Created user {name}")
        self.cache[f"user:{email}"] = user
        self.send_email(email, "Welcome", f"Hello {name}")
        self.update_database("users", user)
        self.notify_admin(f"New user: {name}")
        self.generate_report()
        return user

    def delete_user(self, email):
        for u in self.users:
            if u["email"] == email:
                self.users.remove(u)
                self.logs.append(f"Deleted user {email}")
                if f"user:{email}" in self.cache:
                    del self.cache[f"user:{email}"]
                return True
        return False

    def send_email(self, to, subject, body):
        pass

    def update_database(self, table, data):
        pass

    def notify_admin(self, message):
        pass

    def generate_report(self):
        pass

    def process_payment(self, user_id, amount):
        pass

    def schedule_task(self, task_name, cron_expr):
        pass

    def upload_file(self, file_path, user_id):
        pass

    def download_file(self, file_id):
        pass


# Code smell: Magic numbers
def calculate_discount(price: float, customer_type: int) -> float:
    if customer_type == 1:
        return price * 0.95
    elif customer_type == 2:
        return price * 0.90
    elif customer_type == 3:
        return price * 0.85
    elif customer_type == 4:
        return price * 0.80
    else:
        return price * 0.98

# Code smell: Mutable default argument
def add_item(item: str, items: list = []) -> list:
    items.append(item)
    return items

# Code smell: Bare except
def parse_config(path: str) -> dict:
    try:
        with open(path) as f:
            return json.load(f)
    except:
        return {}

# Code smell: Deep nesting
def validate_order(order: dict) -> list:
    errors = []
    if "items" in order:
        for item in order["items"]:
            if "product_id" in item:
                if "quantity" in item:
                    if item["quantity"] > 0:
                        if "price" in item:
                            if item["price"] < 0:
                                errors.append(f"Negative price for {item['product_id']}")
                        else:
                            errors.append(f"Missing price for {item['product_id']}")
                    else:
                        errors.append(f"Invalid quantity for {item['product_id']}")
                else:
                    errors.append(f"Missing quantity for {item['product_id']}")
            else:
                errors.append("Missing product_id in item")
    else:
        errors.append("Missing items in order")
    return errors


# ============================================================
# PERFORMANCE ISSUES
# ============================================================

# O(n^2) nested loop for lookup
def find_duplicates(items: list[str]) -> list[str]:
    duplicates = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if items[i] == items[j] and items[i] not in duplicates:
                duplicates.append(items[i])
    return duplicates

# String concatenation in loop (creates N intermediate strings)
def build_sql_in_clause(ids: list[int]) -> str:
    sql = "SELECT * FROM orders WHERE id IN ("
    for i, id_val in enumerate(ids):
        if i > 0:
            sql += ", "
        sql += str(id_val)
    sql += ")"
    return sql

# N+1 query pattern
def get_orders_with_details(user_id: int) -> list[dict]:
    conn = sqlite3.connect("orders.db")
    orders = conn.execute(
        f"SELECT id, total FROM orders WHERE user_id = {user_id}"
    ).fetchall()
    result = []
    for order in orders:
        items = conn.execute(
            f"SELECT * FROM order_items WHERE order_id = {order[0]}"
        ).fetchall()
        result.append({"order": order, "items": items})
    conn.close()
    return result

# Redundant computation in loop
def process_transactions(transactions: list[dict]) -> list[dict]:
    results = []
    for txn in transactions:
        fee_structure = {
            "domestic": 0.01,
            "international": 0.03,
            "wire": 0.05,
        }
        if txn["type"] == "domestic":
            fee = txn["amount"] * fee_structure["domestic"]
        elif txn["type"] == "international":
            fee = txn["amount"] * fee_structure["international"]
        else:
            fee = txn["amount"] * fee_structure["wire"]
        results.append({**txn, "fee": fee})
    return results

# Inefficient data structure: list for membership check
BLOCKED_IPS: list[str] = ["10.0.0.1", "192.168.1.1", "172.16.0.1", "10.0.0.2"]

def is_blocked(ip: str) -> bool:
    return ip in BLOCKED_IPS

# Missing caching for expensive operation
def get_top_sellers(days: int = 30) -> list[dict]:
    conn = sqlite3.connect("sales.db")
    rows = conn.execute(
        f"""
        SELECT p.name, SUM(oi.quantity) as total_sold
        FROM products p
        JOIN order_items oi ON p.id = oi.product_id
        JOIN orders o ON oi.order_id = o.id
        WHERE o.created_at > date('now', '-{days} days')
        GROUP BY p.id
        ORDER BY total_sold DESC
        LIMIT 10
        """
    ).fetchall()
    conn.close()
    return [{"name": r[0], "sold": r[1]} for r in rows]
