"""
Benchmark dataset: Vulnerable Python code samples for testing security analysis.
WARNING: This file contains intentionally vulnerable code for testing purposes only.
DO NOT use any of these patterns in production code!
"""

# ========================================
# 1. Hardcoded Credentials (CWE-798)
# ========================================

# Hardcoded password
password = "SuperSecret123!"
db_password = "admin123"

# Hardcoded API key
API_KEY = "sk_live_1234567890abcdefghij"
api_key = "AKIAIOSFODNN7EXAMPLE"

# Hardcoded AWS credentials
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Database connection string with credentials
db_connection = "postgresql://admin:password123@localhost/mydb"


# ========================================
# 2. Weak Cryptography (CWE-327)
# ========================================

import hashlib
import md5

# Using MD5 hash
def hash_password_weak(password):
    return hashlib.md5(password.encode()).hexdigest()

# Using SHA1
def hash_sha1(data):
    return hashlib.sha1(data.encode()).hexdigest()


# ========================================
# 3. Unsafe Deserialization (CWE-502)
# ========================================

import pickle
import yaml

# Unsafe pickle deserialization
def load_user_data(data):
    return pickle.loads(data)

# Unsafe YAML loading
def load_config(config_str):
    return yaml.load(config_str)


# ========================================
# 4. SQL Injection (CWE-89)
# ========================================

import sqlite3

def get_user_by_id(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # SQL injection vulnerability
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)

    return cursor.fetchone()

def search_users(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # Using string formatting - SQL injection
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)

    return cursor.fetchall()


# ========================================
# 5. Command Injection (CWE-78)
# ========================================

import os
import subprocess

# Using os.system
def ping_host(hostname):
    os.system(f"ping -c 4 {hostname}")

# Using shell=True with user input
def execute_command(cmd):
    subprocess.call(cmd, shell=True)

# Command injection via subprocess
def backup_file(filename):
    subprocess.run(f"cp {filename} /backup/", shell=True)


# ========================================
# 6. Code Injection (CWE-95)
# ========================================

# Using eval with user input
def calculate(expression):
    result = eval(expression)
    return result

# Using exec
def run_code(code):
    exec(code)


# ========================================
# 7. Insecure Random (CWE-338)
# ========================================

import random

# Using random for security purposes
def generate_token():
    return ''.join(random.choices('0123456789abcdef', k=32))

def generate_password():
    chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    return ''.join(random.choice(chars) for _ in range(16))


# ========================================
# 8. Insecure SSL/TLS (CWE-295)
# ========================================

import requests

# Disabling SSL verification
def fetch_data(url):
    response = requests.get(url, verify=False)
    return response.json()


# ========================================
# 9. Debug Mode Enabled (CWE-489)
# ========================================

# Flask app with debug mode
from flask import Flask

app = Flask(__name__)
DEBUG = True
app.run(debug=True)


# ========================================
# 10. Path Traversal (CWE-22)
# ========================================

def read_file(filename):
    # Path traversal vulnerability
    with open('/var/www/uploads/' + filename, 'r') as f:
        return f.read()

def save_file(filename, content):
    # Path concatenation without validation
    path = f'/tmp/{filename}'
    with open(path, 'w') as f:
        f.write(content)


# ========================================
# 11. XML External Entity (XXE) (CWE-611)
# ========================================

import xml.etree.ElementTree as ET

def parse_xml(xml_string):
    # Vulnerable to XXE attacks
    root = ET.fromstring(xml_string)
    return root


# ========================================
# 12. Insecure Temporary Files (CWE-377)
# ========================================

import tempfile

def create_temp_file():
    # Insecure temp file creation
    tmpfile = tempfile.mktemp()
    with open(tmpfile, 'w') as f:
        f.write("sensitive data")


# ========================================
# 13. LDAP Injection (CWE-90)
# ========================================

def ldap_search(username):
    import ldap

    conn = ldap.initialize('ldap://localhost')
    # LDAP injection vulnerability
    search_filter = f"(uid={username})"
    result = conn.search_s('dc=example,dc=com', ldap.SCOPE_SUBTREE, search_filter)
    return result


# ========================================
# 14. Sensitive Data in Logs
# ========================================

import logging

def process_payment(credit_card, cvv):
    # Logging sensitive data
    logging.info(f"Processing payment for card: {credit_card}, CVV: {cvv}")


# ========================================
# 15. Weak Password Hashing
# ========================================

def hash_password(password):
    # Using weak hashing without salt
    import crypt
    return crypt.crypt(password)


if __name__ == "__main__":
    print("This file contains vulnerable code for testing purposes only!")
    print("DO NOT use any of these patterns in production!")
