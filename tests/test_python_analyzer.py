"""Tests for Python AST analyzer."""
import pytest
import tempfile
import os
from secure_code_review.analyzers.python_analyzer import PythonASTAnalyzer
from secure_code_review.models import Severity, VulnerabilityCategory


class TestPythonAnalyzer:
    """Test Python security analyzer."""

    def create_temp_file(self, content):
        """Create a temporary Python file with content."""
        fd, path = tempfile.mkstemp(suffix='.py')
        with os.fdopen(fd, 'w') as f:
            f.write(content)
        return path

    def test_hardcoded_password_detection(self):
        """Test detection of hardcoded passwords."""
        code = '''
password = "SuperSecret123"
api_key = "sk_live_1234567890"
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find hardcoded credentials
            assert len(vulns) > 0
            cred_vulns = [v for v in vulns if v.category == VulnerabilityCategory.HARDCODED_CREDENTIALS]
            assert len(cred_vulns) > 0
        finally:
            os.unlink(path)

    def test_weak_crypto_detection(self):
        """Test detection of weak cryptographic algorithms."""
        code = '''
import hashlib

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find weak crypto
            crypto_vulns = [v for v in vulns if v.category == VulnerabilityCategory.WEAK_CRYPTO]
            assert len(crypto_vulns) > 0
            assert any('MD5' in v.message for v in crypto_vulns)
        finally:
            os.unlink(path)

    def test_sql_injection_detection(self):
        """Test detection of SQL injection vulnerabilities."""
        code = '''
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect('db.sqlite')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
    return cursor.fetchone()
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find SQL injection
            sql_vulns = [v for v in vulns if v.category == VulnerabilityCategory.SQL_INJECTION]
            assert len(sql_vulns) > 0
        finally:
            os.unlink(path)

    def test_eval_detection(self):
        """Test detection of dangerous eval() usage."""
        code = '''
def calculate(expr):
    return eval(expr)
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find code injection
            code_vulns = [v for v in vulns if v.category == VulnerabilityCategory.CODE_INJECTION]
            assert len(code_vulns) > 0
            assert any('eval' in v.message for v in code_vulns)
        finally:
            os.unlink(path)

    def test_pickle_detection(self):
        """Test detection of unsafe pickle usage."""
        code = '''
import pickle

def load_data(data):
    return pickle.loads(data)
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find unsafe deserialization
            deser_vulns = [v for v in vulns if v.category == VulnerabilityCategory.UNSAFE_DESERIALIZATION]
            assert len(deser_vulns) > 0
        finally:
            os.unlink(path)

    def test_command_injection_detection(self):
        """Test detection of command injection."""
        code = '''
import subprocess

def ping(host):
    subprocess.call(f"ping {host}", shell=True)
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should find command injection
            cmd_vulns = [v for v in vulns if v.category == VulnerabilityCategory.COMMAND_INJECTION]
            assert len(cmd_vulns) > 0
        finally:
            os.unlink(path)

    def test_no_vulnerabilities_in_safe_code(self):
        """Test that safe code doesn't trigger false positives."""
        code = '''
import hashlib

def hash_password(password):
    # Using SHA-256 is safe
    return hashlib.sha256(password.encode()).hexdigest()

def get_user(user_id):
    # Using parameterized query
    query = "SELECT * FROM users WHERE id = ?"
    return cursor.execute(query, (user_id,))
'''
        path = self.create_temp_file(code)
        try:
            analyzer = PythonASTAnalyzer(path)
            vulns = analyzer.analyze()

            # Should not find critical vulnerabilities
            critical_vulns = [v for v in vulns if v.severity == Severity.CRITICAL]
            assert len(critical_vulns) == 0
        finally:
            os.unlink(path)
