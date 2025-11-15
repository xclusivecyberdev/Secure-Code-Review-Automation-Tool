"""Tests for pattern checker."""
import pytest
from secure_code_review.checkers.pattern_checker import PatternChecker
from secure_code_review.models import Severity, VulnerabilityCategory


class TestPatternChecker:
    """Test pattern-based security checker."""

    def test_hardcoded_aws_key_detection(self):
        """Test detection of AWS access keys."""
        code = 'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"'
        checker = PatternChecker()
        vulns = checker.check('test.py', code)

        assert len(vulns) > 0
        aws_vulns = [v for v in vulns if 'AWS' in v.name or 'AKIA' in v.code_snippet]
        assert len(aws_vulns) > 0

    def test_jwt_token_detection(self):
        """Test detection of JWT tokens."""
        code = 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"'
        checker = PatternChecker()
        vulns = checker.check('test.py', code)

        assert len(vulns) > 0

    def test_private_key_detection(self):
        """Test detection of private keys."""
        code = '''
private_key = """
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF0UYOs6R...
-----END RSA PRIVATE KEY-----
"""
'''
        checker = PatternChecker()
        vulns = checker.check('test.py', code)

        assert len(vulns) > 0
        key_vulns = [v for v in vulns if 'Private' in v.name or 'key' in v.name.lower()]
        assert len(key_vulns) > 0

    def test_false_positive_filtering(self):
        """Test that placeholders don't trigger false positives."""
        code = '''
# Example configuration
password = "your_password_here"
api_key = "INSERT_YOUR_API_KEY"
secret = "CHANGEME"
'''
        checker = PatternChecker()
        vulns = checker.check('test.py', code)

        # Should filter out placeholders
        assert len(vulns) == 0

    def test_custom_pattern_addition(self):
        """Test adding custom patterns."""
        checker = PatternChecker()

        custom_pattern = {
            'id': 'custom-test',
            'name': 'Custom Test Pattern',
            'pattern': r'CUSTOM_SECRET_[A-Z0-9]+',
            'severity': Severity.HIGH,
            'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
            'message': 'Custom secret found',
            'remediation': 'Remove custom secret'
        }

        checker.add_pattern(custom_pattern)

        code = 'secret = "CUSTOM_SECRET_ABC123"'
        vulns = checker.check('test.py', code)

        assert len(vulns) > 0
        custom_vulns = [v for v in vulns if v.id == 'custom-test']
        assert len(custom_vulns) > 0
