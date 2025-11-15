"""Integration with Bandit security linter."""
import subprocess
import json
import os
from typing import List, Optional, Dict, Any
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class BanditIntegration:
    """Integration with Bandit for Python security analysis."""

    SEVERITY_MAP = {
        'LOW': Severity.LOW,
        'MEDIUM': Severity.MEDIUM,
        'HIGH': Severity.HIGH
    }

    CATEGORY_MAP = {
        'B201': VulnerabilityCategory.CODE_INJECTION,  # flask_debug_true
        'B301': VulnerabilityCategory.UNSAFE_DESERIALIZATION,  # pickle
        'B302': VulnerabilityCategory.UNSAFE_DESERIALIZATION,  # marshal
        'B303': VulnerabilityCategory.WEAK_CRYPTO,  # md5
        'B304': VulnerabilityCategory.WEAK_CRYPTO,  # md4/md5
        'B305': VulnerabilityCategory.WEAK_CRYPTO,  # sha1
        'B306': VulnerabilityCategory.INSECURE_TEMP_FILE,
        'B307': VulnerabilityCategory.CODE_INJECTION,  # eval
        'B308': VulnerabilityCategory.WEAK_CRYPTO,  # mark_safe
        'B310': VulnerabilityCategory.COMMAND_INJECTION,  # urllib
        'B311': VulnerabilityCategory.INSECURE_RANDOM,
        'B312': VulnerabilityCategory.COMMAND_INJECTION,  # telnetlib
        'B313': VulnerabilityCategory.XXE,  # xml parsing
        'B314': VulnerabilityCategory.XXE,
        'B315': VulnerabilityCategory.XXE,
        'B316': VulnerabilityCategory.XXE,
        'B317': VulnerabilityCategory.XXE,
        'B318': VulnerabilityCategory.XXE,
        'B319': VulnerabilityCategory.XXE,
        'B320': VulnerabilityCategory.XXE,
        'B321': VulnerabilityCategory.UNSAFE_DESERIALIZATION,  # ftplib
        'B323': VulnerabilityCategory.INSECURE_SSL,  # unverified context
        'B324': VulnerabilityCategory.WEAK_CRYPTO,  # hashlib
        'B501': VulnerabilityCategory.INSECURE_SSL,  # requests verify
        'B502': VulnerabilityCategory.INSECURE_SSL,  # ssl
        'B503': VulnerabilityCategory.INSECURE_SSL,
        'B504': VulnerabilityCategory.INSECURE_SSL,
        'B505': VulnerabilityCategory.WEAK_CRYPTO,
        'B506': VulnerabilityCategory.UNSAFE_DESERIALIZATION,  # yaml
        'B601': VulnerabilityCategory.COMMAND_INJECTION,  # paramiko
        'B602': VulnerabilityCategory.COMMAND_INJECTION,  # shell
        'B603': VulnerabilityCategory.COMMAND_INJECTION,
        'B604': VulnerabilityCategory.COMMAND_INJECTION,
        'B605': VulnerabilityCategory.COMMAND_INJECTION,
        'B606': VulnerabilityCategory.COMMAND_INJECTION,
        'B607': VulnerabilityCategory.COMMAND_INJECTION,
        'B608': VulnerabilityCategory.SQL_INJECTION,
        'B609': VulnerabilityCategory.COMMAND_INJECTION,
    }

    def __init__(self):
        """Initialize Bandit integration."""
        self.bandit_available = self._check_bandit_available()

    def _check_bandit_available(self) -> bool:
        """Check if Bandit is available."""
        try:
            result = subprocess.run(
                ['bandit', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def analyze(self, target_path: str, recursive: bool = True) -> List[Vulnerability]:
        """Run Bandit analysis on target.

        Args:
            target_path: File or directory to analyze
            recursive: Whether to scan recursively

        Returns:
            List of vulnerabilities found by Bandit
        """
        if not self.bandit_available:
            print("Warning: Bandit is not available. Install with: pip install bandit")
            return []

        vulnerabilities = []

        try:
            # Run Bandit with JSON output
            cmd = ['bandit', '-f', 'json', '-o', '-']

            if recursive and os.path.isdir(target_path):
                cmd.extend(['-r', target_path])
            else:
                cmd.append(target_path)

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes timeout
            )

            if result.stdout:
                data = json.loads(result.stdout)
                vulnerabilities = self._parse_bandit_results(data)

        except subprocess.TimeoutExpired:
            print(f"Bandit analysis timed out for {target_path}")
        except json.JSONDecodeError as e:
            print(f"Error parsing Bandit output: {e}")
        except Exception as e:
            print(f"Error running Bandit: {e}")

        return vulnerabilities

    def _parse_bandit_results(self, data: Dict[str, Any]) -> List[Vulnerability]:
        """Parse Bandit JSON results.

        Args:
            data: Bandit JSON output

        Returns:
            List of vulnerabilities
        """
        vulnerabilities = []

        for result in data.get('results', []):
            # Map severity
            severity = self.SEVERITY_MAP.get(
                result.get('issue_severity', 'MEDIUM'),
                Severity.MEDIUM
            )

            # Map category
            test_id = result.get('test_id', 'B000')
            category = self.CATEGORY_MAP.get(test_id, VulnerabilityCategory.OTHER)

            # Create location
            location = CodeLocation(
                file_path=result.get('filename', 'unknown'),
                line_number=result.get('line_number', 0),
                column_number=result.get('col_offset', 0),
                end_line_number=result.get('end_line_number'),
                end_column_number=result.get('end_col_offset')
            )

            # Create vulnerability
            vulnerability = Vulnerability(
                id=f"bandit-{test_id}",
                name=result.get('test_name', 'Bandit Issue'),
                description=result.get('issue_text', ''),
                severity=severity,
                category=category,
                location=location,
                code_snippet=result.get('code', '').strip(),
                message=result.get('issue_text', ''),
                remediation=self._get_remediation(test_id),
                cwe_id=result.get('cwe', {}).get('id') if isinstance(result.get('cwe'), dict) else None,
                confidence=result.get('issue_confidence', 'MEDIUM').lower(),
                metadata={
                    'test_id': test_id,
                    'more_info': result.get('more_info', '')
                }
            )

            vulnerabilities.append(vulnerability)

        return vulnerabilities

    def _get_remediation(self, test_id: str) -> str:
        """Get remediation advice for a Bandit test ID.

        Args:
            test_id: Bandit test ID

        Returns:
            Remediation advice
        """
        remediations = {
            'B201': 'Disable debug mode in production',
            'B301': 'Avoid pickle for untrusted data. Use JSON instead',
            'B302': 'Avoid marshal for untrusted data',
            'B303': 'Use SHA-256 or SHA-512 instead of MD5',
            'B304': 'Use SHA-256 or SHA-512 instead of MD4/MD5',
            'B305': 'Use SHA-256 or SHA-512 instead of SHA1',
            'B306': 'Use tempfile.mkstemp() or tempfile.TemporaryFile()',
            'B307': 'Avoid eval(). Use ast.literal_eval() for safe evaluation',
            'B311': 'Use secrets module for cryptographically secure random numbers',
            'B313': 'Use defusedxml library for XML parsing',
            'B323': 'Use create_default_context() for SSL',
            'B324': 'Use SHA-256, SHA-384, or SHA-512',
            'B501': 'Enable SSL certificate verification',
            'B506': 'Use yaml.safe_load() instead of yaml.load()',
            'B602': 'Use shell=False in subprocess calls',
            'B608': 'Use parameterized queries',
        }

        return remediations.get(test_id, 'Review and fix the security issue')
