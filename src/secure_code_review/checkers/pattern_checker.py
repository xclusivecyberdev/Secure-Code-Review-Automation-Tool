"""Pattern-based security checker."""
import re
from typing import List, Dict, Any, Pattern
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class PatternChecker:
    """Pattern-based vulnerability checker."""

    def __init__(self):
        """Initialize pattern checker."""
        self.patterns: List[Dict[str, Any]] = []
        self._load_default_patterns()

    def _load_default_patterns(self) -> None:
        """Load default security patterns."""
        self.patterns = [
            # Hardcoded credentials
            {
                'id': 'hardcoded-password',
                'name': 'Hardcoded Password',
                'pattern': r'(?i)(password|passwd|pwd)\s*=\s*["\'](?![\s]*$)([^"\']+)["\']',
                'severity': Severity.CRITICAL,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Hardcoded password found',
                'remediation': 'Use environment variables or secrets management',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'hardcoded-api-key',
                'name': 'Hardcoded API Key',
                'pattern': r'(?i)(api[_-]?key|apikey)\s*=\s*["\'](?![\s]*$)([^"\']+)["\']',
                'severity': Severity.CRITICAL,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Hardcoded API key found',
                'remediation': 'Store API keys in environment variables',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'hardcoded-secret-key',
                'name': 'Hardcoded Secret Key',
                'pattern': r'(?i)(secret[_-]?key|secretkey)\s*=\s*["\'](?![\s]*$)([^"\']+)["\']',
                'severity': Severity.CRITICAL,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Hardcoded secret key found',
                'remediation': 'Use secure secrets management system',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'aws-access-key',
                'name': 'AWS Access Key',
                'pattern': r'AKIA[0-9A-Z]{16}',
                'severity': Severity.CRITICAL,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'AWS access key found in code',
                'remediation': 'Use AWS IAM roles or environment variables',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'private-key',
                'name': 'Private Key',
                'pattern': r'-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----',
                'severity': Severity.CRITICAL,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Private key found in code',
                'remediation': 'Store private keys securely outside of source code',
                'cwe_id': 'CWE-798'
            },

            # JWT tokens
            {
                'id': 'jwt-token',
                'name': 'JWT Token',
                'pattern': r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
                'severity': Severity.HIGH,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'JWT token found in code',
                'remediation': 'Do not hardcode JWT tokens',
                'cwe_id': 'CWE-798'
            },

            # Database connection strings
            {
                'id': 'db-connection-string',
                'name': 'Database Connection String',
                'pattern': r'(mysql|postgresql|mongodb)://[^:]+:[^@]+@',
                'severity': Severity.HIGH,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Database connection string with credentials found',
                'remediation': 'Use environment variables for database credentials',
                'cwe_id': 'CWE-798'
            },

            # Generic secrets
            {
                'id': 'generic-secret',
                'name': 'Generic Secret',
                'pattern': r'(?i)(secret|token|key)\s*=\s*["\'][a-zA-Z0-9]{20,}["\']',
                'severity': Severity.MEDIUM,
                'category': VulnerabilityCategory.HARDCODED_CREDENTIALS,
                'message': 'Potential secret found in code',
                'remediation': 'Review and move secrets to secure storage',
                'cwe_id': 'CWE-798'
            },
        ]

    def add_pattern(self, pattern_dict: Dict[str, Any]) -> None:
        """Add a custom pattern.

        Args:
            pattern_dict: Pattern configuration dictionary
        """
        self.patterns.append(pattern_dict)

    def check(self, file_path: str, source_code: str) -> List[Vulnerability]:
        """Check source code for pattern matches.

        Args:
            file_path: Path to the file being checked
            source_code: Source code content

        Returns:
            List of vulnerabilities found
        """
        vulnerabilities = []
        lines = source_code.split('\n')

        for pattern_info in self.patterns:
            pattern = re.compile(pattern_info['pattern'])

            for line_num, line in enumerate(lines, 1):
                # Skip comments
                stripped = line.strip()
                if stripped.startswith('#') or stripped.startswith('//'):
                    continue

                matches = pattern.finditer(line)
                for match in matches:
                    # Check for false positives (placeholders, examples, etc.)
                    if self._is_false_positive(line):
                        continue

                    location = CodeLocation(
                        file_path=file_path,
                        line_number=line_num,
                        column_number=match.start()
                    )

                    vulnerability = Vulnerability(
                        id=pattern_info['id'],
                        name=pattern_info['name'],
                        description=pattern_info.get('description', pattern_info['name']),
                        severity=pattern_info['severity'],
                        category=pattern_info['category'],
                        location=location,
                        code_snippet=line.strip(),
                        message=pattern_info['message'],
                        remediation=pattern_info['remediation'],
                        cwe_id=pattern_info.get('cwe_id'),
                        owasp_category=pattern_info.get('owasp_category')
                    )

                    vulnerabilities.append(vulnerability)

        return vulnerabilities

    def _is_false_positive(self, line: str) -> bool:
        """Check if a match is likely a false positive.

        Args:
            line: Line of code

        Returns:
            True if likely a false positive
        """
        false_positive_patterns = [
            r'(?i)(example|sample|test|dummy|placeholder|xxx|todo|changeme|your_|replace_|insert_)',
            r'(?i)(fake|mock|stub)',
            r'["\']["\']',  # Empty strings
            r'["\'].*\{\{.*\}\}.*["\']',  # Template variables
            r'["\'].*\$\{.*\}.*["\']',  # Template variables
        ]

        for fp_pattern in false_positive_patterns:
            if re.search(fp_pattern, line):
                return True

        return False
