"""JavaScript security analyzer using pattern matching."""
import re
from typing import List
from secure_code_review.analyzers.base import BaseAnalyzer
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class JavaScriptAnalyzer(BaseAnalyzer):
    """Pattern-based analyzer for JavaScript code."""

    # Dangerous JavaScript functions
    DANGEROUS_FUNCTIONS = {
        'eval', 'setTimeout', 'setInterval', 'Function',
        'execScript', 'setImmediate'
    }

    @staticmethod
    def can_analyze(file_path: str) -> bool:
        """Check if this is a JavaScript file."""
        return file_path.endswith(('.js', '.jsx', '.ts', '.tsx'))

    def analyze(self) -> List[Vulnerability]:
        """Analyze JavaScript code for security vulnerabilities."""
        self.vulnerabilities = []

        self._check_eval_usage()
        self._check_hardcoded_credentials()
        self._check_sql_injection()
        self._check_xss_vulnerabilities()
        self._check_insecure_random()
        self._check_crypto_issues()
        self._check_prototype_pollution()

        return self.vulnerabilities

    def _check_eval_usage(self) -> None:
        """Check for dangerous eval() usage."""
        patterns = [
            r'\beval\s*\(',
            r'\bsetTimeout\s*\([\'"][^\'"]*\+',
            r'\bsetInterval\s*\([\'"][^\'"]*\+',
            r'\bnew\s+Function\s*\('
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            # Skip comments
            if '//' in line:
                line = line[:line.index('//')]

            for pattern in patterns:
                if re.search(pattern, line):
                    self._add_vulnerability(
                        id='js-code-injection',
                        name='Code Injection via eval/Function',
                        description='Use of eval() or Function constructor',
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.CODE_INJECTION,
                        line_number=line_num,
                        code_snippet=line.strip(),
                        message='eval() and Function constructor can execute arbitrary code',
                        remediation='Avoid eval() and Function(). Use safer alternatives like JSON.parse()',
                        cwe_id='CWE-95'
                    )

    def _check_hardcoded_credentials(self) -> None:
        """Check for hardcoded credentials in JavaScript."""
        patterns = [
            (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']([^"\']+)["\']', 'password'),
            (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']([^"\']+)["\']', 'API key'),
            (r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']([^"\']+)["\']', 'secret'),
            (r'(?i)(access[_-]?token|accesstoken)\s*[:=]\s*["\']([^"\']+)["\']', 'token'),
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            if '//' in line or '/*' in line:
                continue

            for pattern, cred_type in patterns:
                match = re.search(pattern, line)
                if match and not re.search(r'(example|test|sample|dummy|placeholder)', line, re.IGNORECASE):
                    self._add_vulnerability(
                        id=f'js-hardcoded-{cred_type}',
                        name=f'Hardcoded {cred_type}',
                        description=f'Hardcoded {cred_type} in JavaScript',
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.HARDCODED_CREDENTIALS,
                        line_number=line_num,
                        code_snippet=line.strip(),
                        message=f'Found hardcoded {cred_type}',
                        remediation=f'Use environment variables for {cred_type}',
                        cwe_id='CWE-798'
                    )

    def _check_sql_injection(self) -> None:
        """Check for SQL injection vulnerabilities."""
        patterns = [
            r'\.query\s*\([\'"][^\'"]*\+',
            r'\.execute\s*\([\'"][^\'"]*\+',
            r'\.raw\s*\([\'"][^\'"]*\+',
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    self._add_vulnerability(
                        id='js-sql-injection',
                        name='SQL Injection',
                        description='SQL query built with string concatenation',
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.SQL_INJECTION,
                        line_number=line_num,
                        code_snippet=line.strip(),
                        message='SQL injection vulnerability detected',
                        remediation='Use parameterized queries or ORM methods',
                        cwe_id='CWE-89'
                    )

    def _check_xss_vulnerabilities(self) -> None:
        """Check for XSS vulnerabilities."""
        patterns = [
            r'\.innerHTML\s*=',
            r'\.outerHTML\s*=',
            r'document\.write\s*\(',
            r'dangerouslySetInnerHTML',
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    # Check if it's not sanitized
                    if not re.search(r'(DOMPurify|sanitize|escape)', line, re.IGNORECASE):
                        self._add_vulnerability(
                            id='js-xss',
                            name='Cross-Site Scripting (XSS)',
                            description='Potential XSS vulnerability',
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.XSS,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            message='Unsanitized HTML insertion detected',
                            remediation='Sanitize user input with DOMPurify or use textContent instead',
                            cwe_id='CWE-79'
                        )

    def _check_insecure_random(self) -> None:
        """Check for insecure random number generation."""
        if re.search(r'Math\.random\(\)', self.source_code):
            # Check context for security usage
            lines = self.source_code.split('\n')
            for line_num, line in enumerate(lines, 1):
                if 'Math.random()' in line:
                    context = line.lower()
                    security_keywords = ['token', 'key', 'secret', 'password', 'crypto', 'session']

                    if any(kw in context for kw in security_keywords):
                        self._add_vulnerability(
                            id='js-insecure-random',
                            name='Insecure Random Number Generator',
                            description='Math.random() used for security purposes',
                            severity=Severity.MEDIUM,
                            category=VulnerabilityCategory.INSECURE_RANDOM,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            message='Math.random() is not cryptographically secure',
                            remediation='Use crypto.getRandomValues() or crypto.randomBytes()',
                            cwe_id='CWE-338'
                        )

    def _check_crypto_issues(self) -> None:
        """Check for cryptographic issues."""
        weak_algorithms = ['md5', 'sha1', 'des', 'rc4']

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            for algo in weak_algorithms:
                if re.search(rf'\b{algo}\b', line, re.IGNORECASE):
                    self._add_vulnerability(
                        id='js-weak-crypto',
                        name='Weak Cryptographic Algorithm',
                        description=f'Use of weak algorithm: {algo}',
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.WEAK_CRYPTO,
                        line_number=line_num,
                        code_snippet=line.strip(),
                        message=f'Weak cryptographic algorithm {algo.upper()} detected',
                        remediation='Use SHA-256, SHA-384, or SHA-512',
                        cwe_id='CWE-327'
                    )

    def _check_prototype_pollution(self) -> None:
        """Check for prototype pollution vulnerabilities."""
        patterns = [
            r'Object\.assign\s*\([^,]+,\s*\w+\)',
            r'\.\.\..*\w+',  # Spread operator with user input
            r'__proto__',
            r'constructor\.prototype'
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            for pattern in patterns:
                if re.search(pattern, line):
                    if 'req.' in line or 'input' in line or 'user' in line:
                        self._add_vulnerability(
                            id='js-prototype-pollution',
                            name='Prototype Pollution',
                            description='Potential prototype pollution vulnerability',
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.OTHER,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            message='Object manipulation may lead to prototype pollution',
                            remediation='Validate and sanitize object keys, use Object.create(null)',
                            cwe_id='CWE-1321'
                        )

    def _add_vulnerability(self, id: str, name: str, description: str,
                          severity: Severity, category: VulnerabilityCategory,
                          line_number: int, code_snippet: str, message: str,
                          remediation: str, cwe_id: str = None) -> None:
        """Add a vulnerability to the list."""
        location = CodeLocation(
            file_path=self.file_path,
            line_number=line_number,
            column_number=0
        )

        vulnerability = Vulnerability(
            id=id,
            name=name,
            description=description,
            severity=severity,
            category=category,
            location=location,
            code_snippet=code_snippet,
            message=message,
            remediation=remediation,
            cwe_id=cwe_id
        )

        self.vulnerabilities.append(vulnerability)
