"""Python AST-based security analyzer."""
import ast
import re
from typing import List, Set, Any, Optional
from secure_code_review.analyzers.base import BaseAnalyzer
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class PythonASTAnalyzer(BaseAnalyzer):
    """AST-based analyzer for Python code."""

    # Weak cryptographic algorithms
    WEAK_CRYPTO = {
        'MD5', 'MD4', 'MD2', 'SHA', 'SHA1',
        'DES', 'RC4', 'RC2', 'Blowfish'
    }

    # Unsafe deserialization functions
    UNSAFE_DESERIALIZE = {
        'pickle.loads', 'pickle.load', 'cPickle.loads', 'cPickle.load',
        'yaml.load', 'yaml.unsafe_load',
        'marshal.loads', 'marshal.load'
    }

    # Dangerous functions
    DANGEROUS_FUNCTIONS = {
        'eval', 'exec', 'compile', '__import__'
    }

    # SQL execution functions
    SQL_FUNCTIONS = {
        'execute', 'executemany', 'raw'
    }

    # Command execution functions
    COMMAND_EXEC = {
        'os.system', 'os.popen', 'os.popen2', 'os.popen3', 'os.popen4',
        'subprocess.call', 'subprocess.run', 'subprocess.Popen',
        'subprocess.check_call', 'subprocess.check_output',
        'commands.getstatusoutput', 'commands.getoutput'
    }

    def __init__(self, file_path: str):
        """Initialize Python analyzer."""
        super().__init__(file_path)
        self.tree: Optional[ast.AST] = None
        self.vulnerabilities: List[Vulnerability] = []
        self._parse_tree()

    def _parse_tree(self) -> None:
        """Parse the Python source code into an AST."""
        try:
            self.tree = ast.parse(self.source_code, filename=self.file_path)
        except SyntaxError as e:
            # Log syntax error but don't fail completely
            print(f"Syntax error in {self.file_path}: {e}")
            self.tree = None

    @staticmethod
    def can_analyze(file_path: str) -> bool:
        """Check if this is a Python file."""
        return file_path.endswith('.py')

    def analyze(self) -> List[Vulnerability]:
        """Analyze Python code for security vulnerabilities."""
        if not self.tree:
            return []

        self.vulnerabilities = []

        # Run all checks
        self._check_hardcoded_credentials()
        self._check_weak_crypto()
        self._check_unsafe_deserialization()
        self._check_sql_injection()
        self._check_command_injection()
        self._check_dangerous_functions()
        self._check_insecure_random()
        self._check_insecure_ssl()
        self._check_debug_mode()
        self._check_path_traversal()
        self._check_xxe()

        return self.vulnerabilities

    def _check_hardcoded_credentials(self) -> None:
        """Check for hardcoded credentials."""
        # Patterns for hardcoded credentials
        patterns = [
            (r'password\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'password'),
            (r'passwd\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'password'),
            (r'pwd\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'password'),
            (r'api[_-]?key\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'API key'),
            (r'secret[_-]?key\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'secret key'),
            (r'access[_-]?token\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'access token'),
            (r'auth[_-]?token\s*=\s*["\'](?![\s]*$)(.+?)["\']', 'auth token'),
            (r'AKIA[0-9A-Z]{16}', 'AWS access key'),
            (r'["\'][0-9a-zA-Z/+]{40}["\']', 'AWS secret key'),
        ]

        lines = self.source_code.split('\n')
        for line_num, line in enumerate(lines, 1):
            # Skip comments
            if line.strip().startswith('#'):
                continue

            for pattern, cred_type in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Check if it's not a placeholder
                    if not re.search(r'(example|sample|test|dummy|placeholder|xxx|todo|changeme)', line, re.IGNORECASE):
                        self._add_vulnerability(
                            id=f"hardcoded-{cred_type.replace(' ', '-')}",
                            name=f"Hardcoded {cred_type}",
                            description=f"Hardcoded {cred_type} found in source code",
                            severity=Severity.CRITICAL,
                            category=VulnerabilityCategory.HARDCODED_CREDENTIALS,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            message=f"Found hardcoded {cred_type} in code",
                            remediation=f"Store {cred_type} in environment variables or a secure secrets management system",
                            cwe_id="CWE-798"
                        )

    def _check_weak_crypto(self) -> None:
        """Check for weak cryptographic algorithms."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                # Check for hashlib weak algorithms
                if isinstance(node.func, ast.Attribute):
                    if hasattr(node.func.value, 'id'):
                        if node.func.value.id == 'hashlib':
                            algo = node.func.attr.upper()
                            if algo in self.WEAK_CRYPTO:
                                self._add_vulnerability(
                                    id="weak-crypto-hash",
                                    name="Weak Cryptographic Hash",
                                    description=f"Use of weak hash algorithm: {algo}",
                                    severity=Severity.HIGH,
                                    category=VulnerabilityCategory.WEAK_CRYPTO,
                                    line_number=node.lineno,
                                    code_snippet=self.get_line(node.lineno),
                                    message=f"Weak hash algorithm {algo} detected",
                                    remediation="Use SHA-256, SHA-384, or SHA-512 instead",
                                    cwe_id="CWE-327"
                                )

                # Check for Crypto.Cipher weak algorithms
                if isinstance(node.func, ast.Attribute):
                    func_str = self._get_full_name(node.func)
                    for weak in self.WEAK_CRYPTO:
                        if weak in func_str:
                            self._add_vulnerability(
                                id="weak-crypto-cipher",
                                name="Weak Cryptographic Cipher",
                                description=f"Use of weak cipher: {weak}",
                                severity=Severity.HIGH,
                                category=VulnerabilityCategory.WEAK_CRYPTO,
                                line_number=node.lineno,
                                code_snippet=self.get_line(node.lineno),
                                message=f"Weak cipher {weak} detected",
                                remediation="Use AES-256 with GCM mode instead",
                                cwe_id="CWE-327"
                            )

    def _check_unsafe_deserialization(self) -> None:
        """Check for unsafe deserialization."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_full_name(node.func)

                # Check pickle
                if 'pickle.load' in func_name or 'cPickle.load' in func_name:
                    self._add_vulnerability(
                        id="unsafe-pickle",
                        name="Unsafe Pickle Deserialization",
                        description="Pickle deserialization from untrusted data",
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.UNSAFE_DESERIALIZATION,
                        line_number=node.lineno,
                        code_snippet=self.get_line(node.lineno),
                        message="Pickle deserialization can lead to arbitrary code execution",
                        remediation="Use JSON or other safe serialization formats. If pickle is required, validate and sign the data",
                        cwe_id="CWE-502"
                    )

                # Check yaml.load without SafeLoader
                if 'yaml.load' in func_name:
                    safe = False
                    for keyword in node.keywords:
                        if keyword.arg == 'Loader':
                            if isinstance(keyword.value, ast.Attribute):
                                if 'SafeLoader' in ast.unparse(keyword.value):
                                    safe = True

                    if not safe and 'yaml.safe_load' not in func_name:
                        self._add_vulnerability(
                            id="unsafe-yaml",
                            name="Unsafe YAML Deserialization",
                            description="yaml.load() without SafeLoader",
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.UNSAFE_DESERIALIZATION,
                            line_number=node.lineno,
                            code_snippet=self.get_line(node.lineno),
                            message="yaml.load() can execute arbitrary code",
                            remediation="Use yaml.safe_load() instead",
                            cwe_id="CWE-502"
                        )

    def _check_sql_injection(self) -> None:
        """Check for SQL injection vulnerabilities."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in self.SQL_FUNCTIONS:
                        # Check if query is built with string formatting
                        if node.args:
                            arg = node.args[0]
                            if self._is_string_concat(arg) or self._is_formatted_string(arg):
                                self._add_vulnerability(
                                    id="sql-injection",
                                    name="SQL Injection",
                                    description="SQL query built with string concatenation or formatting",
                                    severity=Severity.CRITICAL,
                                    category=VulnerabilityCategory.SQL_INJECTION,
                                    line_number=node.lineno,
                                    code_snippet=self.get_line(node.lineno),
                                    message="SQL injection vulnerability detected",
                                    remediation="Use parameterized queries with placeholders",
                                    cwe_id="CWE-89",
                                    owasp_category="A03:2021 - Injection"
                                )

    def _check_command_injection(self) -> None:
        """Check for command injection vulnerabilities."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_full_name(node.func)

                # Check if shell=True is used with user input
                for cmd_func in ['subprocess.call', 'subprocess.run', 'subprocess.Popen']:
                    if cmd_func in func_name:
                        shell_true = False
                        for keyword in node.keywords:
                            if keyword.arg == 'shell':
                                if isinstance(keyword.value, ast.Constant):
                                    shell_true = keyword.value.value is True

                        if shell_true:
                            self._add_vulnerability(
                                id="command-injection-shell",
                                name="Command Injection via shell=True",
                                description="subprocess called with shell=True",
                                severity=Severity.HIGH,
                                category=VulnerabilityCategory.COMMAND_INJECTION,
                                line_number=node.lineno,
                                code_snippet=self.get_line(node.lineno),
                                message="Using shell=True can lead to command injection",
                                remediation="Use shell=False and pass command as a list",
                                cwe_id="CWE-78"
                            )

                # Check os.system
                if 'os.system' in func_name:
                    self._add_vulnerability(
                        id="command-injection-os-system",
                        name="Command Injection via os.system",
                        description="Use of os.system()",
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.COMMAND_INJECTION,
                        line_number=node.lineno,
                        code_snippet=self.get_line(node.lineno),
                        message="os.system() is vulnerable to command injection",
                        remediation="Use subprocess.run() with shell=False instead",
                        cwe_id="CWE-78"
                    )

    def _check_dangerous_functions(self) -> None:
        """Check for dangerous functions like eval and exec."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_function_name(node.func)

                if func_name in self.DANGEROUS_FUNCTIONS:
                    self._add_vulnerability(
                        id=f"code-injection-{func_name}",
                        name=f"Code Injection via {func_name}()",
                        description=f"Use of dangerous function: {func_name}()",
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.CODE_INJECTION,
                        line_number=node.lineno,
                        code_snippet=self.get_line(node.lineno),
                        message=f"{func_name}() can execute arbitrary code",
                        remediation=f"Avoid using {func_name}(). Use safer alternatives like ast.literal_eval() for safe evaluation",
                        cwe_id="CWE-95"
                    )

    def _check_insecure_random(self) -> None:
        """Check for insecure random number generation."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_full_name(node.func)

                if 'random.' in func_name and 'secrets.' not in func_name:
                    # Check context - if used for security purposes
                    context = self.get_line(node.lineno).lower()
                    security_keywords = ['password', 'token', 'key', 'secret', 'crypto', 'hash', 'salt']

                    if any(kw in context for kw in security_keywords):
                        self._add_vulnerability(
                            id="insecure-random",
                            name="Insecure Random Number Generator",
                            description="Use of random module for security-sensitive operations",
                            severity=Severity.MEDIUM,
                            category=VulnerabilityCategory.INSECURE_RANDOM,
                            line_number=node.lineno,
                            code_snippet=self.get_line(node.lineno),
                            message="random module is not cryptographically secure",
                            remediation="Use secrets module for security-sensitive random number generation",
                            cwe_id="CWE-338"
                        )

    def _check_insecure_ssl(self) -> None:
        """Check for insecure SSL/TLS configurations."""
        for node in ast.walk(self.tree):
            # Check for verify=False in requests
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg == 'verify':
                        if isinstance(keyword.value, ast.Constant):
                            if keyword.value.value is False:
                                self._add_vulnerability(
                                    id="insecure-ssl-verify",
                                    name="SSL Certificate Verification Disabled",
                                    description="SSL certificate verification is disabled",
                                    severity=Severity.HIGH,
                                    category=VulnerabilityCategory.INSECURE_SSL,
                                    line_number=node.lineno,
                                    code_snippet=self.get_line(node.lineno),
                                    message="Disabling SSL verification makes connections vulnerable to MITM attacks",
                                    remediation="Enable SSL verification or provide a CA bundle",
                                    cwe_id="CWE-295"
                                )

    def _check_debug_mode(self) -> None:
        """Check for debug mode enabled."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if target.id.upper() == 'DEBUG':
                            if isinstance(node.value, ast.Constant):
                                if node.value.value is True:
                                    self._add_vulnerability(
                                        id="debug-mode-enabled",
                                        name="Debug Mode Enabled",
                                        description="Debug mode is enabled in production",
                                        severity=Severity.MEDIUM,
                                        category=VulnerabilityCategory.DEBUG_MODE,
                                        line_number=node.lineno,
                                        code_snippet=self.get_line(node.lineno),
                                        message="Debug mode can expose sensitive information",
                                        remediation="Disable debug mode in production environments",
                                        cwe_id="CWE-489"
                                    )

    def _check_path_traversal(self) -> None:
        """Check for path traversal vulnerabilities."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_full_name(node.func)

                # Check file operations
                if any(f in func_name for f in ['open', 'os.path.join', 'Path']):
                    if node.args:
                        # Check if path comes from user input or contains '..'
                        for arg in node.args:
                            if isinstance(arg, ast.BinOp) or self._is_formatted_string(arg):
                                self._add_vulnerability(
                                    id="path-traversal",
                                    name="Path Traversal",
                                    description="File path constructed from user input",
                                    severity=Severity.HIGH,
                                    category=VulnerabilityCategory.PATH_TRAVERSAL,
                                    line_number=node.lineno,
                                    code_snippet=self.get_line(node.lineno),
                                    message="Path traversal vulnerability detected",
                                    remediation="Validate and sanitize file paths, use os.path.normpath() and check for '..'",
                                    cwe_id="CWE-22"
                                )
                                break

    def _check_xxe(self) -> None:
        """Check for XML External Entity (XXE) vulnerabilities."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                func_name = self._get_full_name(node.func)

                # Check XML parsing without defusedxml
                if any(x in func_name for x in ['xml.etree', 'xml.dom', 'xml.sax', 'lxml.etree']):
                    if 'defusedxml' not in self.source_code:
                        self._add_vulnerability(
                            id="xxe-vulnerability",
                            name="XML External Entity (XXE)",
                            description="XML parsing without XXE protection",
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.XXE,
                            line_number=node.lineno,
                            code_snippet=self.get_line(node.lineno),
                            message="XML parser may be vulnerable to XXE attacks",
                            remediation="Use defusedxml library instead of standard xml libraries",
                            cwe_id="CWE-611"
                        )

    def _add_vulnerability(self, id: str, name: str, description: str,
                          severity: Severity, category: VulnerabilityCategory,
                          line_number: int, code_snippet: str, message: str,
                          remediation: str, cwe_id: Optional[str] = None,
                          owasp_category: Optional[str] = None) -> None:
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
            cwe_id=cwe_id,
            owasp_category=owasp_category
        )

        self.vulnerabilities.append(vulnerability)

    def _get_full_name(self, node: ast.AST) -> str:
        """Get the full name of a function call."""
        try:
            return ast.unparse(node)
        except:
            return ""

    def _get_function_name(self, node: ast.AST) -> str:
        """Get the function name from a call node."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return node.attr
        return ""

    def _is_string_concat(self, node: ast.AST) -> bool:
        """Check if node is string concatenation."""
        return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)

    def _is_formatted_string(self, node: ast.AST) -> bool:
        """Check if node is a formatted string."""
        return isinstance(node, (ast.JoinedStr, ast.FormattedValue))
