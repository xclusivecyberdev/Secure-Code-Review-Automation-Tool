# Benchmark Datasets

This directory contains vulnerable code samples for testing and validating the security analysis tool.

## ⚠️ WARNING

**These files contain intentionally vulnerable code for testing purposes only!**

DO NOT use any of these patterns in production code. These samples are designed to help:

1. Test the security scanner's detection capabilities
2. Validate rule engines
3. Benchmark analysis performance
4. Train developers on security vulnerabilities

## Directory Structure

```
benchmarks/
├── vulnerable_samples/
│   ├── python_vulnerabilities.py   # Python vulnerable code samples
│   ├── javascript_vulnerabilities.js # JavaScript vulnerable code samples
│   └── ...
└── README.md
```

## Vulnerability Categories Covered

### Python Samples (`python_vulnerabilities.py`)

1. **Hardcoded Credentials (CWE-798)** - Passwords, API keys, AWS credentials
2. **Weak Cryptography (CWE-327)** - MD5, SHA1 usage
3. **Unsafe Deserialization (CWE-502)** - pickle, YAML loading
4. **SQL Injection (CWE-89)** - String concatenation in queries
5. **Command Injection (CWE-78)** - os.system, subprocess with shell=True
6. **Code Injection (CWE-95)** - eval(), exec() usage
7. **Insecure Random (CWE-338)** - random module for security
8. **Insecure SSL/TLS (CWE-295)** - Disabled certificate verification
9. **Debug Mode (CWE-489)** - Debug enabled in production
10. **Path Traversal (CWE-22)** - Unsafe file path handling
11. **XXE (CWE-611)** - XML External Entity attacks
12. **Insecure Temp Files (CWE-377)** - mktemp() usage
13. **LDAP Injection (CWE-90)** - Unsafe LDAP queries
14. **Sensitive Data Exposure** - Logging sensitive information
15. **Weak Password Hashing** - Insecure hashing methods

### JavaScript Samples (`javascript_vulnerabilities.js`)

1. **Hardcoded Credentials** - API keys, passwords
2. **Code Injection** - eval(), Function constructor
3. **SQL Injection** - String concatenation in queries
4. **XSS** - innerHTML, dangerouslySetInnerHTML
5. **Insecure Random** - Math.random() for security
6. **Weak Cryptography** - MD5, DES usage
7. **Prototype Pollution** - Object.assign() vulnerabilities
8. **Command Injection** - exec() with user input
9. **Path Traversal** - Unsafe file operations
10. **Open Redirect** - Unvalidated redirects
11. **Insecure Cookies** - Missing secure flags
12. **Weak CORS** - Permissive CORS policies
13. **Information Disclosure** - Exposing stack traces
14. **NoSQL Injection** - MongoDB $where queries
15. **IDOR** - Insecure Direct Object References
16. **Mass Assignment** - Unsafe object merging
17. **ReDoS** - Regular Expression DoS

## Usage

### Testing the Scanner

Run the security scanner on these benchmark files:

```bash
# Scan Python vulnerabilities
secure-review analyze benchmarks/vulnerable_samples/python_vulnerabilities.py

# Scan JavaScript vulnerabilities
secure-review analyze benchmarks/vulnerable_samples/javascript_vulnerabilities.js

# Scan all benchmarks
secure-review analyze benchmarks/vulnerable_samples/ --recursive
```

### Expected Results

The scanner should detect:

- **Python samples**: ~15+ vulnerabilities
- **JavaScript samples**: ~17+ vulnerabilities

### Generating Reports

```bash
# Generate HTML report
secure-review analyze benchmarks/vulnerable_samples/ \
    --format html \
    --output benchmark-report.html

# Generate JSON for analysis
secure-review analyze benchmarks/vulnerable_samples/ \
    --format json \
    --output benchmark-results.json
```

## Adding New Samples

When adding new vulnerable code samples:

1. Add clear comments explaining the vulnerability
2. Include CWE references
3. Add a warning comment at the top of the file
4. Update this README with the new vulnerability type
5. Ensure the code is realistic but simplified

## Security Note

These files are marked in `.gitignore` patterns to prevent accidental deployment. However, they are intentionally included in this repository for testing purposes.

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE - Common Weakness Enumeration](https://cwe.mitre.org/)
- [SANS Top 25](https://www.sans.org/top25-software-errors/)
