# Secure Code Review Automation Tool

A comprehensive static code analysis tool for detecting security vulnerabilities in Python and other programming languages.

## Features

- **AST Analysis**: Deep Abstract Syntax Tree analysis for precise vulnerability detection
- **Pattern Matching**: Detection of common security vulnerabilities including:
  - Hardcoded credentials (passwords, API keys, tokens)
  - Weak cryptographic algorithms
  - Unsafe deserialization
  - SQL injection vulnerabilities
  - Command injection risks
  - Path traversal issues
  - XML external entity (XXE) attacks
  - And many more...
- **Integration**: Seamless integration with industry-standard tools:
  - Bandit (Python security linting)
  - Safety (dependency vulnerability checking)
- **Custom Rules**: Extensible rule engine for adding custom security checks
- **Multi-Language Support**: Support for Python, JavaScript, Java, and more
- **CI/CD Integration**: Easy integration with GitHub Actions, GitLab CI, Jenkins, etc.
- **Rich Reports**: HTML reports with severity ratings and remediation suggestions
- **Benchmark Datasets**: Included vulnerable code samples for testing and validation

## Installation

```bash
# Clone the repository
git clone https://github.com/xclusivecyberdev/Secure-Code-Review-Automation-Tool.git
cd Secure-Code-Review-Automation-Tool

# Install dependencies
pip install -r requirements.txt

# Install the package
pip install -e .
```

## Quick Start

### Analyze a Python file

```bash
secure-review analyze path/to/your/code.py
```

### Analyze a directory

```bash
secure-review analyze path/to/project/ --recursive
```

### Generate HTML report

```bash
secure-review analyze path/to/project/ --output report.html --format html
```

### Use custom rules

```bash
secure-review analyze path/to/project/ --rules custom_rules.yaml
```

## Usage Examples

### CLI Usage

```bash
# Basic scan
secure-review analyze myapp.py

# Scan with specific severity threshold
secure-review analyze myapp.py --severity high

# Scan multiple languages
secure-review analyze myproject/ --languages python,javascript

# Generate JSON output for CI/CD
secure-review analyze myproject/ --format json --output results.json

# Use only specific checkers
secure-review analyze myproject/ --checkers hardcoded-credentials,weak-crypto
```

### Python API Usage

```python
from secure_code_review import SecurityAnalyzer
from secure_code_review.reporters import HTMLReporter

# Create analyzer
analyzer = SecurityAnalyzer()

# Analyze code
results = analyzer.analyze_file('myapp.py')

# Generate report
reporter = HTMLReporter()
reporter.generate(results, 'report.html')
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      - name: Install dependencies
        run: |
          pip install secure-code-review
      - name: Run security scan
        run: |
          secure-review analyze . --format json --output results.json
      - name: Upload results
        uses: actions/upload-artifact@v3
        with:
          name: security-results
          path: results.json
```

### GitLab CI

```yaml
security_scan:
  image: python:3.11
  script:
    - pip install secure-code-review
    - secure-review analyze . --format json --output results.json
  artifacts:
    reports:
      codequality: results.json
```

## Custom Rules

Create custom security rules using YAML:

```yaml
rules:
  - id: custom-hardcoded-secret
    name: Hardcoded AWS Secret Key
    description: AWS secret key found in code
    severity: critical
    pattern: "AKIA[0-9A-Z]{16}"
    type: regex
    message: "AWS secret key should not be hardcoded"
    remediation: "Use environment variables or AWS Secrets Manager"

  - id: custom-sql-injection
    name: SQL Injection via String Formatting
    description: SQL query built with string formatting
    severity: high
    type: ast
    node_type: Call
    conditions:
      - attribute: func.value.id
        value: cursor
      - attribute: func.attr
        value: execute
    message: "Use parameterized queries to prevent SQL injection"
    remediation: "Replace string formatting with parameterized queries using '?' placeholders"
```

## Vulnerability Categories

The tool detects the following vulnerability categories:

- **Authentication & Authorization**: Hardcoded credentials, weak password policies
- **Cryptography**: Weak algorithms, improper key management, weak random number generation
- **Injection**: SQL injection, command injection, code injection, LDAP injection
- **Deserialization**: Unsafe pickle, yaml, eval usage
- **File Operations**: Path traversal, arbitrary file write
- **XML Processing**: XXE vulnerabilities
- **Network Security**: Insecure SSL/TLS, disabled certificate validation
- **Data Exposure**: Sensitive data in logs, debug mode enabled
- **Configuration**: Insecure default configurations

## Report Formats

- **HTML**: Interactive report with syntax highlighting and filtering
- **JSON**: Machine-readable format for CI/CD integration
- **SARIF**: Standard format for integration with GitHub Security
- **Text**: Console-friendly text output
- **XML**: JUnit-compatible format

## Architecture

```
src/secure_code_review/
├── analyzers/          # AST and pattern analyzers
├── checkers/           # Individual security checkers
├── rules/              # Built-in rule definitions
├── reporters/          # Report generators
├── integrations/       # Third-party tool integrations
├── utils/              # Utility functions
└── cli.py              # Command-line interface
```

## Development

### Running Tests

```bash
pytest tests/ -v --cov=src/secure_code_review
```

### Code Quality

```bash
# Format code
black src/ tests/

# Lint
flake8 src/ tests/
pylint src/

# Type checking
mypy src/
```

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) first.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Security

Found a security issue? Please report it to security@example.com instead of creating a public issue.

## Roadmap

- [ ] Support for more programming languages (Go, Rust, C/C++)
- [ ] Machine learning-based vulnerability detection
- [ ] IDE plugins (VSCode, PyCharm)
- [ ] Real-time scanning during development
- [ ] Cloud-based scanning service
- [ ] Integration with SIEM systems

## Acknowledgments

- Built on top of [Bandit](https://github.com/PyCQA/bandit)
- Uses [Safety](https://github.com/pyupio/safety) for dependency scanning
- Inspired by various security scanning tools in the ecosystem
