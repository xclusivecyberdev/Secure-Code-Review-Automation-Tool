# Contributing to Secure Code Review Tool

Thank you for your interest in contributing! This document provides guidelines for contributing to the project.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/Secure-Code-Review-Automation-Tool.git`
3. Create a virtual environment: `python -m venv venv`
4. Activate the virtual environment:
   - Linux/Mac: `source venv/bin/activate`
   - Windows: `venv\Scripts\activate`
5. Install dependencies: `pip install -r requirements.txt`
6. Install in development mode: `pip install -e .`

## Development Workflow

### 1. Create a Branch

```bash
git checkout -b feature/your-feature-name
```

Use prefixes:
- `feature/` - New features
- `fix/` - Bug fixes
- `docs/` - Documentation updates
- `test/` - Test additions or modifications
- `refactor/` - Code refactoring

### 2. Make Your Changes

- Write clear, readable code
- Follow Python PEP 8 style guidelines
- Add docstrings to all functions and classes
- Include type hints where appropriate

### 3. Test Your Changes

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src/secure_code_review --cov-report=html

# Run specific test file
pytest tests/test_python_analyzer.py -v
```

### 4. Code Quality Checks

```bash
# Format code with black
black src/ tests/

# Lint with flake8
flake8 src/ tests/

# Type checking with mypy
mypy src/

# Run pylint
pylint src/
```

### 5. Commit Your Changes

Write clear, descriptive commit messages:

```bash
git add .
git commit -m "feat: Add support for Go language analysis"
```

Commit message format:
- `feat:` - New feature
- `fix:` - Bug fix
- `docs:` - Documentation changes
- `test:` - Test updates
- `refactor:` - Code refactoring
- `perf:` - Performance improvements

### 6. Push and Create Pull Request

```bash
git push origin feature/your-feature-name
```

Then create a Pull Request on GitHub with:
- Clear description of changes
- Reference to any related issues
- Screenshots (if applicable)
- Test results

## Adding New Features

### Adding a New Language Analyzer

1. Create a new file in `src/secure_code_review/analyzers/`
2. Inherit from `BaseAnalyzer`
3. Implement required methods:
   - `can_analyze(file_path)` - Check if analyzer supports the file
   - `analyze()` - Perform security analysis
4. Add tests in `tests/test_your_analyzer.py`
5. Update documentation

Example:

```python
from secure_code_review.analyzers.base import BaseAnalyzer
from secure_code_review.models import Vulnerability

class GoAnalyzer(BaseAnalyzer):
    @staticmethod
    def can_analyze(file_path: str) -> bool:
        return file_path.endswith('.go')

    def analyze(self) -> List[Vulnerability]:
        vulnerabilities = []
        # Your analysis logic here
        return vulnerabilities
```

### Adding New Security Checks

1. Add patterns to `PatternChecker` or create custom AST checks
2. Include CWE references
3. Provide clear remediation advice
4. Add test cases
5. Update documentation

### Adding Custom Rules

1. Create YAML rule files in `src/secure_code_review/rules/`
2. Follow the schema:

```yaml
rules:
  - id: unique-rule-id
    name: Rule Name
    description: Detailed description
    severity: critical|high|medium|low|info
    category: vulnerability_category
    pattern: regex_pattern
    type: regex|ast
    message: User-friendly message
    remediation: How to fix
    cwe_id: CWE-XXX
```

## Testing Guidelines

### Writing Tests

- Write tests for all new features
- Aim for >80% code coverage
- Include both positive and negative test cases
- Test edge cases and error handling

### Test Structure

```python
class TestMyFeature:
    """Test description."""

    def test_specific_behavior(self):
        """Test case description."""
        # Arrange
        input_data = "test"

        # Act
        result = my_function(input_data)

        # Assert
        assert result == expected_output
```

## Documentation

### Code Documentation

- Add docstrings to all public functions and classes
- Use Google-style docstrings:

```python
def analyze_file(file_path: str, recursive: bool = True) -> ScanResult:
    """Analyze a file for security vulnerabilities.

    Args:
        file_path: Path to the file to analyze
        recursive: Whether to scan recursively

    Returns:
        Scan results containing found vulnerabilities

    Raises:
        FileNotFoundError: If the file doesn't exist
    """
```

### User Documentation

- Update README.md for user-facing changes
- Add examples for new features
- Include screenshots for UI changes

## Code Style

### Python Style Guide

- Follow PEP 8
- Use 4 spaces for indentation
- Maximum line length: 100 characters
- Use type hints
- Write descriptive variable names

### Import Organization

```python
# Standard library
import os
import sys

# Third-party
import click
from jinja2 import Template

# Local
from secure_code_review.models import Vulnerability
from secure_code_review.analyzers import PythonASTAnalyzer
```

## Pull Request Guidelines

### Before Submitting

- [ ] All tests pass
- [ ] Code is formatted with black
- [ ] No linting errors
- [ ] Documentation is updated
- [ ] Changelog is updated (if applicable)
- [ ] Commit messages are clear

### PR Description Template

```markdown
## Description
Brief description of changes

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
Describe testing performed

## Checklist
- [ ] Tests added/updated
- [ ] Documentation updated
- [ ] Code follows style guidelines
- [ ] Self-review completed
```

## Reporting Issues

### Bug Reports

Include:
- Clear description of the bug
- Steps to reproduce
- Expected vs actual behavior
- Environment details (OS, Python version)
- Error messages/stack traces

### Feature Requests

Include:
- Use case description
- Proposed solution
- Alternatives considered
- Additional context

## Code Review Process

1. Maintainers review all pull requests
2. At least one approval required
3. All CI checks must pass
4. Reviewer may request changes
5. Once approved, PR will be merged

## Community

- Be respectful and inclusive
- Follow the Code of Conduct
- Help others in issues and discussions
- Share knowledge and best practices

## Questions?

- Open an issue for questions
- Check existing issues first
- Be specific and provide context

Thank you for contributing! 🎉
