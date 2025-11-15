"""Custom rule engine for extensible security checks."""
import yaml
import os
from typing import List, Dict, Any, Optional
from pathlib import Path
from secure_code_review.models import Severity, VulnerabilityCategory


class RuleEngine:
    """Custom rule engine for loading and managing security rules."""

    def __init__(self, rules_dir: Optional[str] = None):
        """Initialize rule engine.

        Args:
            rules_dir: Directory containing rule YAML files
        """
        self.rules_dir = rules_dir
        self.rules: List[Dict[str, Any]] = []
        self._load_builtin_rules()

        if rules_dir:
            self.load_rules_from_directory(rules_dir)

    def _load_builtin_rules(self) -> None:
        """Load built-in security rules."""
        builtin_rules = [
            {
                'id': 'custom-hardcoded-secret',
                'name': 'Hardcoded AWS Secret Key',
                'description': 'AWS secret key found in code',
                'severity': 'critical',
                'category': 'hardcoded_credentials',
                'pattern': r'AKIA[0-9A-Z]{16}',
                'type': 'regex',
                'message': 'AWS secret key should not be hardcoded',
                'remediation': 'Use environment variables or AWS Secrets Manager',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'github-token',
                'name': 'GitHub Personal Access Token',
                'description': 'GitHub PAT found in code',
                'severity': 'critical',
                'category': 'hardcoded_credentials',
                'pattern': r'ghp_[a-zA-Z0-9]{36}',
                'type': 'regex',
                'message': 'GitHub token should not be hardcoded',
                'remediation': 'Use GitHub Secrets or environment variables',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'slack-token',
                'name': 'Slack Token',
                'description': 'Slack token found in code',
                'severity': 'high',
                'category': 'hardcoded_credentials',
                'pattern': r'xox[baprs]-[0-9a-zA-Z-]{10,72}',
                'type': 'regex',
                'message': 'Slack token should not be hardcoded',
                'remediation': 'Store Slack tokens in secure secrets management',
                'cwe_id': 'CWE-798'
            },
            {
                'id': 'generic-api-key',
                'name': 'Generic API Key Pattern',
                'description': 'Potential API key found',
                'severity': 'medium',
                'category': 'hardcoded_credentials',
                'pattern': r'["\']api[_-]?key["\']\s*[:=]\s*["\'][a-zA-Z0-9]{20,}["\']',
                'type': 'regex',
                'message': 'Potential API key found',
                'remediation': 'Use environment variables for API keys',
                'cwe_id': 'CWE-798'
            }
        ]

        self.rules.extend(builtin_rules)

    def load_rules_from_file(self, file_path: str) -> None:
        """Load rules from a YAML file.

        Args:
            file_path: Path to YAML file containing rules
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Rules file not found: {file_path}")

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)

            rules = data.get('rules', [])
            self.rules.extend(rules)

        except yaml.YAMLError as e:
            raise ValueError(f"Error parsing rules file {file_path}: {e}")

    def load_rules_from_directory(self, directory: str) -> None:
        """Load all YAML rules from a directory.

        Args:
            directory: Directory containing YAML rule files
        """
        if not os.path.isdir(directory):
            raise NotADirectoryError(f"Not a directory: {directory}")

        path = Path(directory)
        for yaml_file in path.glob('*.yaml'):
            try:
                self.load_rules_from_file(str(yaml_file))
            except Exception as e:
                print(f"Error loading rules from {yaml_file}: {e}")

        for yml_file in path.glob('*.yml'):
            try:
                self.load_rules_from_file(str(yml_file))
            except Exception as e:
                print(f"Error loading rules from {yml_file}: {e}")

    def get_rules(self, rule_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get rules, optionally filtered by type.

        Args:
            rule_type: Type of rules to get (e.g., 'regex', 'ast')

        Returns:
            List of rules
        """
        if rule_type:
            return [r for r in self.rules if r.get('type') == rule_type]
        return self.rules

    def get_rule_by_id(self, rule_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific rule by ID.

        Args:
            rule_id: Rule identifier

        Returns:
            Rule dictionary or None
        """
        for rule in self.rules:
            if rule.get('id') == rule_id:
                return rule
        return None

    def add_rule(self, rule: Dict[str, Any]) -> None:
        """Add a custom rule.

        Args:
            rule: Rule configuration dictionary
        """
        # Validate rule
        required_fields = ['id', 'name', 'severity', 'category', 'type', 'message', 'remediation']
        for field in required_fields:
            if field not in rule:
                raise ValueError(f"Rule missing required field: {field}")

        # Validate severity
        valid_severities = ['info', 'low', 'medium', 'high', 'critical']
        if rule['severity'].lower() not in valid_severities:
            raise ValueError(f"Invalid severity: {rule['severity']}")

        # Add rule
        self.rules.append(rule)

    def export_rules(self, output_file: str) -> None:
        """Export rules to a YAML file.

        Args:
            output_file: Path to output file
        """
        data = {'rules': self.rules}

        with open(output_file, 'w', encoding='utf-8') as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)

    @staticmethod
    def parse_severity(severity_str: str) -> Severity:
        """Parse severity string to Severity enum.

        Args:
            severity_str: Severity as string

        Returns:
            Severity enum
        """
        severity_map = {
            'info': Severity.INFO,
            'low': Severity.LOW,
            'medium': Severity.MEDIUM,
            'high': Severity.HIGH,
            'critical': Severity.CRITICAL
        }
        return severity_map.get(severity_str.lower(), Severity.MEDIUM)

    @staticmethod
    def parse_category(category_str: str) -> VulnerabilityCategory:
        """Parse category string to VulnerabilityCategory enum.

        Args:
            category_str: Category as string

        Returns:
            VulnerabilityCategory enum
        """
        try:
            return VulnerabilityCategory(category_str.lower())
        except ValueError:
            return VulnerabilityCategory.OTHER
