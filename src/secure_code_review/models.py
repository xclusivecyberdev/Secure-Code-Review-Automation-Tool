"""Data models for security vulnerabilities."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any


class Severity(Enum):
    """Vulnerability severity levels."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> int:
        """Get numeric score for severity."""
        scores = {
            "info": 1,
            "low": 2,
            "medium": 3,
            "high": 4,
            "critical": 5
        }
        return scores[self.value]

    @property
    def color(self) -> str:
        """Get color code for severity."""
        colors = {
            "info": "#6c757d",
            "low": "#28a745",
            "medium": "#ffc107",
            "high": "#fd7e14",
            "critical": "#dc3545"
        }
        return colors[self.value]


class VulnerabilityCategory(Enum):
    """Categories of vulnerabilities."""
    HARDCODED_CREDENTIALS = "hardcoded_credentials"
    WEAK_CRYPTO = "weak_crypto"
    UNSAFE_DESERIALIZATION = "unsafe_deserialization"
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    XXE = "xxe"
    XSS = "xss"
    INSECURE_RANDOM = "insecure_random"
    INSECURE_SSL = "insecure_ssl"
    CODE_INJECTION = "code_injection"
    LDAP_INJECTION = "ldap_injection"
    INSECURE_TEMP_FILE = "insecure_temp_file"
    DEBUG_MODE = "debug_mode"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    OTHER = "other"


@dataclass
class CodeLocation:
    """Location of code in a file."""
    file_path: str
    line_number: int
    column_number: int = 0
    end_line_number: Optional[int] = None
    end_column_number: Optional[int] = None

    def __str__(self) -> str:
        """String representation."""
        return f"{self.file_path}:{self.line_number}:{self.column_number}"


@dataclass
class Vulnerability:
    """Represents a security vulnerability."""
    id: str
    name: str
    description: str
    severity: Severity
    category: VulnerabilityCategory
    location: CodeLocation
    code_snippet: str
    message: str
    remediation: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    confidence: str = "high"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity.value,
            "category": self.category.value,
            "location": {
                "file": self.location.file_path,
                "line": self.location.line_number,
                "column": self.location.column_number,
                "end_line": self.location.end_line_number,
                "end_column": self.location.end_column_number
            },
            "code_snippet": self.code_snippet,
            "message": self.message,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "confidence": self.confidence,
            "metadata": self.metadata
        }


@dataclass
class ScanResult:
    """Results from a security scan."""
    files_scanned: int
    vulnerabilities: List[Vulnerability]
    scan_duration: float
    timestamp: str
    tool_version: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def get_vulnerabilities_by_severity(self, severity: Severity) -> List[Vulnerability]:
        """Get vulnerabilities filtered by severity."""
        return [v for v in self.vulnerabilities if v.severity == severity]

    def get_vulnerabilities_by_category(self, category: VulnerabilityCategory) -> List[Vulnerability]:
        """Get vulnerabilities filtered by category."""
        return [v for v in self.vulnerabilities if v.category == category]

    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics."""
        severity_counts = {}
        for severity in Severity:
            severity_counts[severity.value] = len(self.get_vulnerabilities_by_severity(severity))

        category_counts = {}
        for category in VulnerabilityCategory:
            count = len(self.get_vulnerabilities_by_category(category))
            if count > 0:
                category_counts[category.value] = count

        return {
            "total_vulnerabilities": len(self.vulnerabilities),
            "files_scanned": self.files_scanned,
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "scan_duration": self.scan_duration,
            "timestamp": self.timestamp
        }

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "files_scanned": self.files_scanned,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "scan_duration": self.scan_duration,
            "timestamp": self.timestamp,
            "tool_version": self.tool_version,
            "statistics": self.get_statistics(),
            "metadata": self.metadata
        }
