"""Integration with Safety for dependency vulnerability checking."""
import subprocess
import json
from typing import List, Optional, Dict, Any
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class SafetyIntegration:
    """Integration with Safety for Python dependency checking."""

    def __init__(self):
        """Initialize Safety integration."""
        self.safety_available = self._check_safety_available()

    def _check_safety_available(self) -> bool:
        """Check if Safety is available."""
        try:
            result = subprocess.run(
                ['safety', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def check_dependencies(self, requirements_file: Optional[str] = None) -> List[Vulnerability]:
        """Check dependencies for known vulnerabilities.

        Args:
            requirements_file: Path to requirements.txt file

        Returns:
            List of vulnerabilities in dependencies
        """
        if not self.safety_available:
            print("Warning: Safety is not available. Install with: pip install safety")
            return []

        vulnerabilities = []

        try:
            # Run Safety check
            cmd = ['safety', 'check', '--json', '--output', 'json']

            if requirements_file:
                cmd.extend(['--file', requirements_file])

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    vulnerabilities = self._parse_safety_results(data, requirements_file)
                except json.JSONDecodeError:
                    # Try parsing as old format
                    vulnerabilities = self._parse_safety_text(result.stdout, requirements_file)

        except subprocess.TimeoutExpired:
            print("Safety check timed out")
        except Exception as e:
            print(f"Error running Safety: {e}")

        return vulnerabilities

    def _parse_safety_results(self, data: Any, requirements_file: Optional[str]) -> List[Vulnerability]:
        """Parse Safety JSON results.

        Args:
            data: Safety JSON output
            requirements_file: Path to requirements file

        Returns:
            List of vulnerabilities
        """
        vulnerabilities = []

        # Safety output can be a list or dict
        issues = data if isinstance(data, list) else data.get('vulnerabilities', [])

        for issue in issues:
            # Extract package and vulnerability info
            package_name = issue.get('package', issue.get('name', 'unknown'))
            installed_version = issue.get('installed_version', issue.get('version', 'unknown'))
            vulnerability_id = issue.get('vulnerability_id', issue.get('id', 'unknown'))
            advisory = issue.get('advisory', issue.get('description', ''))
            cve = issue.get('cve', '')

            # Determine severity from CVE score if available
            severity = self._determine_severity(issue)

            # Create location
            location = CodeLocation(
                file_path=requirements_file or 'requirements.txt',
                line_number=0,
                column_number=0
            )

            # Create vulnerability
            vulnerability = Vulnerability(
                id=f"safety-{vulnerability_id}",
                name=f"Vulnerable Dependency: {package_name}",
                description=f"Package {package_name} version {installed_version} has a known vulnerability",
                severity=severity,
                category=VulnerabilityCategory.OTHER,
                location=location,
                code_snippet=f"{package_name}=={installed_version}",
                message=advisory,
                remediation=self._get_remediation(issue),
                cwe_id=cve if cve.startswith('CVE') else None,
                metadata={
                    'package': package_name,
                    'installed_version': installed_version,
                    'vulnerability_id': vulnerability_id,
                    'cve': cve
                }
            )

            vulnerabilities.append(vulnerability)

        return vulnerabilities

    def _parse_safety_text(self, output: str, requirements_file: Optional[str]) -> List[Vulnerability]:
        """Parse Safety text output as fallback.

        Args:
            output: Safety text output
            requirements_file: Path to requirements file

        Returns:
            List of vulnerabilities
        """
        vulnerabilities = []

        # Simple parsing of text output
        lines = output.split('\n')
        for line in lines:
            if 'vulnerability' in line.lower():
                location = CodeLocation(
                    file_path=requirements_file or 'requirements.txt',
                    line_number=0,
                    column_number=0
                )

                vulnerability = Vulnerability(
                    id='safety-unknown',
                    name='Dependency Vulnerability',
                    description=line,
                    severity=Severity.MEDIUM,
                    category=VulnerabilityCategory.OTHER,
                    location=location,
                    code_snippet='',
                    message=line,
                    remediation='Update the vulnerable package to a safe version'
                )

                vulnerabilities.append(vulnerability)

        return vulnerabilities

    def _determine_severity(self, issue: Dict[str, Any]) -> Severity:
        """Determine severity from issue data.

        Args:
            issue: Safety issue data

        Returns:
            Severity level
        """
        # Check for CVSS score
        cvss_score = issue.get('cvss', issue.get('score'))

        if cvss_score:
            try:
                score = float(cvss_score)
                if score >= 9.0:
                    return Severity.CRITICAL
                elif score >= 7.0:
                    return Severity.HIGH
                elif score >= 4.0:
                    return Severity.MEDIUM
                else:
                    return Severity.LOW
            except (ValueError, TypeError):
                pass

        # Default based on keywords in advisory
        advisory = issue.get('advisory', '').lower()
        if any(word in advisory for word in ['critical', 'severe', 'remote code execution', 'rce']):
            return Severity.CRITICAL
        elif any(word in advisory for word in ['high', 'dangerous', 'exploit']):
            return Severity.HIGH
        else:
            return Severity.MEDIUM

    def _get_remediation(self, issue: Dict[str, Any]) -> str:
        """Get remediation advice.

        Args:
            issue: Safety issue data

        Returns:
            Remediation advice
        """
        package = issue.get('package', issue.get('name', 'the package'))
        safe_versions = issue.get('safe_versions', issue.get('fixed_versions', []))

        if safe_versions:
            if isinstance(safe_versions, list):
                versions_str = ', '.join(safe_versions[:3])  # Show first 3 versions
            else:
                versions_str = str(safe_versions)
            return f"Update {package} to a safe version: {versions_str}"
        else:
            return f"Update {package} to the latest secure version"
