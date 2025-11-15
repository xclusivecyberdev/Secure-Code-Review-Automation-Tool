"""Regex-based security checker."""
import re
from typing import List
from secure_code_review.models import (
    Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)


class RegexChecker:
    """Regex-based security checker for quick pattern matching."""

    @staticmethod
    def check_file(file_path: str, source_code: str) -> List[Vulnerability]:
        """Check a file for common security issues using regex.

        Args:
            file_path: Path to the file
            source_code: Source code content

        Returns:
            List of vulnerabilities
        """
        vulnerabilities = []
        lines = source_code.split('\n')

        # Check for TODO/FIXME security comments
        for line_num, line in enumerate(lines, 1):
            if re.search(r'(?i)(TODO|FIXME|XXX|HACK).*(?i)(security|vulnerability|exploit|unsafe)', line):
                location = CodeLocation(
                    file_path=file_path,
                    line_number=line_num,
                    column_number=0
                )

                vulnerabilities.append(Vulnerability(
                    id='security-todo',
                    name='Security TODO Comment',
                    description='TODO/FIXME comment about security issue',
                    severity=Severity.INFO,
                    category=VulnerabilityCategory.OTHER,
                    location=location,
                    code_snippet=line.strip(),
                    message='Security-related TODO comment found',
                    remediation='Address the security concern mentioned in the comment'
                ))

            # Check for commented out security code
            if re.search(r'^\s*#.*(?i)(auth|password|encrypt|decrypt|hash)', line):
                if re.search(r'(?i)(disabled|commented|removed|old)', line):
                    location = CodeLocation(
                        file_path=file_path,
                        line_number=line_num,
                        column_number=0
                    )

                    vulnerabilities.append(Vulnerability(
                        id='commented-security-code',
                        name='Commented Security Code',
                        description='Security-related code that is commented out',
                        severity=Severity.LOW,
                        category=VulnerabilityCategory.OTHER,
                        location=location,
                        code_snippet=line.strip(),
                        message='Security code is commented out',
                        remediation='Remove or properly implement security code'
                    ))

        return vulnerabilities
