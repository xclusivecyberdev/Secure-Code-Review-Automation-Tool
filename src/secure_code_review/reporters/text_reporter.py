"""Text/console report generator."""
from colorama import Fore, Style, init
from secure_code_review.models import ScanResult, Severity
from secure_code_review.reporters.base_reporter import BaseReporter

init(autoreset=True)


class TextReporter(BaseReporter):
    """Generate text/console security reports."""

    SEVERITY_COLORS = {
        Severity.CRITICAL: Fore.RED,
        Severity.HIGH: Fore.LIGHTRED_EX,
        Severity.MEDIUM: Fore.YELLOW,
        Severity.LOW: Fore.GREEN,
        Severity.INFO: Fore.CYAN
    }

    def generate(self, scan_result: ScanResult, output_file: str) -> None:
        """Generate text report.

        Args:
            scan_result: Scan results
            output_file: Path to output text file
        """
        text_content = self.generate_string(scan_result)

        with open(output_file, 'w', encoding='utf-8') as f:
            # Remove color codes for file output
            import re
            clean_text = re.sub(r'\x1b\[[0-9;]*m', '', text_content)
            f.write(clean_text)

    def generate_string(self, scan_result: ScanResult) -> str:
        """Generate text report as string.

        Args:
            scan_result: Scan results

        Returns:
            Text content
        """
        lines = []

        # Header
        lines.append(f"{Style.BRIGHT}{'=' * 80}")
        lines.append(f"{Style.BRIGHT}Security Scan Report")
        lines.append(f"{Style.BRIGHT}{'=' * 80}")
        lines.append("")

        # Summary
        stats = scan_result.get_statistics()
        lines.append(f"{Style.BRIGHT}Summary:")
        lines.append(f"  Files Scanned: {scan_result.files_scanned}")
        lines.append(f"  Total Vulnerabilities: {len(scan_result.vulnerabilities)}")
        lines.append(f"  Scan Duration: {scan_result.scan_duration:.2f}s")
        lines.append(f"  Timestamp: {scan_result.timestamp}")
        lines.append("")

        # Severity breakdown
        lines.append(f"{Style.BRIGHT}Severity Breakdown:")
        for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = len(scan_result.get_vulnerabilities_by_severity(severity))
            if count > 0:
                color = self.SEVERITY_COLORS[severity]
                lines.append(f"  {color}{severity.value.upper()}: {count}{Style.RESET_ALL}")
        lines.append("")

        # Vulnerabilities
        if scan_result.vulnerabilities:
            lines.append(f"{Style.BRIGHT}Vulnerabilities:")
            lines.append(f"{Style.BRIGHT}{'-' * 80}")
            lines.append("")

            for i, vuln in enumerate(scan_result.vulnerabilities, 1):
                color = self.SEVERITY_COLORS[vuln.severity]

                lines.append(f"{Style.BRIGHT}[{i}] {vuln.name}")
                lines.append(f"    {color}Severity: {vuln.severity.value.upper()}{Style.RESET_ALL}")
                lines.append(f"    Location: {vuln.location}")
                lines.append(f"    Category: {vuln.category.value}")
                lines.append(f"    Message: {vuln.message}")

                if vuln.code_snippet:
                    lines.append(f"    Code:")
                    for code_line in vuln.code_snippet.split('\n'):
                        lines.append(f"      {Fore.LIGHTBLACK_EX}{code_line}{Style.RESET_ALL}")

                lines.append(f"    {Fore.CYAN}Remediation: {vuln.remediation}{Style.RESET_ALL}")

                if vuln.cwe_id:
                    lines.append(f"    CWE: {vuln.cwe_id}")

                if vuln.owasp_category:
                    lines.append(f"    OWASP: {vuln.owasp_category}")

                lines.append("")

        else:
            lines.append(f"{Fore.GREEN}✓ No vulnerabilities found!{Style.RESET_ALL}")
            lines.append("")

        # Footer
        lines.append(f"{Style.BRIGHT}{'=' * 80}")

        return '\n'.join(lines)
