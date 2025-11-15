"""JSON report generator."""
import json
from secure_code_review.models import ScanResult
from secure_code_review.reporters.base_reporter import BaseReporter


class JSONReporter(BaseReporter):
    """Generate JSON security reports."""

    def generate(self, scan_result: ScanResult, output_file: str) -> None:
        """Generate JSON report.

        Args:
            scan_result: Scan results
            output_file: Path to output JSON file
        """
        json_content = self.generate_string(scan_result)

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(json_content)

    def generate_string(self, scan_result: ScanResult) -> str:
        """Generate JSON report as string.

        Args:
            scan_result: Scan results

        Returns:
            JSON content
        """
        return json.dumps(scan_result.to_dict(), indent=2, ensure_ascii=False)
