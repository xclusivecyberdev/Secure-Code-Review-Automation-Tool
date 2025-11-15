"""Base reporter class."""
from abc import ABC, abstractmethod
from secure_code_review.models import ScanResult


class BaseReporter(ABC):
    """Base class for all reporters."""

    @abstractmethod
    def generate(self, scan_result: ScanResult, output_file: str) -> None:
        """Generate a report from scan results.

        Args:
            scan_result: Scan results to report
            output_file: Path to output file
        """
        pass

    @abstractmethod
    def generate_string(self, scan_result: ScanResult) -> str:
        """Generate a report as a string.

        Args:
            scan_result: Scan results to report

        Returns:
            Report as string
        """
        pass
