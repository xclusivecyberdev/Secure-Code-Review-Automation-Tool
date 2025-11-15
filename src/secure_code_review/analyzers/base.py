"""Base analyzer for all language analyzers."""
import os
from abc import ABC, abstractmethod
from typing import List, Optional
from secure_code_review.models import Vulnerability


class BaseAnalyzer(ABC):
    """Base class for all code analyzers."""

    def __init__(self, file_path: str):
        """Initialize analyzer.

        Args:
            file_path: Path to the file to analyze
        """
        self.file_path = file_path
        self.source_code: Optional[str] = None
        self._load_source()

    def _load_source(self) -> None:
        """Load source code from file."""
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")

        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                self.source_code = f.read()
        except UnicodeDecodeError:
            # Try with latin-1 encoding as fallback
            with open(self.file_path, 'r', encoding='latin-1') as f:
                self.source_code = f.read()

    def get_line(self, line_number: int) -> str:
        """Get a specific line from source code.

        Args:
            line_number: Line number (1-indexed)

        Returns:
            The line content
        """
        if not self.source_code:
            return ""

        lines = self.source_code.split('\n')
        if 0 < line_number <= len(lines):
            return lines[line_number - 1]
        return ""

    def get_lines(self, start: int, end: int) -> str:
        """Get multiple lines from source code.

        Args:
            start: Start line number (1-indexed)
            end: End line number (1-indexed)

        Returns:
            The lines content
        """
        if not self.source_code:
            return ""

        lines = self.source_code.split('\n')
        start = max(1, start) - 1
        end = min(len(lines), end)
        return '\n'.join(lines[start:end])

    @abstractmethod
    def analyze(self) -> List[Vulnerability]:
        """Analyze the source code for vulnerabilities.

        Returns:
            List of discovered vulnerabilities
        """
        pass

    @staticmethod
    @abstractmethod
    def can_analyze(file_path: str) -> bool:
        """Check if this analyzer can analyze the given file.

        Args:
            file_path: Path to the file

        Returns:
            True if this analyzer can handle the file
        """
        pass
