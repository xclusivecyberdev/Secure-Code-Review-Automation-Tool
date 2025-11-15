"""Main security analyzer."""
import os
import time
from datetime import datetime
from typing import List, Optional, Set
from pathlib import Path

from secure_code_review.models import Vulnerability, ScanResult
from secure_code_review.analyzers import PythonASTAnalyzer
from secure_code_review.analyzers.javascript_analyzer import JavaScriptAnalyzer
from secure_code_review.checkers import PatternChecker, RegexChecker
from secure_code_review import __version__


class SecurityAnalyzer:
    """Main security analyzer for code scanning."""

    def __init__(self, config: Optional[dict] = None):
        """Initialize security analyzer.

        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.pattern_checker = PatternChecker()
        self.regex_checker = RegexChecker()
        self.supported_extensions = {'.py', '.js', '.java', '.go', '.rb', '.php'}

    def analyze_file(self, file_path: str) -> List[Vulnerability]:
        """Analyze a single file for security vulnerabilities.

        Args:
            file_path: Path to the file to analyze

        Returns:
            List of vulnerabilities found
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        vulnerabilities = []

        # Read source code
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
        except UnicodeDecodeError:
            with open(file_path, 'r', encoding='latin-1') as f:
                source_code = f.read()

        # Run pattern-based checks
        vulnerabilities.extend(self.pattern_checker.check(file_path, source_code))

        # Run regex-based checks
        vulnerabilities.extend(self.regex_checker.check_file(file_path, source_code))

        # Run language-specific AST analysis
        if file_path.endswith('.py'):
            try:
                analyzer = PythonASTAnalyzer(file_path)
                vulnerabilities.extend(analyzer.analyze())
            except Exception as e:
                print(f"Error analyzing {file_path}: {e}")

        # Run JavaScript analysis
        elif file_path.endswith(('.js', '.jsx', '.ts', '.tsx')):
            try:
                analyzer = JavaScriptAnalyzer(file_path)
                vulnerabilities.extend(analyzer.analyze())
            except Exception as e:
                print(f"Error analyzing {file_path}: {e}")

        return vulnerabilities

    def analyze_directory(self, directory_path: str,
                         recursive: bool = True,
                         exclude_patterns: Optional[List[str]] = None) -> ScanResult:
        """Analyze a directory for security vulnerabilities.

        Args:
            directory_path: Path to directory to analyze
            recursive: Whether to scan subdirectories
            exclude_patterns: Patterns to exclude (e.g., ['test_', '__pycache__'])

        Returns:
            Scan results
        """
        if not os.path.isdir(directory_path):
            raise NotADirectoryError(f"Not a directory: {directory_path}")

        start_time = time.time()
        all_vulnerabilities = []
        files_scanned = 0

        exclude_patterns = exclude_patterns or [
            '__pycache__', '.git', '.venv', 'venv', 'node_modules',
            '.pytest_cache', '.mypy_cache', 'dist', 'build', '.eggs'
        ]

        # Collect files to scan
        files_to_scan = self._collect_files(directory_path, recursive, exclude_patterns)

        # Scan each file
        for file_path in files_to_scan:
            try:
                vulnerabilities = self.analyze_file(file_path)
                all_vulnerabilities.extend(vulnerabilities)
                files_scanned += 1
            except Exception as e:
                print(f"Error scanning {file_path}: {e}")

        # Create scan result
        scan_duration = time.time() - start_time
        timestamp = datetime.now().isoformat()

        return ScanResult(
            files_scanned=files_scanned,
            vulnerabilities=all_vulnerabilities,
            scan_duration=scan_duration,
            timestamp=timestamp,
            tool_version=__version__
        )

    def _collect_files(self, directory_path: str,
                      recursive: bool,
                      exclude_patterns: List[str]) -> List[str]:
        """Collect files to scan.

        Args:
            directory_path: Directory to scan
            recursive: Whether to scan recursively
            exclude_patterns: Patterns to exclude

        Returns:
            List of file paths
        """
        files = []
        path = Path(directory_path)

        if recursive:
            for pattern in ['**/*.py', '**/*.js', '**/*.java', '**/*.go', '**/*.rb', '**/*.php']:
                for file_path in path.glob(pattern):
                    if self._should_scan_file(str(file_path), exclude_patterns):
                        files.append(str(file_path))
        else:
            for file_path in path.iterdir():
                if file_path.is_file() and self._should_scan_file(str(file_path), exclude_patterns):
                    files.append(str(file_path))

        return files

    def _should_scan_file(self, file_path: str, exclude_patterns: List[str]) -> bool:
        """Check if a file should be scanned.

        Args:
            file_path: File path
            exclude_patterns: Patterns to exclude

        Returns:
            True if file should be scanned
        """
        # Check exclude patterns
        for pattern in exclude_patterns:
            if pattern in file_path:
                return False

        # Check file extension
        return any(file_path.endswith(ext) for ext in self.supported_extensions)

    def add_custom_pattern(self, pattern_dict: dict) -> None:
        """Add a custom security pattern.

        Args:
            pattern_dict: Pattern configuration
        """
        self.pattern_checker.add_pattern(pattern_dict)
