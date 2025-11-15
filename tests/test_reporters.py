"""Tests for report generators."""
import pytest
import json
import tempfile
import os
from datetime import datetime
from secure_code_review.models import (
    ScanResult, Vulnerability, Severity, VulnerabilityCategory, CodeLocation
)
from secure_code_review.reporters import (
    HTMLReporter, JSONReporter, TextReporter, SARIFReporter
)


class TestReporters:
    """Test report generators."""

    @pytest.fixture
    def sample_scan_result(self):
        """Create a sample scan result."""
        vuln = Vulnerability(
            id='test-vuln-1',
            name='Test Vulnerability',
            description='A test vulnerability',
            severity=Severity.HIGH,
            category=VulnerabilityCategory.SQL_INJECTION,
            location=CodeLocation(
                file_path='test.py',
                line_number=10,
                column_number=5
            ),
            code_snippet='query = "SELECT * FROM users WHERE id = " + user_id',
            message='SQL injection detected',
            remediation='Use parameterized queries',
            cwe_id='CWE-89'
        )

        return ScanResult(
            files_scanned=5,
            vulnerabilities=[vuln],
            scan_duration=1.5,
            timestamp=datetime.now().isoformat(),
            tool_version='1.0.0'
        )

    def test_json_reporter(self, sample_scan_result):
        """Test JSON report generation."""
        reporter = JSONReporter()
        json_str = reporter.generate_string(sample_scan_result)

        # Should be valid JSON
        data = json.loads(json_str)

        assert data['files_scanned'] == 5
        assert len(data['vulnerabilities']) == 1
        assert data['vulnerabilities'][0]['name'] == 'Test Vulnerability'

    def test_html_reporter(self, sample_scan_result):
        """Test HTML report generation."""
        reporter = HTMLReporter()
        html_str = reporter.generate_string(sample_scan_result)

        # Should contain HTML elements
        assert '<html' in html_str
        assert 'Test Vulnerability' in html_str
        assert 'SQL injection detected' in html_str

    def test_text_reporter(self, sample_scan_result):
        """Test text report generation."""
        reporter = TextReporter()
        text_str = reporter.generate_string(sample_scan_result)

        assert 'Security Scan Report' in text_str
        assert 'Test Vulnerability' in text_str
        assert 'Files Scanned: 5' in text_str

    def test_sarif_reporter(self, sample_scan_result):
        """Test SARIF report generation."""
        reporter = SARIFReporter()
        sarif_str = reporter.generate_string(sample_scan_result)

        # Should be valid JSON
        data = json.loads(sarif_str)

        assert data['version'] == '2.1.0'
        assert 'runs' in data
        assert len(data['runs'][0]['results']) == 1

    def test_report_file_generation(self, sample_scan_result):
        """Test generating reports to files."""
        reporters = {
            'html': HTMLReporter(),
            'json': JSONReporter(),
            'txt': TextReporter(),
            'sarif': SARIFReporter()
        }

        for ext, reporter in reporters.items():
            fd, path = tempfile.mkstemp(suffix=f'.{ext}')
            os.close(fd)

            try:
                reporter.generate(sample_scan_result, path)
                assert os.path.exists(path)
                assert os.path.getsize(path) > 0
            finally:
                os.unlink(path)
