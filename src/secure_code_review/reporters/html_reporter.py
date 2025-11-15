"""HTML report generator."""
from jinja2 import Template
from secure_code_review.models import ScanResult, Severity
from secure_code_review.reporters.base_reporter import BaseReporter


class HTMLReporter(BaseReporter):
    """Generate HTML security reports."""

    HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }

        header {
            background: #2c3e50;
            color: white;
            padding: 30px 20px;
            margin-bottom: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }

        .subtitle {
            font-size: 1.1em;
            opacity: 0.9;
        }

        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .summary-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .summary-card h3 {
            color: #7f8c8d;
            font-size: 0.9em;
            text-transform: uppercase;
            margin-bottom: 10px;
        }

        .summary-card .value {
            font-size: 2.5em;
            font-weight: bold;
            color: #2c3e50;
        }

        .severity-badges {
            display: flex;
            gap: 10px;
            margin-top: 10px;
            flex-wrap: wrap;
        }

        .badge {
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
            color: white;
        }

        .badge-critical { background: #dc3545; }
        .badge-high { background: #fd7e14; }
        .badge-medium { background: #ffc107; color: #333; }
        .badge-low { background: #28a745; }
        .badge-info { background: #6c757d; }

        .filters {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .filter-buttons {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }

        .filter-btn {
            padding: 8px 16px;
            border: 2px solid #ddd;
            background: white;
            border-radius: 6px;
            cursor: pointer;
            transition: all 0.3s;
        }

        .filter-btn:hover {
            background: #f8f9fa;
        }

        .filter-btn.active {
            background: #007bff;
            color: white;
            border-color: #007bff;
        }

        .vulnerabilities {
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            overflow: hidden;
        }

        .vulnerability {
            padding: 20px;
            border-bottom: 1px solid #e9ecef;
            transition: background 0.2s;
        }

        .vulnerability:hover {
            background: #f8f9fa;
        }

        .vulnerability:last-child {
            border-bottom: none;
        }

        .vuln-header {
            display: flex;
            justify-content: space-between;
            align-items: start;
            margin-bottom: 15px;
        }

        .vuln-title {
            font-size: 1.2em;
            font-weight: 600;
            color: #2c3e50;
            margin-bottom: 5px;
        }

        .vuln-location {
            color: #7f8c8d;
            font-size: 0.9em;
            font-family: 'Courier New', monospace;
        }

        .vuln-message {
            margin: 15px 0;
            color: #495057;
        }

        .code-snippet {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 6px;
            overflow-x: auto;
            margin: 15px 0;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }

        .remediation {
            background: #e7f3ff;
            border-left: 4px solid #007bff;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }

        .remediation-title {
            font-weight: 600;
            color: #0056b3;
            margin-bottom: 5px;
        }

        .vuln-metadata {
            display: flex;
            gap: 15px;
            margin-top: 15px;
            flex-wrap: wrap;
        }

        .metadata-item {
            font-size: 0.85em;
            color: #6c757d;
        }

        .metadata-label {
            font-weight: 600;
        }

        footer {
            text-align: center;
            margin-top: 40px;
            padding: 20px;
            color: #7f8c8d;
        }

        .no-results {
            text-align: center;
            padding: 60px 20px;
            color: #7f8c8d;
        }

        .no-results svg {
            width: 100px;
            height: 100px;
            margin-bottom: 20px;
            opacity: 0.5;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 Security Scan Report</h1>
            <p class="subtitle">Generated on {{ scan_result.timestamp }}</p>
        </header>

        <div class="summary">
            <div class="summary-card">
                <h3>Total Vulnerabilities</h3>
                <div class="value">{{ scan_result.vulnerabilities|length }}</div>
            </div>
            <div class="summary-card">
                <h3>Files Scanned</h3>
                <div class="value">{{ scan_result.files_scanned }}</div>
            </div>
            <div class="summary-card">
                <h3>Scan Duration</h3>
                <div class="value">{{ "%.2f"|format(scan_result.scan_duration) }}s</div>
            </div>
            <div class="summary-card">
                <h3>Severity Distribution</h3>
                <div class="severity-badges">
                    {% for severity in ['critical', 'high', 'medium', 'low', 'info'] %}
                        {% set count = scan_result.get_vulnerabilities_by_severity(severity_enum[severity])|length %}
                        {% if count > 0 %}
                            <span class="badge badge-{{ severity }}">{{ severity|upper }}: {{ count }}</span>
                        {% endif %}
                    {% endfor %}
                </div>
            </div>
        </div>

        {% if scan_result.vulnerabilities %}
            <div class="filters">
                <h3 style="margin-bottom: 15px;">Filter by Severity</h3>
                <div class="filter-buttons">
                    <button class="filter-btn active" onclick="filterBySeverity('all')">All</button>
                    <button class="filter-btn" onclick="filterBySeverity('critical')">Critical</button>
                    <button class="filter-btn" onclick="filterBySeverity('high')">High</button>
                    <button class="filter-btn" onclick="filterBySeverity('medium')">Medium</button>
                    <button class="filter-btn" onclick="filterBySeverity('low')">Low</button>
                    <button class="filter-btn" onclick="filterBySeverity('info')">Info</button>
                </div>
            </div>

            <div class="vulnerabilities">
                {% for vuln in scan_result.vulnerabilities %}
                    <div class="vulnerability" data-severity="{{ vuln.severity.value }}">
                        <div class="vuln-header">
                            <div>
                                <div class="vuln-title">{{ vuln.name }}</div>
                                <div class="vuln-location">
                                    📁 {{ vuln.location.file_path }}:{{ vuln.location.line_number }}
                                </div>
                            </div>
                            <span class="badge badge-{{ vuln.severity.value }}">{{ vuln.severity.value|upper }}</span>
                        </div>

                        <div class="vuln-message">{{ vuln.message }}</div>

                        {% if vuln.code_snippet %}
                            <div class="code-snippet">{{ vuln.code_snippet }}</div>
                        {% endif %}

                        <div class="remediation">
                            <div class="remediation-title">💡 Remediation</div>
                            <div>{{ vuln.remediation }}</div>
                        </div>

                        <div class="vuln-metadata">
                            <span class="metadata-item">
                                <span class="metadata-label">Category:</span> {{ vuln.category.value }}
                            </span>
                            {% if vuln.cwe_id %}
                                <span class="metadata-item">
                                    <span class="metadata-label">CWE:</span> {{ vuln.cwe_id }}
                                </span>
                            {% endif %}
                            {% if vuln.owasp_category %}
                                <span class="metadata-item">
                                    <span class="metadata-label">OWASP:</span> {{ vuln.owasp_category }}
                                </span>
                            {% endif %}
                            <span class="metadata-item">
                                <span class="metadata-label">Confidence:</span> {{ vuln.confidence }}
                            </span>
                        </div>
                    </div>
                {% endfor %}
            </div>
        {% else %}
            <div class="no-results">
                <svg fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path>
                </svg>
                <h2>No vulnerabilities found!</h2>
                <p>Your code looks secure.</p>
            </div>
        {% endif %}

        <footer>
            <p>Generated by Secure Code Review Tool v{{ tool_version }}</p>
        </footer>
    </div>

    <script>
        function filterBySeverity(severity) {
            const vulnerabilities = document.querySelectorAll('.vulnerability');
            const buttons = document.querySelectorAll('.filter-btn');

            // Update active button
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');

            // Filter vulnerabilities
            vulnerabilities.forEach(vuln => {
                if (severity === 'all' || vuln.dataset.severity === severity) {
                    vuln.style.display = 'block';
                } else {
                    vuln.style.display = 'none';
                }
            });
        }
    </script>
</body>
</html>
    """

    def generate(self, scan_result: ScanResult, output_file: str) -> None:
        """Generate HTML report.

        Args:
            scan_result: Scan results
            output_file: Path to output HTML file
        """
        html_content = self.generate_string(scan_result)

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

    def generate_string(self, scan_result: ScanResult) -> str:
        """Generate HTML report as string.

        Args:
            scan_result: Scan results

        Returns:
            HTML content
        """
        template = Template(self.HTML_TEMPLATE)

        # Create severity enum dict for template
        severity_enum = {
            'critical': Severity.CRITICAL,
            'high': Severity.HIGH,
            'medium': Severity.MEDIUM,
            'low': Severity.LOW,
            'info': Severity.INFO
        }

        html_content = template.render(
            scan_result=scan_result,
            severity_enum=severity_enum,
            tool_version=scan_result.tool_version
        )

        return html_content
