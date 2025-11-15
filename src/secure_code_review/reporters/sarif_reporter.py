"""SARIF format report generator for GitHub integration."""
import json
from typing import Dict, Any, List
from secure_code_review.models import ScanResult, Severity
from secure_code_review.reporters.base_reporter import BaseReporter


class SARIFReporter(BaseReporter):
    """Generate SARIF format reports for CI/CD integration."""

    SEVERITY_LEVELS = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note"
    }

    def generate(self, scan_result: ScanResult, output_file: str) -> None:
        """Generate SARIF report.

        Args:
            scan_result: Scan results
            output_file: Path to output SARIF file
        """
        sarif_content = self.generate_string(scan_result)

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(sarif_content)

    def generate_string(self, scan_result: ScanResult) -> str:
        """Generate SARIF report as string.

        Args:
            scan_result: Scan results

        Returns:
            SARIF JSON content
        """
        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Secure Code Review",
                            "version": scan_result.tool_version,
                            "informationUri": "https://github.com/xclusivecyberdev/Secure-Code-Review-Automation-Tool",
                            "rules": self._generate_rules(scan_result)
                        }
                    },
                    "results": self._generate_results(scan_result),
                    "properties": {
                        "metrics": scan_result.get_statistics()
                    }
                }
            ]
        }

        return json.dumps(sarif, indent=2)

    def _generate_rules(self, scan_result: ScanResult) -> List[Dict[str, Any]]:
        """Generate SARIF rules from vulnerabilities.

        Args:
            scan_result: Scan results

        Returns:
            List of SARIF rules
        """
        rules_dict = {}

        for vuln in scan_result.vulnerabilities:
            if vuln.id not in rules_dict:
                rules_dict[vuln.id] = {
                    "id": vuln.id,
                    "name": vuln.name,
                    "shortDescription": {
                        "text": vuln.name
                    },
                    "fullDescription": {
                        "text": vuln.description
                    },
                    "help": {
                        "text": vuln.remediation
                    },
                    "properties": {
                        "category": vuln.category.value,
                        "severity": vuln.severity.value
                    }
                }

                if vuln.cwe_id:
                    rules_dict[vuln.id]["properties"]["cwe"] = vuln.cwe_id

        return list(rules_dict.values())

    def _generate_results(self, scan_result: ScanResult) -> List[Dict[str, Any]]:
        """Generate SARIF results from vulnerabilities.

        Args:
            scan_result: Scan results

        Returns:
            List of SARIF results
        """
        results = []

        for vuln in scan_result.vulnerabilities:
            result = {
                "ruleId": vuln.id,
                "level": self.SEVERITY_LEVELS[vuln.severity],
                "message": {
                    "text": vuln.message
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": vuln.location.file_path
                            },
                            "region": {
                                "startLine": vuln.location.line_number,
                                "startColumn": vuln.location.column_number or 1
                            }
                        }
                    }
                ],
                "properties": {
                    "confidence": vuln.confidence
                }
            }

            if vuln.code_snippet:
                result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
                    "text": vuln.code_snippet
                }

            results.append(result)

        return results
