"""Command-line interface for Secure Code Review Tool."""
import click
import sys
import os
from pathlib import Path
from rich.console import Console
from rich.table import Table

from secure_code_review.analyzer import SecurityAnalyzer
from secure_code_review.reporters import (
    HTMLReporter, JSONReporter, TextReporter, SARIFReporter
)
from secure_code_review.integrations import BanditIntegration, SafetyIntegration
from secure_code_review.rules.engine import RuleEngine
from secure_code_review.models import Severity

console = Console()


@click.group()
@click.version_option(version='1.0.0')
def main():
    """Secure Code Review - Static Security Analysis Tool."""
    pass


@main.command()
@click.argument('target', type=click.Path(exists=True))
@click.option('--output', '-o', type=click.Path(), help='Output file path')
@click.option('--format', '-f', type=click.Choice(['html', 'json', 'text', 'sarif']),
              default='text', help='Report format')
@click.option('--severity', '-s', type=click.Choice(['critical', 'high', 'medium', 'low', 'info']),
              help='Minimum severity level to report')
@click.option('--recursive/--no-recursive', '-r', default=True,
              help='Recursively scan directories')
@click.option('--exclude', '-e', multiple=True, help='Patterns to exclude')
@click.option('--rules', type=click.Path(exists=True), help='Custom rules file or directory')
@click.option('--use-bandit/--no-bandit', default=True, help='Use Bandit integration')
@click.option('--use-safety/--no-safety', default=False, help='Use Safety integration')
@click.option('--fail-on', type=click.Choice(['critical', 'high', 'medium', 'low', 'info']),
              help='Exit with error code if vulnerabilities of this severity or higher are found')
def analyze(target, output, format, severity, recursive, exclude, rules,
           use_bandit, use_safety, fail_on):
    """Analyze code for security vulnerabilities.

    TARGET: File or directory to analyze
    """
    console.print("[bold blue]🔒 Secure Code Review - Security Analysis[/bold blue]\n")

    # Initialize analyzer
    analyzer = SecurityAnalyzer()

    # Load custom rules if provided
    if rules:
        console.print(f"[cyan]Loading custom rules from: {rules}[/cyan]")
        rule_engine = RuleEngine(rules_dir=rules if os.path.isdir(rules) else None)
        if os.path.isfile(rules):
            rule_engine.load_rules_from_file(rules)

    # Perform scan
    console.print(f"[cyan]Scanning: {target}[/cyan]")

    try:
        if os.path.isfile(target):
            vulnerabilities = analyzer.analyze_file(target)
            from secure_code_review.models import ScanResult
            from datetime import datetime
            import time

            scan_result = ScanResult(
                files_scanned=1,
                vulnerabilities=vulnerabilities,
                scan_duration=0.0,
                timestamp=datetime.now().isoformat(),
                tool_version='1.0.0'
            )
        else:
            scan_result = analyzer.analyze_directory(
                target,
                recursive=recursive,
                exclude_patterns=list(exclude) if exclude else None
            )

        # Run Bandit integration
        if use_bandit and os.path.isdir(target):
            console.print("[cyan]Running Bandit analysis...[/cyan]")
            bandit = BanditIntegration()
            bandit_vulns = bandit.analyze(target, recursive=recursive)
            scan_result.vulnerabilities.extend(bandit_vulns)
            console.print(f"[green]Bandit found {len(bandit_vulns)} issues[/green]")

        # Run Safety integration
        if use_safety:
            console.print("[cyan]Running Safety dependency check...[/cyan]")
            safety = SafetyIntegration()
            requirements_file = os.path.join(target, 'requirements.txt') if os.path.isdir(target) else None
            if requirements_file and os.path.exists(requirements_file):
                safety_vulns = safety.check_dependencies(requirements_file)
                scan_result.vulnerabilities.extend(safety_vulns)
                console.print(f"[green]Safety found {len(safety_vulns)} vulnerable dependencies[/green]")

        # Filter by severity if specified
        if severity:
            min_severity = Severity[severity.upper()]
            original_count = len(scan_result.vulnerabilities)
            scan_result.vulnerabilities = [
                v for v in scan_result.vulnerabilities
                if v.severity.score >= min_severity.score
            ]
            filtered_count = original_count - len(scan_result.vulnerabilities)
            if filtered_count > 0:
                console.print(f"[yellow]Filtered out {filtered_count} lower severity issues[/yellow]")

        # Display summary
        _display_summary(scan_result)

        # Generate report
        if output:
            _generate_report(scan_result, output, format)
        elif format != 'text':
            # Generate to stdout if no output file specified
            if format == 'json':
                reporter = JSONReporter()
                click.echo(reporter.generate_string(scan_result))
            elif format == 'sarif':
                reporter = SARIFReporter()
                click.echo(reporter.generate_string(scan_result))
        else:
            # Text output to console
            reporter = TextReporter()
            click.echo(reporter.generate_string(scan_result))

        # Check fail-on condition
        if fail_on:
            fail_severity = Severity[fail_on.upper()]
            critical_vulns = [
                v for v in scan_result.vulnerabilities
                if v.severity.score >= fail_severity.score
            ]
            if critical_vulns:
                console.print(f"\n[bold red]❌ Found {len(critical_vulns)} vulnerabilities at {fail_on} severity or higher[/bold red]")
                sys.exit(1)

        if scan_result.vulnerabilities:
            console.print("\n[yellow]⚠️  Vulnerabilities found. Please review and remediate.[/yellow]")
        else:
            console.print("\n[bold green]✅ No vulnerabilities found![/bold green]")

    except Exception as e:
        console.print(f"[bold red]Error: {e}[/bold red]")
        sys.exit(1)


@main.command()
@click.argument('output', type=click.Path())
def export_rules(output):
    """Export default rules to a YAML file."""
    rule_engine = RuleEngine()
    rule_engine.export_rules(output)
    console.print(f"[green]✓ Rules exported to: {output}[/green]")


@main.command()
def list_checkers():
    """List available security checkers."""
    console.print("[bold blue]Available Security Checkers:[/bold blue]\n")

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Checker", style="cyan")
    table.add_column("Language", style="green")
    table.add_column("Description")

    checkers = [
        ("AST Analyzer", "Python", "Deep AST-based vulnerability detection"),
        ("Pattern Matcher", "All", "Regex-based pattern matching for credentials"),
        ("Bandit Integration", "Python", "Industry-standard Python security linter"),
        ("Safety Integration", "Python", "Dependency vulnerability checker"),
        ("Custom Rules", "All", "User-defined security rules"),
    ]

    for checker, lang, desc in checkers:
        table.add_row(checker, lang, desc)

    console.print(table)


@main.command()
def version():
    """Show version information."""
    console.print("[bold]Secure Code Review Tool[/bold]")
    console.print("Version: 1.0.0")
    console.print("Python Security Analysis Tool")


def _display_summary(scan_result):
    """Display scan summary."""
    stats = scan_result.get_statistics()

    console.print("\n[bold]Scan Summary:[/bold]")
    console.print(f"  Files Scanned: {scan_result.files_scanned}")
    console.print(f"  Vulnerabilities: {len(scan_result.vulnerabilities)}")
    console.print(f"  Duration: {scan_result.scan_duration:.2f}s\n")

    # Severity breakdown
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    severity_colors = {
        'critical': 'red',
        'high': 'orange3',
        'medium': 'yellow',
        'low': 'green',
        'info': 'cyan'
    }

    for severity_name in ['critical', 'high', 'medium', 'low', 'info']:
        count = stats['severity_counts'].get(severity_name, 0)
        if count > 0:
            color = severity_colors[severity_name]
            table.add_row(
                f"[{color}]{severity_name.upper()}[/{color}]",
                f"[{color}]{count}[/{color}]"
            )

    if stats['severity_counts']:
        console.print(table)
        console.print()


def _generate_report(scan_result, output_file, format_type):
    """Generate report to file."""
    reporters = {
        'html': HTMLReporter(),
        'json': JSONReporter(),
        'text': TextReporter(),
        'sarif': SARIFReporter()
    }

    reporter = reporters[format_type]
    reporter.generate(scan_result, output_file)
    console.print(f"[green]✓ Report generated: {output_file}[/green]")


if __name__ == '__main__':
    main()
