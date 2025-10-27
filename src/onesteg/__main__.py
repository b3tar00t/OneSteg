"""
OneSteg Command Line Interface
Entry point for the OneSteg steganography analysis tool.
"""

import argparse
import json
import mimetypes
import re
import sys
from pathlib import Path
from typing import Optional, Tuple, List
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.panel import Panel

from .core import Pipeline
from .flag_finder import FlagFinder
from .plugin_base import Plugin

console = Console()


def _display_result(index: int, result, verbose: bool):
    """Display a single analysis result."""
    
    # Build header
    confidence_color = "green" if result.confidence > 0.7 else "yellow" if result.confidence > 0.4 else "red"
    header = f"[bold]Result #{index}[/bold] | Confidence: [{confidence_color}]{result.confidence:.2f}[/{confidence_color}]"
    
    # Build content
    content_parts = []
    
    # Modules used
    if result.modules_used:
        modules = " → ".join(result.modules_used)
        content_parts.append(f"[dim]Pipeline:[/dim] {modules}")
    
    # Notes
    if result.notes:
        content_parts.append(f"[dim]Method:[/dim] {result.notes}")
    
    # Flags found
    if result.flags_found:
        flags_str = ", ".join(f"[bold green]{flag}[/bold green]" for flag in result.flags_found)
        content_parts.append(f"🚩 Flags: {flags_str}")

    # Add size/text preview when verbose
    if verbose:
        try:
            size = len(result.data) if getattr(result, 'data', None) is not None else 0
            content_parts.append(f"[dim]Size:[/dim] {size} bytes")
        except Exception:
            pass

    # Compose and print
    body = "\n".join(content_parts) if content_parts else (getattr(result, 'text', '') or '')
    try:
        console.print(Panel(body, title=header))
    except Exception:
        # Fallback to a simple print if Panel rendering fails
        console.print(header)
        console.print(body)


def run_autonomous_mode(file_path: str, flag_format: str, output: Optional[str] = None, verbose: bool = False, deep: bool = False) -> Tuple[int, Optional[Path], List[dict]]:
    """Run autonomous analysis for a single file and flag regex.

    Args:
        file_path: Path to the suspect file.
        flag_format: Regular expression for flag detection.
        output: Optional output format name (json/html/text) to save a report.
        verbose: If True, print debug/info messages.

    Returns:
        Tuple containing (exit_code, report_path_or_None, flags_list).

    Exit codes:
        0 = success (flags found)
        1 = user error (missing/invalid args, file not found, bad regex)
        2 = internal pipeline error
    """
    path = Path(file_path)

    # Validate file existence
    if not path.exists():
        # Always show file-not-found errors regardless of verbose mode
        console.print(f"[bold red]Error:[/bold red] File not found: {file_path}")
        return 1, None, []

    # Validate regex
    try:
        re.compile(flag_format)
    except re.error as e:
        # Always show invalid-regex errors regardless of verbose mode
        console.print(f"[bold red]Error:[/bold red] Invalid flag regex: {e}")
        return 1, None, []

    # Read file
    try:
        data = path.read_bytes()
    except Exception as e:
        console.print(f"[bold red]Error reading file:[/bold red] {e}")
        return 2, None, []

    # Initialize pipeline and run detection/extraction/decoding inside try/except
    try:
        pipeline = Pipeline(run_all=False, deep_mode=deep, threads=4)

        # Inform user if there are expensive decoders that will be skipped
        try:
            expensive_present = any(getattr(d, 'is_expensive', False) for d in Plugin.decoders)
            if expensive_present and not deep and verbose:
                console.print("[yellow]Note:[/yellow] Expensive decoders detected and will be skipped. Use --deep to enable them.")
        except Exception:
            pass

        # Use the pipeline's analyze() which will run detectors, extractors, decoders,
        # and will search for flags using the provided flag_format.
        results = pipeline.analyze(path, flag_format=flag_format)

        if verbose:
            console.print(f"🧩 Pipeline produced {len(results)} analysis result(s)")
            # Show detailed results when verbose
            for idx, res in enumerate(results, start=1):
                _display_result(idx, res, verbose=True)

        # Collect flags from results
        flags_list = []
        for res in results:
            for f in getattr(res, 'flags_found', []) or []:
                flags_list.append({
                    'flag': f,
                    'confidence': res.confidence,
                    'extractor': None,
                    'decoder': None,
                    'context': None,
                })

    except Exception as e:
        console.print(f"[bold red]Internal error during analysis:[/bold red] {e}")
        return 2, None, []

    # Present results
    if flags_list:
        if verbose:
            console.print("🏁 [bold green]Flags found:[/bold green]")
        for f in flags_list:
            console.print(f" - {f['flag']}  (confidence={f['confidence']:.2f})  [via {f['extractor']} -> {f['decoder']}]")
        summary_code = 0
    else:
        if verbose:
            console.print("❌ [bold yellow]No flag detected[/bold yellow]")
        summary_code = 1

    # Optionally save report
    report_path = None
    if output:
        out = output.lower()
        report = {
            'file': str(path),
            'flags': flags_list,
            'extractions': [
                {
                    'extractor': (res.modules_used[0] if res.modules_used else None),
                    'description': res.notes,
                    'size': len(res.data) if res.data else 0,
                } for res in results
            ]
        }

        report_path = Path(f"reports/{path.stem}_onesteg.{out}")
        report_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            if out == 'json':
                report_path.write_text(json.dumps(report, indent=2))
            elif out == 'text':
                lines = [f"File: {report['file']}", f"Flags: {len(report['flags'])}"]
                for f in report['flags']:
                    lines.append(f"{f['flag']} (conf={f['confidence']:.2f})")
                report_path.write_text('\n'.join(lines))
            elif out == 'html':
                html = '<html><body>'
                html += f"<h1>OneSteg report for {path.name}</h1>"
                for f in report['flags']:
                    html += f"<p><b>{f['flag']}</b> (conf={f['confidence']:.2f})</p>"
                html += '</body></html>'
                report_path.write_text(html)
            else:
                if verbose:
                    console.print(f"[yellow]Warning:[/yellow] Unknown output format '{output}', skipping save.")
                report_path = None
        except Exception as e:
            console.print(f"[red]Failed to save report:[/red] {e}")
            report_path = None

        if report_path and verbose:
            console.print(f"💾 Report saved as {report_path}")

    return summary_code, report_path, flags_list


def main(argv: Optional[list] = None) -> int:
    """Parse CLI args and invoke autonomous mode.

    This function enforces that both --file and --flag-format are provided.
    If required args are missing, it prints a helpful usage message and exits with code 1.
    """

    class ExitCodeArgumentParser(argparse.ArgumentParser):
        def error(self, message: str) -> None:
            # Print usage and exit with code 1 for missing/invalid args (user error)
            self.print_usage(sys.stderr)
            self.exit(1, f"{self.prog}: error: {message}\n")

    epilog = (
        "Example:\n"
        "  onesteg --flag-format \"CTF\\{[A-Za-z0-9_]+\\}\" --file ./samples/image.png --verbose\n"
    )

    parser = ExitCodeArgumentParser(prog='onesteg', description='OneSteg Autonomous Mode', epilog=epilog)
    parser.add_argument('--file', '-f', required=True, help='Path to suspect file')
    parser.add_argument('--flag-format', '-p', required=True, help='Regex for flag format')
    parser.add_argument('--output', '-o', choices=['json', 'html', 'text'], help='Save report as')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--deep', '-d', action='store_true', help='Enable expensive decoders (slow)')

    args = parser.parse_args(argv)

    code, report, flags = run_autonomous_mode(args.file, args.flag_format, output=args.output, verbose=args.verbose, deep=args.deep)
    sys.exit(code)


if __name__ == '__main__':
    main()