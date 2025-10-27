"""
HTML Report Generator
Creates styled HTML reports of stego analysis results.
"""

import html
from datetime import datetime
from pathlib import Path
from typing import List

from ..plugin_base import AnalysisResult

class HtmlReportGenerator:
    """Generates HTML format analysis reports."""
    
    def _get_css(self) -> str:
        """Return CSS styles for the report."""
        return """
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
            background: #f5f5f5;
        }
        .container {
            background: white;
            padding: 2rem;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .header {
            border-bottom: 2px solid #eee;
            margin-bottom: 2rem;
            padding-bottom: 1rem;
        }
        .result {
            background: #f8f9fa;
            border-left: 4px solid #007bff;
            margin: 1rem 0;
            padding: 1rem;
            border-radius: 4px;
        }
        .confidence {
            color: #0056b3;
            font-weight: bold;
        }
        .flag {
            background: #28a745;
            color: white;
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            display: inline-block;
            margin: 0.25rem;
        }
        .metadata {
            font-family: monospace;
            background: #eee;
            padding: 1rem;
            border-radius: 4px;
            margin-top: 0.5rem;
        }
        """

    def generate_report(self, file_path: Path, results: List[AnalysisResult], output_path: Path) -> None:
        """
        Generate an HTML report from analysis results.
        
        Args:
            file_path: Path to analyzed file
            results: List of analysis results
            output_path: Where to save the HTML report
        """
        # Start HTML document
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>OneSteg Analysis Report - {html.escape(file_path.name)}</title>
            <style>{self._get_css()}</style>
        </head>
        <body>
        <div class="container">
            <div class="header">
                <h1>OneSteg Analysis Report</h1>
                <p>File: {html.escape(file_path.name)}</p>
                <p>Size: {file_path.stat().st_size:,} bytes</p>
                <p>Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="results">
        """
        
        # Add each result
        for i, result in enumerate(results, 1):
            html_content += f"""
            <div class="result">
                <h3>Result #{i} - <span class="confidence">{result.confidence:.2%} confidence</span></h3>
                <p><strong>Method:</strong> {' → '.join(html.escape(m) for m in result.modules_used)}</p>
                <p><strong>Notes:</strong> {html.escape(result.notes)}</p>
            """
            
            # Add flags if found
            if result.flags_found:
                html_content += "<p><strong>Flags Found:</strong></p><div>"
                for flag in result.flags_found:
                    html_content += f'<span class="flag">{html.escape(flag)}</span>'
                html_content += "</div>"
            
            # Add decoded text if available
            if result.text:
                html_content += f"""
                <p><strong>Decoded Text:</strong></p>
                <pre class="metadata">{html.escape(result.text)}</pre>
                """
            
            # Add metadata if present
            if result.metadata:
                html_content += """
                <p><strong>Additional Metadata:</strong></p>
                <pre class="metadata">"""
                for key, value in result.metadata.items():
                    html_content += f"{html.escape(str(key))}: {html.escape(str(value))}\n"
                html_content += "</pre>"
            
            html_content += "</div>"
        
        # Close HTML document
        html_content += """
            </div>
        </div>
        </body>
        </html>
        """
        
        # Write report to file
        output_path.write_text(html_content, encoding='utf-8')