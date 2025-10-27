"""
JSON Report Generator
Creates detailed JSON reports of stego analysis results.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List

from ..plugin_base import AnalysisResult

class JsonReportGenerator:
    """Generates JSON format analysis reports."""
    
    def generate_report(self, file_path: Path, results: List[AnalysisResult], output_path: Path) -> None:
        """
        Generate a JSON report from analysis results.
        
        Args:
            file_path: Path to analyzed file
            results: List of analysis results
            output_path: Where to save the JSON report
        """
        report = {
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "file_name": file_path.name,
                "file_size": file_path.stat().st_size,
                "total_results": len(results)
            },
            "results": []
        }
        
        # Convert results to JSON-serializable format
        for result in results:
            result_dict = {
                "confidence": result.confidence,
                "modules_used": result.modules_used,
                "notes": result.notes,
                "flags_found": result.flags_found
            }
            
            # Handle text output if present
            if result.text:
                result_dict["text"] = result.text
            
            # Include relevant metadata
            if result.metadata:
                result_dict["metadata"] = {
                    k: str(v) if not isinstance(v, (str, int, float, bool, list, dict)) else v
                    for k, v in result.metadata.items()
                }
            
            report["results"].append(result_dict)
        
        # Write report to file
        with output_path.open('w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)