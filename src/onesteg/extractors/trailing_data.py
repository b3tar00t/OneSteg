"""
Trailing Data Extractor
Detects and extracts data appended to end of files.
"""

from pathlib import Path
from typing import Any, Dict, List, Set

from ..plugin_base import ExtractionResult, Extractor
from ..utils.binary_utils import calculate_entropy, sliding_chunks


class TrailingDataExtractor(Extractor):
    """Extracts data appended to files after their normal end."""

    def supported_tags(self) -> Set[str]:
        """Return set of supported format tags."""
        return {'*'}  # Supports all file types
        
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """Check if this extractor can handle the file."""
        # We can check any file format that has well-defined end markers
        supported_formats = {'png', 'jpg', 'gif', 'pdf', 'zip'}
        return bool(tags & supported_formats)

    def extract(self, file_path: Path, file_data: bytes, metadata: Dict[str, Any]) -> List[ExtractionResult]:
        """
        Extract trailing data from files.
        
        Args:
            file_path: Path to the file
            file_data: Raw file contents
            metadata: File metadata from detectors
            
        Returns:
            List of extraction results
        """
        results = []
        file_type = metadata.get('file_type', '')
        
        try:
            # Get expected file end based on format
            if file_type == 'png':
                end_marker = b'IEND\xaeB\x60\x82'
                end_pos = file_data.rfind(end_marker)
                if end_pos != -1:
                    end_pos += len(end_marker)
            
            elif file_type == 'jpg':
                end_marker = b'\xFF\xD9'
                end_pos = file_data.rfind(end_marker)
                if end_pos != -1:
                    end_pos += len(end_marker)
            
            elif file_type == 'gif':
                end_marker = b'\x00\x3B'
                end_pos = file_data.rfind(end_marker)
                if end_pos != -1:
                    end_pos += len(end_marker)
            
            elif file_type == 'pdf':
                end_marker = b'%%EOF'
                end_pos = file_data.rfind(end_marker)
                if end_pos != -1:
                    end_pos += len(end_marker)
            
            else:
                # For unknown formats, try entropy-based detection
                end_pos = self._detect_entropy_boundary(file_data)
            
            # Check if we found an end marker and there's data after it
            if end_pos != -1 and end_pos < len(file_data):
                trailing_data = file_data[end_pos:]
                
                # Only report if trailing data looks interesting
                if len(trailing_data) >= 8:  # Minimum meaningful size
                    entropy = calculate_entropy(trailing_data)
                    confidence = 0.7  # Base confidence
                    
                    # Adjust confidence based on indicators
                    if entropy > 7.0:  # High entropy suggests encryption/compression
                        confidence = 0.8
                    elif entropy < 3.0:  # Very low entropy might be padding
                        confidence = 0.4
                    
                    # Look for known file signatures in trailing data
                    description = "Trailing data"
                    for sig, name in self.FILE_SIGNATURES.items():
                        if trailing_data.startswith(sig):
                            description = f"Trailing data (possible {name} file)"
                            confidence = 0.9
                            break
                    
                    results.append(ExtractionResult(
                        payload=trailing_data,
                        description=description,
                        confidence=confidence,
                        metadata={
                            'technique': 'trailing_data',
                            'original_file_type': file_type,
                            'offset': end_pos,
                            'size': len(trailing_data),
                            'entropy': entropy
                        },
                        extractor_name=self.__class__.__name__
                    ))
                    
        except Exception as e:
            pass  # Skip if extraction fails
            
        return results

    def _detect_entropy_boundary(self, data: bytes, window_size: int = 256) -> int:
        """
        Detect file boundary using entropy analysis.
        Returns -1 if no clear boundary found.
        """
        if len(data) < window_size * 2:
            return -1
            
        # Calculate entropy in sliding windows
        entropies = []
        for offset, chunk in sliding_chunks(data, window_size, overlap=window_size//2):
            entropies.append((offset, calculate_entropy(chunk)))
            
        # Look for significant entropy changes
        for i in range(1, len(entropies)):
            prev_entropy = entropies[i-1][1]
            curr_entropy = entropies[i][1]
            
            # If entropy changes significantly, might be a boundary
            if abs(prev_entropy - curr_entropy) > 2.0:
                return entropies[i][0]
                
        return -1
    
    # Common file signatures for embedded files
    FILE_SIGNATURES = {
        b'PK\x03\x04': 'ZIP/Office',
        b'\x89PNG': 'PNG',
        b'\xFF\xD8\xFF': 'JPEG',
        b'GIF8': 'GIF',
        b'%PDF': 'PDF',
        b'\x1F\x8B\x08': 'GZIP',
        b'BZh': 'BZIP2',
        b'7z\xBC\xAF': '7ZIP',
        b'\x52\x61\x72\x21': 'RAR'
    }