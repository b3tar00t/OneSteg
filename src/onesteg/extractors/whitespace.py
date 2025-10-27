"""
Whitespace Steganography Extractor
Extracts hidden data encoded in text file whitespace.
"""

import re
from pathlib import Path
from typing import Any, Dict, List, Set

from ..plugin_base import ExtractionResult, Extractor
from ..utils.binary_utils import bits_to_bytes


class WhitespaceExtractor(Extractor):
    """Extracts data hidden in text file whitespace."""

    def supported_tags(self) -> Set[str]:
        """Return set of supported format tags."""
        return {'text', 'ascii', 'unicode'}
        
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """Check if this extractor can handle the file."""
        # Check if it's a text file based on tags
        supported_tags = {'text', 'ascii', 'unicode', 'markdown', 'source'}
        has_text_tags = bool(tags & supported_tags)
        
        # Also check file type from metadata as backup
        file_type = metadata.get('file_type', '').lower()
        is_text_file = 'text' in file_type
        
        return has_text_tags or is_text_file

    def extract(self, file_path: Path, file_data: bytes, metadata: Dict[str, Any]) -> List[ExtractionResult]:
        """
        Extract data hidden in whitespace.
        
        Args:
            file_path: Path to text file
            file_data: Raw file contents
            metadata: File metadata from detectors
            
        Returns:
            List of extraction results
        """
        results = []
        
        try:
            # Try different text encodings
            for encoding in ['utf-8', 'ascii', 'utf-16']:
                try:
                    text = file_data.decode(encoding)
                    
                    # Snow whitespace method (spaces and tabs at line ends)
                    snow_results = self._extract_snow(text)
                    if snow_results:
                        results.append(ExtractionResult(
                            payload=snow_results,
                            description="Snow whitespace encoding (spaces/tabs at line ends)",
                            confidence=0.7,
                            metadata={
                                'technique': 'snow',
                                'encoding': encoding
                            },
                            extractor_name=self.__class__.__name__
                        ))
                    
                    # Zero-width characters method
                    zw_results = self._extract_zero_width(text)
                    if zw_results:
                        results.append(ExtractionResult(
                            payload=zw_results,
                            description="Zero-width character encoding",
                            confidence=0.8,
                            metadata={
                                'technique': 'zero_width',
                                'encoding': encoding
                            },
                            extractor_name=self.__class__.__name__
                        ))
                    
                    # Indentation method (spaces/tabs at line starts)
                    indent_results = self._extract_indentation(text)
                    if indent_results:
                        results.append(ExtractionResult(
                            payload=indent_results,
                            description="Indentation-based encoding",
                            confidence=0.6,
                            metadata={
                                'technique': 'indentation',
                                'encoding': encoding
                            },
                            extractor_name=self.__class__.__name__
                        ))
                        
                except UnicodeDecodeError:
                    continue
                    
        except Exception as e:
            pass  # Skip if text processing fails
            
        return results

    def _extract_snow(self, text: str) -> bytes:
        """Extract data from whitespace at end of lines (SNOW method)."""
        bits = []
        
        for line in text.split('\n'):
            # Get trailing whitespace
            trailing = line[len(line.rstrip()):]
            
            # Convert spaces/tabs to bits
            for char in trailing:
                if char == ' ':
                    bits.append(0)
                elif char == '\t':
                    bits.append(1)
                    
        return bits_to_bytes(bits)

    def _extract_zero_width(self, text: str) -> bytes:
        """Extract data from zero-width characters."""
        bits = []
        
        # Zero-width characters commonly used in stego
        zero_width_chars = {
            '\u200b': 0,  # Zero-width space
            '\u200c': 1,  # Zero-width non-joiner
            '\u200d': 1,  # Zero-width joiner
            '\ufeff': 0   # Zero-width no-break space
        }
        
        for char in text:
            if char in zero_width_chars:
                bits.append(zero_width_chars[char])
                
        return bits_to_bytes(bits)

    def _extract_indentation(self, text: str) -> bytes:
        """Extract data from line indentation."""
        bits = []
        
        for line in text.split('\n'):
            # Get leading whitespace
            leading = len(line) - len(line.lstrip())
            if leading > 0:
                # Check first character
                if line[0] == ' ':
                    bits.append(0)
                elif line[0] == '\t':
                    bits.append(1)
                    
        return bits_to_bytes(bits)