"""
PNG Chunk Extractor
Extracts data from PNG ancillary chunks (tEXt, zTXt, iTXt, etc.).
"""

import struct
import zlib
from pathlib import Path
from typing import Any, Dict, List, Set

from ..plugin_base import Extractor, ExtractionResult


class PNGChunkExtractor(Extractor):
    """Extracts hidden data from PNG chunks."""
    
    @property
    def priority(self) -> int:
        return 95  # High priority for PNG files
    
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """Check if file is a PNG."""
        return 'png' in tags
    
    def extract(
        self, file_path: Path, file_data: bytes, metadata: Dict[str, Any]
    ) -> List[ExtractionResult]:
        """Extract data from PNG chunks."""
        
        results = []
        
        # Verify PNG signature
        if not file_data.startswith(b'\x89PNG\r\n\x1a\n'):
            return results
        
        # Parse chunks
        offset = 8  # Skip PNG signature
        
        while offset < len(file_data) - 12:
            try:
                # Read chunk length (4 bytes, big-endian)
                chunk_length = struct.unpack('>I', file_data[offset:offset+4])[0]
                offset += 4
                
                # Read chunk type (4 bytes)
                chunk_type = file_data[offset:offset+4]
                offset += 4
                
                # Read chunk data
                chunk_data = file_data[offset:offset+chunk_length]
                offset += chunk_length
                
                # Read CRC (4 bytes) - skip validation for now
                offset += 4
                
                # Process interesting chunks
                result = self._process_chunk(chunk_type, chunk_data)
                if result:
                    results.append(result)
                
                # Stop at IEND chunk
                if chunk_type == b'IEND':
                    break
                    
            except Exception:
                break
        
        # Check for trailing data after IEND
        if offset < len(file_data):
            trailing = file_data[offset:]
            if len(trailing) > 10:  # Significant trailing data
                results.append(ExtractionResult(
                    payload=trailing,
                    description="Trailing data after PNG IEND chunk",
                    confidence=0.8,
                    metadata={
                        'chunk_type': 'trailing',
                        'size': len(trailing)
                    }
                ))
        
        return results
    
    def _process_chunk(
        self, chunk_type: bytes, chunk_data: bytes
    ) -> ExtractionResult:
        """Process a specific PNG chunk."""
        
        chunk_type_str = chunk_type.decode('ascii', errors='ignore')
        
        # tEXt chunk: uncompressed text
        if chunk_type == b'tEXt':
            return self._process_text_chunk(chunk_data, 'tEXt')
        
        # zTXt chunk: compressed text
        elif chunk_type == b'zTXt':
            return self._process_ztxt_chunk(chunk_data)
        
        # iTXt chunk: international text
        elif chunk_type == b'iTXt':
            return self._process_itxt_chunk(chunk_data)
        
        # Check for unusual/custom chunks
        elif self._is_ancillary_chunk(chunk_type):
            # Ancillary chunks are those where first letter is lowercase
            return ExtractionResult(
                payload=chunk_data,
                description=f"Custom PNG ancillary chunk: {chunk_type_str}",
                confidence=0.7,
                metadata={
                    'chunk_type': chunk_type_str,
                    'size': len(chunk_data)
                }
            )
        
        return None
    
    def _process_text_chunk(
        self, data: bytes, chunk_name: str
    ) -> ExtractionResult:
        """Process tEXt chunk."""
        try:
            # tEXt format: keyword\0text
            null_pos = data.find(b'\x00')
            if null_pos == -1:
                keyword = b''
                text = data
            else:
                keyword = data[:null_pos]
                text = data[null_pos+1:]
            
            return ExtractionResult(
                payload=text,
                description=f"PNG {chunk_name} chunk: {keyword.decode('latin-1', errors='ignore')}",
                confidence=0.9,
                metadata={
                    'chunk_type': chunk_name,
                    'keyword': keyword.decode('latin-1', errors='ignore'),
                    'size': len(text)
                }
            )
        except Exception:
            return None
    
    def _process_ztxt_chunk(self, data: bytes) -> ExtractionResult:
        """Process zTXt chunk (compressed text)."""
        try:
            # zTXt format: keyword\0compression_method(1 byte)compressed_text
            null_pos = data.find(b'\x00')
            if null_pos == -1:
                return None
            
            keyword = data[:null_pos]
            compression_method = data[null_pos+1]
            compressed_text = data[null_pos+2:]
            
            # Decompress (method 0 = zlib)
            if compression_method == 0:
                try:
                    text = zlib.decompress(compressed_text)
                    return ExtractionResult(
                        payload=text,
                        description=f"PNG zTXt chunk (decompressed): {keyword.decode('latin-1', errors='ignore')}",
                        confidence=0.9,
                        metadata={
                            'chunk_type': 'zTXt',
                            'keyword': keyword.decode('latin-1', errors='ignore'),
                            'compressed_size': len(compressed_text),
                            'decompressed_size': len(text)
                        }
                    )
                except zlib.error:
                    # Return compressed data if decompression fails
                    return ExtractionResult(
                        payload=compressed_text,
                        description=f"PNG zTXt chunk (compressed): {keyword.decode('latin-1', errors='ignore')}",
                        confidence=0.7,
                        metadata={
                            'chunk_type': 'zTXt',
                            'keyword': keyword.decode('latin-1', errors='ignore')
                        }
                    )
        except Exception:
            return None
    
    def _process_itxt_chunk(self, data: bytes) -> ExtractionResult:
        """Process iTXt chunk (international text)."""
        try:
            # iTXt format is more complex, simplified extraction
            null_pos = data.find(b'\x00')
            if null_pos == -1:
                return None
            
            keyword = data[:null_pos]
            # Rest contains flags, compression method, language tag, etc.
            # For simplicity, extract everything after keyword
            text_data = data[null_pos+1:]
            
            return ExtractionResult(
                payload=text_data,
                description=f"PNG iTXt chunk: {keyword.decode('utf-8', errors='ignore')}",
                confidence=0.8,
                metadata={
                    'chunk_type': 'iTXt',
                    'keyword': keyword.decode('utf-8', errors='ignore')
                }
            )
        except Exception:
            return None
    
    def _is_ancillary_chunk(self, chunk_type: bytes) -> bool:
        """Check if chunk is ancillary (first byte is lowercase)."""
        if len(chunk_type) != 4:
            return False
        # Ancillary chunks have lowercase first letter
        return 97 <= chunk_type[0] <= 122  # 'a' to 'z'