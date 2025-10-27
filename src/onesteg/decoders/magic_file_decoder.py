"""
Magic File Decoder
Identifies embedded file signatures and recursively extracts nested files.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

from ..plugin_base import Decoder, DecodeResult


class MagicFileDecoder(Decoder):
    """Identifies and extracts embedded files."""
    
    # File signatures and their info (signature, description, extension)
    FILE_SIGNATURES: List[Tuple[bytes, str, str]] = [
        # Images
        (b'\x89PNG\r\n\x1a\n', 'PNG image', '.png'),
        (b'\xFF\xD8\xFF', 'JPEG image', '.jpg'),
        (b'GIF87a', 'GIF image', '.gif'),
        (b'GIF89a', 'GIF image', '.gif'),
        (b'BM', 'BMP image', '.bmp'),
        
        # Archives
        (b'PK\x03\x04', 'ZIP archive', '.zip'),
        (b'Rar!\x1a\x07', 'RAR archive', '.rar'),
        (b'\x1F\x8B\x08', 'GZIP archive', '.gz'),
        (b'7z\xBC\xAF\x27\x1C', '7-Zip archive', '.7z'),
        
        # Documents
        (b'%PDF', 'PDF document', '.pdf'),
        (b'{\rtf1', 'RTF document', '.rtf'),
        
        # Audio/Video
        (b'ID3', 'MP3 audio', '.mp3'),
        (b'RIFF', 'WAV audio', '.wav'),
        (b'OggS', 'OGG media', '.ogg'),
        (b'fLaC', 'FLAC audio', '.flac'),
        
        # Executables
        (b'MZ', 'PE executable', '.exe'),
        (b'\x7FELF', 'ELF executable', '.elf'),
        
        # Compressed
        (b'BZh', 'BZIP2 archive', '.bz2'),
        (b'\xFD7zXZ\x00', 'XZ archive', '.xz')
    ]
    
    @property
    def priority(self) -> int:
        return 50  # Medium priority
    
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """Check if data contains known file signatures."""
        return any(sig for sig, _, _ in self.FILE_SIGNATURES if sig in data)
    
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """Extract embedded files based on signatures."""
        results = []
        
        # Find all file signatures
        found_files = self._find_embedded_files(data)
        
        for start_pos, end_pos, sig_info in found_files:
            sig, desc, ext = sig_info
            file_data = data[start_pos:end_pos]
            
            # Skip if file is too small
            if len(file_data) < len(sig) + 8:
                continue
                
            # Create result for the extracted file
            try:
                text = file_data.decode('utf-8', errors='strict')
            except UnicodeDecodeError:
                text = None
                
            results.append(DecodeResult(
                data=file_data,
                as_text=text,
                confidence=0.8,
                decoder_name='magic_file',
                notes=f'Extracted embedded {desc} at offset {start_pos}',
                metadata={
                    'file_type': desc,
                    'extension': ext,
                    'offset': start_pos,
                    'size': len(file_data)
                }
            ))
            
            # Recursively try to extract from the extracted file
            if len(file_data) > 1024:  # Only recurse on reasonably sized files
                recursive_results = self.decode(file_data, {})
                for result in recursive_results:
                    result.confidence *= 0.8  # Reduce confidence for nested files
                    result.notes = f'Nested in {desc}: ' + result.notes
                    results.append(result)
        
        return results
    
    def _find_embedded_files(self, data: bytes) -> List[Tuple[int, int, Tuple[bytes, str, str]]]:
        """
        Find embedded files in data stream.
        Returns list of (start_pos, end_pos, signature_info) tuples.
        """
        found_files = []
        data_len = len(data)
        
        # Search for each known signature
        for sig_info in self.FILE_SIGNATURES:
            sig = sig_info[0]
            pos = 0
            
            while True:
                # Find next occurrence of signature
                pos = data.find(sig, pos)
                if pos == -1:
                    break
                    
                # Try to determine file end
                end_pos = self._find_file_end(data, pos, sig_info)
                if end_pos > pos + len(sig):
                    found_files.append((pos, end_pos, sig_info))
                
                pos += 1
        
        # Sort by position and handle overlaps
        found_files.sort()
        return self._resolve_overlaps(found_files)
    
    def _find_file_end(self, data: bytes, start_pos: int, sig_info: Tuple[bytes, str, str]) -> int:
        """
        Attempt to find the end of a file starting at start_pos.
        Returns the position after the end of the file.
        """
        sig, desc, ext = sig_info
        data_len = len(data)
        
        # Check for format-specific end markers
        if ext == '.png':
            # Look for IEND chunk
            end_marker = b'IEND\xaeB\x60\x82'
            end_pos = data.find(end_marker, start_pos)
            if end_pos != -1:
                return end_pos + len(end_marker)
                
        elif ext == '.jpg':
            # Look for JPEG EOI marker
            end_pos = data.find(b'\xFF\xD9', start_pos)
            if end_pos != -1:
                return end_pos + 2
                
        elif ext == '.gif':
            # Look for GIF trailer
            end_pos = data.find(b'\x00\x3B', start_pos)
            if end_pos != -1:
                return end_pos + 2
                
        elif ext == '.pdf':
            # Look for EOF marker
            end_pos = data.find(b'%%EOF', start_pos)
            if end_pos != -1:
                return end_pos + 5
        
        # For other formats, use heuristic approach
        chunk_size = 8192
        pos = start_pos + len(sig)
        
        while pos < data_len:
            # Check if we've hit another known file signature
            chunk = data[pos:pos + chunk_size]
            for other_sig, _, _ in self.FILE_SIGNATURES:
                if other_sig in chunk:
                    return pos + chunk.find(other_sig)
            
            pos += chunk_size
        
        return data_len
    
    def _resolve_overlaps(self, files: List[Tuple[int, int, Tuple[bytes, str, str]]]) \
            -> List[Tuple[int, int, Tuple[bytes, str, str]]]:
        """
        Resolve overlapping file regions by selecting the most likely boundaries.
        """
        if not files:
            return []
            
        result = []
        current = files[0]
        
        for next_file in files[1:]:
            curr_start, curr_end, curr_info = current
            next_start, next_end, next_info = next_file
            
            # If files overlap
            if next_start < curr_end:
                # Prefer the longer file unless it's very short
                curr_len = curr_end - curr_start
                next_len = next_end - next_start
                
                if next_len > curr_len * 1.5 and next_len > 512:
                    current = next_file
                # Otherwise keep current file
            else:
                result.append(current)
                current = next_file
        
        result.append(current)
        return result