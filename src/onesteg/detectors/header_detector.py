"""
Header/Magic Bytes Detector
Detects file types by analyzing file headers and magic bytes patterns.
"""

from pathlib import Path
from typing import Dict, Set, Tuple

from ..plugin_base import Detector, DetectorResult

# Magic bytes patterns for various file formats
# Format: (offset, bytes pattern, description)
MAGIC_PATTERNS: Dict[str, Tuple[int, bytes, str]] = {
    # Images
    'png': (0, b'\x89PNG\r\n\x1a\n', 'PNG image'),
    'jpg': (0, b'\xFF\xD8\xFF', 'JPEG image'),
    'gif87a': (0, b'GIF87a', 'GIF image (87a)'),
    'gif89a': (0, b'GIF89a', 'GIF image (89a)'),
    'bmp': (0, b'BM', 'BMP image'),
    'webp': (8, b'WEBP', 'WebP image'),
    
    # Audio
    'wav': (0, b'RIFF', 'WAV audio'),
    'mp3': (0, b'\xFF\xFB', 'MP3 audio'),
    'flac': (0, b'fLaC', 'FLAC audio'),
    'ogg': (0, b'OggS', 'OGG container'),
    
    # Archives
    'zip': (0, b'PK\x03\x04', 'ZIP archive'),
    'rar': (0, b'Rar!\x1A\x07', 'RAR archive'),
    'gzip': (0, b'\x1F\x8B\x08', 'GZIP archive'),
    '7z': (0, b'7z\xBC\xAF\x27\x1C', '7-Zip archive'),
    'tar': (257, b'ustar', 'TAR archive'),
    
    # Documents
    'pdf': (0, b'%PDF', 'PDF document'),
    'docx': (0, b'PK\x03\x04', 'DOCX document'),
    'xlsx': (0, b'PK\x03\x04', 'XLSX spreadsheet'),
    
    # Executables
    'elf': (0, b'\x7FELF', 'ELF executable'),
    'pe': (0, b'MZ', 'PE executable'),
    
    # Other
    'pcap': (0, b'\xD4\xC3\xB2\xA1', 'PCAP capture file'),
    'sqlite': (0, b'SQLite format 3\x00', 'SQLite database')
}

# File type to tags mapping
TYPE_TAGS: Dict[str, Set[str]] = {
    'png': {'image', 'png', 'lossless'},
    'jpg': {'image', 'jpg', 'lossy'},
    'gif87a': {'image', 'gif', 'animated'},
    'gif89a': {'image', 'gif', 'animated'},
    'bmp': {'image', 'bmp', 'lossless'},
    'webp': {'image', 'webp'},
    
    'wav': {'audio', 'wav', 'lossless'},
    'mp3': {'audio', 'mp3', 'lossy'},
    'flac': {'audio', 'flac', 'lossless'},
    'ogg': {'audio', 'ogg', 'container'},
    
    'zip': {'archive', 'zip', 'compressed'},
    'rar': {'archive', 'rar', 'compressed'},
    'gzip': {'archive', 'gzip', 'compressed'},
    '7z': {'archive', '7z', 'compressed'},
    'tar': {'archive', 'tar'},
    
    'pdf': {'document', 'pdf'},
    'docx': {'document', 'docx', 'office'},
    'xlsx': {'document', 'xlsx', 'office'},
    
    'elf': {'executable', 'elf', 'linux'},
    'pe': {'executable', 'pe', 'windows'},
    
    'pcap': {'network', 'pcap'},
    'sqlite': {'database', 'sqlite'}
}


class HeaderDetector(Detector):
    """Detects file types by analyzing magic bytes in headers."""
    
    @property
    def priority(self) -> int:
        return 80  # High priority, run early to identify file type
    
    def detect(self, file_path: Path, file_data: bytes) -> DetectorResult:
        """
        Analyze file header for known magic byte patterns.
        
        Args:
            file_path: Path to the file
            file_data: Raw file contents
            
        Returns:
            DetectorResult with file type probability and tags
        """
        matches = []
        
        # Check each magic pattern
        for file_type, (offset, pattern, description) in MAGIC_PATTERNS.items():
            if len(file_data) >= offset + len(pattern):
                if file_data[offset:offset + len(pattern)] == pattern:
                    matches.append((file_type, description))
        
        if not matches:
            return DetectorResult(
                probability=0.0,
                tags=set(),
                notes="No known magic bytes pattern detected"
            )
        
        # Get the first match (in case of multiple matches like ZIP/DOCX)
        detected_type, description = matches[0]
        
        # Special case for Office files (they use ZIP format)
        if detected_type == 'zip':
            # Check file extension for Office documents
            suffix = file_path.suffix.lower()
            if suffix in {'.docx', '.xlsx', '.pptx'}:
                detected_type = suffix[1:]  # Remove the dot
        
        return DetectorResult(
            probability=1.0,  # Magic bytes are definitive
            tags=TYPE_TAGS.get(detected_type, set()),
            metadata={
                'file_type': detected_type,
                'description': description,
                'magic_match': True
            },
            notes=f"Detected {description} via magic bytes"
        )