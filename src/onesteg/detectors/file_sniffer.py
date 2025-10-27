"""
File Sniffer Detector
Detects file type using extension, magic bytes, and MIME type.
"""

import mimetypes
from pathlib import Path

from ..plugin_base import Detector, DetectorResult


# Magic byte signatures
MAGIC_SIGNATURES = {
    b'\x89PNG\r\n\x1a\n': {'png', 'image'},
    b'\xff\xd8\xff': {'jpeg', 'jpg', 'image'},
    b'GIF87a': {'gif', 'image'},
    b'GIF89a': {'gif', 'image'},
    b'BM': {'bmp', 'image'},
    b'RIFF': {'riff'},  # Could be WAV, AVI, WEBP
    b'ID3': {'mp3', 'audio'},
    b'\xff\xfb': {'mp3', 'audio'},
    b'\xff\xf3': {'mp3', 'audio'},
    b'\xff\xf2': {'mp3', 'audio'},
    b'fLaC': {'flac', 'audio'},
    b'OggS': {'ogg', 'audio'},
    b'PK\x03\x04': {'zip', 'archive'},
    b'PK\x05\x06': {'zip', 'archive'},
    b'Rar!\x1a\x07': {'rar', 'archive'},
    b'\x1f\x8b': {'gzip', 'archive'},
    b'BZh': {'bzip2', 'archive'},
    b'\x37\x7a\xbc\xaf\x27\x1c': {'7z', 'archive'},
    b'%PDF': {'pdf', 'document'},
    b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1': {'doc', 'xls', 'document'},
    b'MZ': {'exe', 'binary'},
    b'\x7fELF': {'elf', 'binary'},
}


class FileSnifferDetector(Detector):
    """Detects file type using multiple methods."""
    
    @property
    def priority(self) -> int:
        return 100  # Run first
    
    def detect(self, file_path: Path, file_data: bytes) -> DetectorResult:
        """Detect file type using extension, magic bytes, and MIME."""
        
        tags = set()
        metadata = {}
        
        # Check extension
        ext = file_path.suffix.lower().lstrip('.')
        if ext:
            tags.add(ext)
            metadata['extension'] = ext
        
        # Check magic bytes
        magic_tags = self._check_magic_bytes(file_data)
        tags.update(magic_tags)
        
        # Check MIME type
        mime_type, _ = mimetypes.guess_type(str(file_path))
        if mime_type:
            metadata['mime_type'] = mime_type
            
            # Add category tags from MIME
            if mime_type.startswith('image/'):
                tags.add('image')
            elif mime_type.startswith('audio/'):
                tags.add('audio')
            elif mime_type.startswith('video/'):
                tags.add('video')
            elif mime_type.startswith('text/'):
                tags.add('text')
            elif 'zip' in mime_type or 'compressed' in mime_type:
                tags.add('archive')
        
        # Special handling for RIFF files
        if 'riff' in tags:
            riff_type = self._identify_riff(file_data)
            if riff_type:
                tags.add(riff_type)
        
        # Calculate probability based on confidence
        probability = 0.9 if tags else 0.1
        
        metadata['file_size'] = len(file_data)
        
        return DetectorResult(
            probability=probability,
            tags=tags,
            metadata=metadata,
            notes=f"Detected as: {', '.join(sorted(tags)) or 'unknown'}"
        )
    
    def _check_magic_bytes(self, data: bytes) -> set:
        """Check file magic bytes against known signatures."""
        tags = set()
        
        for magic, magic_tags in MAGIC_SIGNATURES.items():
            if data.startswith(magic):
                tags.update(magic_tags)
                break
        
        return tags
    
    def _identify_riff(self, data: bytes) -> str:
        """Identify specific RIFF file type."""
        if len(data) < 12:
            return None
        
        # RIFF files have format identifier at bytes 8-11
        riff_type = data[8:12]
        
        if riff_type == b'WAVE':
            return 'wav'
        elif riff_type == b'AVI ':
            return 'avi'
        elif riff_type == b'WEBP':
            return 'webp'
        
        return None