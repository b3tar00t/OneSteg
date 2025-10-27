"""
Compression Decoder
Attempts to decompress data using various compression algorithms.
"""

import bz2
import gzip
import lzma
import zlib
from typing import Any, Dict, List

from ..plugin_base import Decoder, DecodeResult


class CompressionDecoder(Decoder):
    """Detects and decompresses various compression formats."""
    
    @property
    def priority(self) -> int:
        return 70  # High priority, common in CTF challenges
    
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """Check if data looks compressed."""
        # Check for common compression signatures
        if len(data) < 4:
            return False
            
        return (
            # gzip magic
            data.startswith(b'\x1f\x8b\x08') or
            # zlib header
            (data[0] & 0x0F == 0x08) or
            # bzip2 magic
            data.startswith(b'BZh') or
            # xz magic
            data.startswith(b'\xfd7zXZ\x00')
        )
    
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """Attempt various decompression methods."""
        results = []
        
        # Try gzip
        try:
            decoded = gzip.decompress(data)
            try:
                text = decoded.decode('utf-8')
            except UnicodeDecodeError:
                text = None
            results.append(DecodeResult(
                data=decoded,
                as_text=text,
                confidence=0.9,
                decoder_name='gzip',
                notes='Successfully decompressed gzip data'
            ))
        except Exception:
            pass
            
        # Try zlib
        try:
            # Try with and without zlib header
            for wbits in [15, -15]:
                try:
                    decoded = zlib.decompress(data, wbits=wbits)
                    try:
                        text = decoded.decode('utf-8')
                    except UnicodeDecodeError:
                        text = None
                    results.append(DecodeResult(
                        data=decoded,
                        as_text=text,
                        confidence=0.85,
                        decoder_name='zlib',
                        notes=f'Successfully decompressed zlib data (wbits={wbits})'
                    ))
                except Exception:
                    continue
        except Exception:
            pass
            
        # Try bzip2
        try:
            decoded = bz2.decompress(data)
            try:
                text = decoded.decode('utf-8')
            except UnicodeDecodeError:
                text = None
            results.append(DecodeResult(
                data=decoded,
                as_text=text,
                confidence=0.85,
                decoder_name='bzip2',
                notes='Successfully decompressed bzip2 data'
            ))
        except Exception:
            pass
            
        # Try xz/lzma
        try:
            decoded = lzma.decompress(data)
            try:
                text = decoded.decode('utf-8')
            except UnicodeDecodeError:
                text = None
            results.append(DecodeResult(
                data=decoded,
                as_text=text,
                confidence=0.8,
                decoder_name='lzma',
                notes='Successfully decompressed LZMA/XZ data'
            ))
        except Exception:
            pass
            
        return results