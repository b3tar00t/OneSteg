"""
XOR Bruteforce Decoder
Attempts to decrypt data using XOR with small keys.
"""

from itertools import product
from typing import Any, Dict, List

from ..plugin_base import Decoder, DecodeResult
from ..utils.binary_utils import xor_bytes


class XorBruteDecoder(Decoder):
    """Bruteforces XOR encryption with small keys."""
    
    @property
    def priority(self) -> int:
        return 40  # Lower priority, computationally expensive

    @property
    def is_expensive(self) -> bool:
        """Mark this decoder as expensive so it only runs in deep mode."""
        return True
    
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """Check if data might be XOR encrypted."""
        # Require minimum length to avoid false positives
        return len(data) >= 8
    
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """
        Try XOR decryption with various keys.
        Focuses on:
        - Single-byte keys (0x00-0xFF)
        - Small ASCII keys (2-4 printable chars)
        - Common CTF keys ('key', 'flag', 'ctf', etc.)
        """
        results = []
        printable_range = range(32, 127)  # ASCII printable characters
        
        # Try single-byte keys
        for key in range(256):
            key_bytes = bytes([key])
            decoded = xor_bytes(data, key_bytes)
            
            # Calculate printable ratio to score result
            try:
                text = decoded.decode('ascii')
                printable_ratio = sum(32 <= ord(c) <= 126 for c in text) / len(text)
                
                if printable_ratio > 0.8:  # Mostly printable ASCII
                    results.append(DecodeResult(
                        data=decoded,
                        as_text=text,
                        confidence=0.6 * printable_ratio,
                        decoder_name='xor_single',
                        notes=f'Single-byte XOR with key 0x{key:02X}'
                    ))
            except UnicodeDecodeError:
                continue
        
        # Try small ASCII keys (2-4 chars)
        for key_len in range(2, 5):
            # Limit combinations to manage computational cost
            if len(results) >= 5:  # Already found good candidates
                break
                
            for key_chars in product(printable_range, repeat=key_len):
                key = bytes(key_chars)
                decoded = xor_bytes(data, key)
                
                try:
                    text = decoded.decode('ascii')
                    printable_ratio = sum(32 <= ord(c) <= 126 for c in text) / len(text)
                    
                    if printable_ratio > 0.8:
                        results.append(DecodeResult(
                            data=decoded,
                            as_text=text,
                            confidence=0.5 * printable_ratio,  # Lower confidence for multi-byte
                            decoder_name='xor_multi',
                            notes=f'Multi-byte XOR with key {key!r}'
                        ))
                        
                        if len(results) >= 10:  # Limit total results
                            break
                except UnicodeDecodeError:
                    continue
        
        # Try common CTF keys
        common_keys = [
            b'key', b'flag', b'ctf', b'pass',
            b'secret', b'hidden', b'admin'
        ]
        
        for key in common_keys:
            decoded = xor_bytes(data, key)
            try:
                text = decoded.decode('ascii')
                printable_ratio = sum(32 <= ord(c) <= 126 for c in text) / len(text)
                
                if printable_ratio > 0.8:
                    results.append(DecodeResult(
                        data=decoded,
                        as_text=text,
                        confidence=0.7 * printable_ratio,  # Higher confidence for common keys
                        decoder_name='xor_common',
                        notes=f'XOR with common key {key!r}'
                    ))
            except UnicodeDecodeError:
                continue
        
        return sorted(results, key=lambda x: x.confidence, reverse=True)