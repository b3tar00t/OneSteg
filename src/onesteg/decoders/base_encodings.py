"""
Base Encoding Decoder
Detects and decodes base64, base32, base85, and hex encodings.
"""

import base64
import binascii
import re
from typing import Any, Dict, List

from ..plugin_base import Decoder, DecodeResult


class BaseEncodingDecoder(Decoder):
    """Decodes various base encodings."""
    
    @property
    def priority(self) -> int:
        return 90  # High priority, common encoding
    
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """Check if data might be base-encoded."""
        # Try to decode as ASCII text first
        try:
            text = data.decode('ascii', errors='strict')
            # Check if it looks like base encoding (mostly alphanumeric)
            alphanumeric_ratio = sum(c.isalnum() or c in '+/=' for c in text) / len(text)
            return alphanumeric_ratio > 0.8
        except (UnicodeDecodeError, ZeroDivisionError):
            return False
    
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """Attempt to decode using various base encoding schemes."""
        results = []
        
        # Try to decode as ASCII first
        try:
            text = data.decode('ascii', errors='strict')
        except UnicodeDecodeError:
            return []
        
        # Base64 detection and decoding
        if re.match(r'^[A-Za-z0-9+/]*={0,2}$', text):
            try:
                decoded = base64.b64decode(text)
                try:
                    as_text = decoded.decode('utf-8')
                except UnicodeDecodeError:
                    as_text = None
                results.append(DecodeResult(
                    data=decoded,
                    as_text=as_text,
                    confidence=0.9,
                    decoder_name='base64',
                    notes='Base64 decoded successfully'
                ))
            except (binascii.Error, ValueError):
                pass
        
        # Base32 detection and decoding
        if re.match(r'^[A-Z2-7]*={0,6}$', text.upper()):
            try:
                decoded = base64.b32decode(text.upper())
                try:
                    as_text = decoded.decode('utf-8')
                except UnicodeDecodeError:
                    as_text = None
                results.append(DecodeResult(
                    data=decoded,
                    as_text=as_text,
                    confidence=0.85,
                    decoder_name='base32',
                    notes='Base32 decoded successfully'
                ))
            except (binascii.Error, ValueError):
                pass
        
        # Base85 detection and decoding (ASCII85)
        if re.match(r'^[!-u]+$', text):
            try:
                decoded = base64.a85decode(text)
                try:
                    as_text = decoded.decode('utf-8')
                except UnicodeDecodeError:
                    as_text = None
                results.append(DecodeResult(
                    data=decoded,
                    as_text=as_text,
                    confidence=0.8,
                    decoder_name='base85',
                    notes='Base85/ASCII85 decoded successfully'
                ))
            except (binascii.Error, ValueError):
                pass
        
        # Base16 (hex) detection and decoding
        if re.match(r'^[A-Fa-f0-9]*$', text):
            try:
                decoded = binascii.unhexlify(text if len(text) % 2 == 0 else '0' + text)
                try:
                    as_text = decoded.decode('utf-8')
                except UnicodeDecodeError:
                    as_text = None
                results.append(DecodeResult(
                    data=decoded,
                    as_text=as_text,
                    confidence=0.75,
                    decoder_name='base16/hex',
                    notes='Hex/Base16 decoded successfully'
                ))
            except (binascii.Error, ValueError):
                pass
                
        return results

    def decode_layer(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """
        Attempt to decode multiple layers of base encoding.
        For example: base64(base32(hex(...)))
        """
        results = []
        max_depth = 5  # Prevent infinite recursion
        visited = set()
        
        def recursive_decode(data: bytes, depth: int, encoding_chain: List[str]) -> None:
            if depth >= max_depth or data in visited:
                return
                
            visited.add(data)
            current_results = self.decode(data, metadata)
            
            for result in current_results:
                if result.data not in visited:
                    chain = encoding_chain + [result.decoder_name]
                    results.append(DecodeResult(
                        data=result.data,
                        confidence=result.confidence * 0.9,  # Decrease confidence with depth
                        decoder_name=' -> '.join(chain),
                        notes=f'Multi-layer decode: {" -> ".join(chain)}'
                    ))
                    recursive_decode(result.data, depth + 1, chain)
        
        recursive_decode(data, 0, [])
        return sorted(results, key=lambda x: x.confidence, reverse=True)