"""
ROT Decoder
Attempts various rotation/shift-based decodings (ROT13, ROT47, etc.).
"""

from string import ascii_lowercase, ascii_uppercase, printable
from typing import Any, Dict, List

from ..plugin_base import Decoder, DecodeResult


class RotDecoder(Decoder):
    """Decodes various rotation/shift ciphers."""
    
    @property
    def priority(self) -> int:
        return 60  # Medium priority, quick to try
    
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """Check if data might be ROT encoded."""
        try:
            # Check if data is ASCII text
            text = data.decode('ascii')
            # Should have reasonable amount of letters
            letter_ratio = sum(c.isalpha() for c in text) / len(text)
            return letter_ratio > 0.3
        except UnicodeDecodeError:
            return False
    
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """Try various rotation amounts and character sets."""
        results = []
        
        try:
            text = data.decode('ascii')
            
            # ROT13 (letters only)
            rot13_text = self._rot13(text)
            rot13_bytes = rot13_text.encode('ascii')
            results.append(DecodeResult(
                data=rot13_bytes,
                as_text=rot13_text,
                confidence=0.7,
                decoder_name='rot13',
                notes='ROT13 decoding (A-Z, a-z)'
            ))
            
            # ROT47 (extended ASCII)
            rot47_text = self._rot47(text)
            rot47_bytes = rot47_text.encode('ascii')
            results.append(DecodeResult(
                data=rot47_bytes,
                as_text=rot47_text,
                confidence=0.6,
                decoder_name='rot47',
                notes='ROT47 decoding (ASCII 33-126)'
            ))
            
            # Try all Caesar shifts (1-25)
            for shift in range(1, 26):
                shifted = self._caesar(text, shift)
                # Score based on character frequencies
                score = self._score_text(shifted)
                if score > 0.5:  # Only include promising results
                    shifted_bytes = shifted.encode('ascii')
                    results.append(DecodeResult(
                        data=shifted_bytes,
                        as_text=shifted,
                        confidence=0.5 * score,
                        decoder_name='caesar',
                        notes=f'Caesar cipher shift {shift}'
                    ))
            
            # Vigenère with common CTF keys
            common_keys = ['CTF', 'FLAG', 'KEY', 'PASS']
            for key in common_keys:
                decoded = self._vigenere(text, key)
                score = self._score_text(decoded)
                if score > 0.6:
                    decoded_bytes = decoded.encode('ascii')
                    results.append(DecodeResult(
                        data=decoded_bytes,
                        as_text=decoded,
                        confidence=0.4 * score,
                        decoder_name='vigenere',
                        notes=f'Vigenère with key {key}'
                    ))
            
        except UnicodeDecodeError:
            pass
            
        return sorted(results, key=lambda x: x.confidence, reverse=True)
    
    def _rot13(self, text: str) -> str:
        """Apply ROT13 transformation."""
        result = []
        for char in text:
            if char in ascii_uppercase:
                result.append(ascii_uppercase[(ascii_uppercase.index(char) + 13) % 26])
            elif char in ascii_lowercase:
                result.append(ascii_lowercase[(ascii_lowercase.index(char) + 13) % 26])
            else:
                result.append(char)
        return ''.join(result)
    
    def _rot47(self, text: str) -> str:
        """Apply ROT47 transformation."""
        result = []
        for char in text:
            if 33 <= ord(char) <= 126:
                result.append(chr(33 + ((ord(char) + 14) % 94)))
            else:
                result.append(char)
        return ''.join(result)
    
    def _caesar(self, text: str, shift: int) -> str:
        """Apply Caesar cipher shift."""
        result = []
        for char in text:
            if char in ascii_uppercase:
                result.append(ascii_uppercase[(ascii_uppercase.index(char) + shift) % 26])
            elif char in ascii_lowercase:
                result.append(ascii_lowercase[(ascii_lowercase.index(char) + shift) % 26])
            else:
                result.append(char)
        return ''.join(result)
    
    def _vigenere(self, text: str, key: str) -> str:
        """Apply Vigenère decryption."""
        result = []
        key_len = len(key)
        key_pos = 0
        
        for char in text:
            if char in ascii_uppercase:
                shift = ascii_uppercase.index(key[key_pos % key_len])
                result.append(ascii_uppercase[(ascii_uppercase.index(char) - shift) % 26])
                key_pos += 1
            elif char in ascii_lowercase:
                shift = ascii_uppercase.index(key[key_pos % key_len])
                result.append(ascii_lowercase[(ascii_lowercase.index(char) - shift) % 26])
                key_pos += 1
            else:
                result.append(char)
                
        return ''.join(result)
    
    def _score_text(self, text: str) -> float:
        """
        Score text based on character frequencies and patterns.
        Returns value between 0 and 1.
        """
        # English letter frequencies (approximate)
        eng_freqs = {
            'e': 0.13, 't': 0.091, 'a': 0.082, 'o': 0.075,
            'i': 0.07, 'n': 0.067, 's': 0.063, 'h': 0.061,
            'r': 0.06, 'd': 0.043, 'l': 0.04, 'u': 0.028
        }
        
        # Calculate letter frequencies in text
        text = text.lower()
        total_letters = sum(c.isalpha() for c in text)
        if not total_letters:
            return 0
            
        freqs = {}
        for char in text:
            if char.isalpha():
                freqs[char] = freqs.get(char, 0) + 1
        
        # Compare to English frequencies
        score = 0
        for char, freq in eng_freqs.items():
            if char in freqs:
                observed = freqs[char] / total_letters
                score += 1 - abs(freq - observed) / freq
                
        # Additional scoring factors
        score += 0.1 * ('the' in text.lower())  # Common word bonus
        score += 0.1 * ('and' in text.lower())
        score += 0.1 * ('flag' in text.lower())  # CTF-specific bonus
        
        return min(1.0, score / len(eng_freqs))