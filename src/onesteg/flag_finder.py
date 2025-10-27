"""
Flag Finder Module
Scans decoded outputs for CTF flag patterns.
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Pattern, Tuple


@dataclass
class FlagMatch:
    """Represents a found flag with confidence score."""
    flag: str
    confidence: float
    context: str = ""  # Text surrounding the flag
    pattern_matched: str = ""  # Which pattern matched


class FlagFinder:
    """Finds CTF flags in decoded data."""
    
    # Common CTF flag patterns
    # Order matters - more specific patterns should come first to avoid overlaps
    DEFAULT_PATTERNS = [
        # Specific CTF patterns
        (r'picoCTF{[^}]+}', 0.95),  
        (r'STORM{[^}]+}', 0.95),
        (r'HTB{[^}]+}', 0.95),
        (r'THM{[^}]+}', 0.95),
        # Generic patterns
        (r'flag{[^}]+}', 0.95),
        (r'CTF{[^}]+}', 0.95),
        # Less strict patterns with lower confidence
        (r'{[0-9a-fA-F]{8,}}', 0.6),  # Hex-looking content
        (r'{[A-Za-z0-9+/=]{16,}}', 0.6),  # Base64-looking content
    ]
    
    def __init__(self, custom_pattern: Optional[str] = None,
                 context_chars: int = 50):
        """
        Initialize flag finder.
        
        Args:
            custom_pattern: Optional custom flag format regex
            context_chars: Number of characters of context to include
        """
        self.patterns: List[Tuple[Pattern, float]] = []
        
        # Add custom pattern with highest confidence
        if custom_pattern:
            try:
                self.patterns.append((re.compile(custom_pattern, re.I), 0.98))
            except re.error:
                pass
        
        # Add default patterns
        for pattern, conf in self.DEFAULT_PATTERNS:
            try:
                self.patterns.append((re.compile(pattern, re.I), conf))
            except re.error:
                continue
                
        self.context_chars = context_chars
    
    def find_flags(self, data: bytes) -> List[FlagMatch]:
        """
        Search for flag patterns in data.
        
        Args:
            data: Raw data to search
            
        Returns:
            List of FlagMatch objects
        """
        flags = []
        
        # Try different decodings
        for encoding in ['utf-8', 'ascii', 'latin1']:
            try:
                text = data.decode(encoding)
                flags.extend(self._find_in_text(text))
            except UnicodeDecodeError:
                continue
                
        # Remove duplicates while keeping highest confidence
        unique_flags = {}
        for flag in flags:
            if flag.flag not in unique_flags or \
               flag.confidence > unique_flags[flag.flag].confidence:
                unique_flags[flag.flag] = flag
                
        return sorted(unique_flags.values(),
                     key=lambda x: x.confidence,
                     reverse=True)
    
    def _find_in_text(self, text: str) -> List[FlagMatch]:
        """Find flags in text content."""
        flags = []
        matched_spans = set()  # Track positions that have already been matched
        
        for pattern, base_confidence in self.patterns:
            for match in pattern.finditer(text):
                start, end = match.span()
                
                # Skip if this text has already been matched by a more specific pattern
                overlaps = False
                for prev_start, prev_end in matched_spans:
                    # Check for any kind of overlap
                    if not (end <= prev_start or start >= prev_end):
                        overlaps = True
                        break
                
                if overlaps:
                    continue
                    
                flag = match.group(0)
                matched_spans.add((start, end))
                
                # Get some context
                context_start = max(0, start - self.context_chars)
                context_end = min(len(text), end + self.context_chars)
                context = text[context_start:context_end]
                
                # Adjust confidence based on content
                confidence = self._adjust_confidence(flag, base_confidence)
                
                flags.append(FlagMatch(
                    flag=flag,
                    confidence=confidence,
                    context=context,
                    pattern_matched=pattern.pattern
                ))
                
        return flags
    
    def _adjust_confidence(self, flag: str, base_confidence: float) -> float:
        """
        Adjust confidence based on flag characteristics.
        
        Args:
            flag: The found flag
            base_confidence: Base confidence from pattern match
            
        Returns:
            Adjusted confidence score
        """
        confidence = base_confidence
        
        # Length-based adjustments
        if len(flag) < 10:  # Too short
            confidence *= 0.7
        elif len(flag) > 100:  # Too long
            confidence *= 0.8
        
        # Content-based adjustments
        if re.search(r'[A-Fa-f0-9]{6,}', flag):  # Hex-looking
            confidence *= 1.1
        
        if 'flag' in flag.lower():  # Contains 'flag'
            confidence *= 1.1
            
        # Common CTF keywords
        ctf_keywords = ['key', 'secret', 'pass', 'hash', 'admin']
        if any(kw in flag.lower() for kw in ctf_keywords):
            confidence *= 1.05
            
        return min(1.0, confidence)  # Cap at 1.0