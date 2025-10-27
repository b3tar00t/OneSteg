"""
Entropy Detector
Analyzes data entropy to detect compression, encryption, or randomness.
"""

import math
from collections import Counter
from pathlib import Path

from ..plugin_base import Detector, DetectorResult


class EntropyDetector(Detector):
    """Detects high-entropy data that may indicate encryption or compression."""
    
    @property
    def priority(self) -> int:
        return 80
    
    def detect(self, file_path: Path, file_data: bytes) -> DetectorResult:
        """Calculate Shannon entropy and detect anomalies."""
        
        if not file_data:
            return DetectorResult(
                probability=0.0,
                tags=set(),
                metadata={'entropy': 0.0},
                notes="Empty file"
            )
        
        # Calculate Shannon entropy
        entropy = self._calculate_entropy(file_data)
        
        tags = set()
        metadata = {
            'entropy': entropy,
            'entropy_per_byte': entropy / 8.0,
        }
        
        # Calculate chi-square test for randomness
        chi_square = self._chi_square_test(file_data)
        metadata['chi_square'] = chi_square
        
        # High entropy suggests encryption or compression
        if entropy > 7.5:
            tags.add('high-entropy')
            tags.add('possibly-encrypted')
            if chi_square < 300:  # Low chi-square suggests randomness
                tags.add('random')
            else:
                tags.add('compressed')  # Higher chi-square suggests compression
            notes = f"High entropy ({entropy:.2f}) - possibly encrypted or compressed"
        elif entropy > 6.5:
            tags.add('medium-entropy')
            tags.add('possibly-compressed')
            tags.add('compressed')  # Medium-high entropy also indicates compression
            notes = f"Medium-high entropy ({entropy:.2f}) - possibly compressed"
        elif entropy > 4.0:  # Even moderate entropy might indicate compression
            tags.add('compressed')
            notes = f"Normal entropy ({entropy:.2f})"
        else:
            tags.add('low-entropy')
            tags.add('structured-data')
            notes = f"Low entropy ({entropy:.2f}) - structured or repetitive data"
        
        # Calculate chi-square test for randomness
        chi_square = self._chi_square_test(file_data)
        metadata['chi_square'] = chi_square
        
        # Probability based on how "interesting" the entropy is
        probability = 0.5  # Neutral by default
        if entropy > 7.5 or entropy < 3.0:
            probability = 0.8  # Very interesting
        elif entropy > 6.5 or entropy < 4.5:
            probability = 0.6  # Somewhat interesting
        
        return DetectorResult(
            probability=probability,
            tags=tags,
            metadata=metadata,
            notes=notes
        )
    
    def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        Returns value between 0 (no randomness) and 8 (maximum randomness for bytes).
        """
        if not data:
            return 0.0
        
        # Count byte frequencies
        counter = Counter(data)
        length = len(data)
        
        # Calculate Shannon entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _chi_square_test(self, data: bytes) -> float:
        """
        Perform chi-square test for uniformity.
        Lower values indicate more uniform distribution.
        """
        if not data:
            return 0.0
        
        # Count byte frequencies
        counter = Counter(data)
        length = len(data)
        expected = length / 256
        
        # Calculate chi-square statistic
        chi_square = 0.0
        for i in range(256):
            observed = counter.get(i, 0)
            chi_square += ((observed - expected) ** 2) / expected
        
        return chi_square