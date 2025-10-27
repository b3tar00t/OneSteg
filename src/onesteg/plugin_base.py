"""
OneSteg Plugin Base Classes
Defines the base interfaces for Detectors, Extractors, and Decoders.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


@dataclass
class DetectorResult:
    """Result from a file detector."""
    probability: float  # 0.0 to 1.0
    tags: Set[str] = field(default_factory=set)  # e.g., {"image", "png"}
    metadata: Dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def __post_init__(self):
        """Validate probability range."""
        if not 0.0 <= self.probability <= 1.0:
            raise ValueError(f"Probability must be 0.0-1.0, got {self.probability}")


@dataclass
class ExtractionResult:
    """Result from a steganography extractor."""
    payload: bytes  # Raw extracted data
    description: str  # Human-readable description of extraction method
    confidence: float  # 0.0 to 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    extractor_name: str = ""

    def __post_init__(self):
        """Validate confidence range."""
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"Confidence must be 0.0-1.0, got {self.confidence}")


@dataclass
class DecodeResult:
    """Result from a decoder."""
    data: bytes  # Decoded data
    as_text: Optional[str]  # UTF-8 decoded if valid text
    confidence: float  # 0.0 to 1.0
    notes: str = ""
    decoder_name: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        """Validate confidence and attempt text conversion."""
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"Confidence must be 0.0-1.0, got {self.confidence}")
        
        # Try to decode as UTF-8 if as_text is None
        if self.as_text is None and self.data:
            try:
                self.as_text = self.data.decode('utf-8', errors='strict')
            except (UnicodeDecodeError, AttributeError):
                self.as_text = None


@dataclass
class AnalysisResult:
    """Final analysis result combining all stages."""
    confidence: float
    text: Optional[str]
    data: bytes
    modules_used: List[str] = field(default_factory=list)
    notes: str = ""
    flags_found: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __lt__(self, other):
        """Enable sorting by confidence (descending)."""
        return self.confidence > other.confidence


class Detector(ABC):
    """Base class for file detectors."""
    
    def __init__(self):
        self.name = self.__class__.__name__
    
    @abstractmethod
    def detect(self, file_path: Path, file_data: bytes) -> DetectorResult:
        """
        Analyze a file and return detection results.
        
        Args:
            file_path: Path to the file
            file_data: Raw file contents
            
        Returns:
            DetectorResult with probability and tags
        """
        pass
    
    @property
    def priority(self) -> int:
        """
        Detection priority (higher runs first).
        Default: 50
        """
        return 50


class Extractor(ABC):
    """Base class for steganography extractors."""
    
    def __init__(self):
        self.name = self.__class__.__name__
    
    @abstractmethod
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """
        Determine if this extractor can process the file.
        
        Args:
            tags: File tags from detectors
            metadata: Additional metadata from detectors
            
        Returns:
            True if this extractor should run
        """
        pass
    
    @abstractmethod
    def extract(self, file_path: Path, file_data: bytes, 
                metadata: Dict[str, Any]) -> List[ExtractionResult]:
        """
        Extract hidden data from the file.
        
        Args:
            file_path: Path to the file
            file_data: Raw file contents
            metadata: Metadata from detectors
            
        Returns:
            List of extraction results (may be empty)
        """
        pass
    
    @property
    def priority(self) -> int:
        """
        Extraction priority (higher runs first).
        Default: 50
        """
        return 50


class Decoder(ABC):
    """Base class for data decoders."""
    
    def __init__(self):
        self.name = self.__class__.__name__
    
    @abstractmethod
    def can_decode(self, data: bytes, metadata: Dict[str, Any]) -> bool:
        """
        Determine if this decoder should attempt to process the data.
        
        Args:
            data: Raw data to decode
            metadata: Context metadata
            
        Returns:
            True if this decoder should run
        """
        pass
    
    @abstractmethod
    def decode(self, data: bytes, metadata: Dict[str, Any]) -> List[DecodeResult]:
        """
        Attempt to decode the data.
        
        Args:
            data: Raw data to decode
            metadata: Context metadata
            
        Returns:
            List of decode results (may be empty)
        """
        pass
    
    @property
    def priority(self) -> int:
        """
        Decoding priority (higher runs first).
        Default: 50
        """
        return 50
    
    @property
    def is_expensive(self) -> bool:
        """
        Whether this decoder is computationally expensive.
        Expensive decoders only run in deep mode.
        Default: False
        """
        return False


class Plugin:
    """Registry for managing plugins."""
    
    detectors: List[Detector] = []
    extractors: List[Extractor] = []
    decoders: List[Decoder] = []
    
    @classmethod
    def register_detector(cls, detector: Detector):
        """Register a detector plugin."""
        cls.detectors.append(detector)
        cls.detectors.sort(key=lambda d: d.priority, reverse=True)
    
    @classmethod
    def register_extractor(cls, extractor: Extractor):
        """Register an extractor plugin."""
        cls.extractors.append(extractor)
        cls.extractors.sort(key=lambda e: e.priority, reverse=True)
    
    @classmethod
    def register_decoder(cls, decoder: Decoder):
        """Register a decoder plugin."""
        cls.decoders.append(decoder)
        cls.decoders.sort(key=lambda d: d.priority, reverse=True)
    
    @classmethod
    def clear_all(cls):
        """Clear all registered plugins (useful for testing)."""
        cls.detectors.clear()
        cls.extractors.clear()
        cls.decoders.clear()