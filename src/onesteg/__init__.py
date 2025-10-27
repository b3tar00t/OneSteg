"""
OneSteg - A modular CTF-focused steganography framework
"""

__version__ = "0.1.0"

from .core import Pipeline
from .plugin_base import (AnalysisResult, DecodeResult, Decoder, DetectorResult,
                         Detector, ExtractionResult, Extractor)

__all__ = [
    'Pipeline',
    'AnalysisResult',
    'DecodeResult',
    'Decoder',
    'DetectorResult',
    'Detector',
    'ExtractionResult',
    'Extractor'
]
