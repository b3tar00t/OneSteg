"""
OneSteg Core Pipeline
Orchestrates the detection, extraction, and decoding process.
"""

import importlib
import pkgutil
from pathlib import Path
from typing import List, Optional, Set
from concurrent.futures import ThreadPoolExecutor, as_completed

from .plugin_base import (
    AnalysisResult,
    Detector,
    DetectorResult,
    Extractor,
    ExtractionResult,
    Decoder,
    DecodeResult,
    Plugin,
)
from .flag_finder import FlagFinder

# Try to import BaseEncodingDecoder so we can ensure it's registered
try:
    from .decoders.base_encodings import BaseEncodingDecoder
except Exception:
    BaseEncodingDecoder = None


class Pipeline:
    """Main analysis pipeline orchestrator."""
    
    def __init__(
        self,
        run_all: bool = False,
        deep_mode: bool = False,
        threads: int = 4,
        flag_patterns: Optional[List[str]] = None,
    ):
        """
        Initialize the pipeline.
        
        Args:
            run_all: Run all extractors regardless of file type
            deep_mode: Enable expensive decoders
            threads: Number of parallel extraction threads
            flag_patterns: Custom flag patterns (e.g., ["flag{", "CTF{"])
        """
        self.run_all = run_all
        self.deep_mode = deep_mode
        self.threads = threads
        self.flag_patterns = flag_patterns or [
            "flag{", "FLAG{",
            "ctf{", "CTF{",
            "htb{", "HTB{",
            "thm{", "THM{",
        ]
        
        # Load all plugins
        self._load_plugins()

        # Ensure BaseEncodingDecoder is registered so common encodings are always tried
        try:
            if BaseEncodingDecoder is not None:
                if not any(d.__class__.__name__ == 'BaseEncodingDecoder' for d in Plugin.decoders):
                    Plugin.register_decoder(BaseEncodingDecoder())
        except Exception:
            # Non-fatal: continue even if registration fails
            pass
    
    def _load_plugins(self):
        """Dynamically load all plugin modules."""
        Plugin.clear_all()
        
        # Import detector modules
        try:
            from . import detectors
            self._discover_modules(detectors, Detector, Plugin.register_detector)
        except ImportError:
            pass
        
        # Import extractor modules
        try:
            from . import extractors
            self._discover_modules(extractors, Extractor, Plugin.register_extractor)
        except ImportError:
            pass
        
        # Import decoder modules
        try:
            from . import decoders
            self._discover_modules(decoders, Decoder, Plugin.register_decoder)
        except ImportError:
            pass
    
    def _discover_modules(self, package, base_class, register_func):
        """
        Discover and instantiate plugin classes from a package.
        
        Args:
            package: Package to scan
            base_class: Base class to look for
            register_func: Function to register discovered plugins
        """
        for importer, modname, ispkg in pkgutil.iter_modules(package.__path__):
            if modname.startswith('_'):
                continue
            
            try:
                module = importlib.import_module(f"{package.__name__}.{modname}")
                
                # Find all classes that inherit from base_class
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if (isinstance(attr, type) and 
                        issubclass(attr, base_class) and 
                        attr is not base_class):
                        # Instantiate and register
                        instance = attr()
                        register_func(instance)
            except Exception as e:
                print(f"Warning: Failed to load {modname}: {e}")
    
    def analyze(self, file_path: Path, flag_format: Optional[str] = None) -> List[AnalysisResult]:
        """
        Run full analysis pipeline on a file.
        
        Args:
            file_path: Path to file to analyze
            
        Returns:
            Sorted list of analysis results by confidence
        """
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        # Read file data
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        # Stage 1: Detection
        detection_results = self._run_detectors(file_path, file_data)
        
        # Aggregate tags and metadata
        all_tags = set()
        metadata = {}
        for result in detection_results:
            all_tags.update(result.tags)
            metadata.update(result.metadata)
        
        # Stage 2: Extraction
        extraction_results = self._run_extractors(
            file_path, file_data, all_tags, metadata
        )
        
        # Stage 3: Decoding and analysis
        analysis_results = []
        # Use FlagFinder; if a custom flag_format is provided, prioritize it
        finder = FlagFinder(custom_pattern=flag_format) if flag_format else FlagFinder()

        for extraction in extraction_results:
            # First, search the raw extracted payload for flags (in case no decoder is needed)
            raw_flag_matches = finder.find_flags(extraction.payload)
            raw_flags = [m.flag for m in raw_flag_matches]

            # Run decoders and collect flags from decoded outputs as well
            decoded_results = self._run_decoders(extraction.payload, metadata)

            for decoded in decoded_results:
                # Find flags in decoded raw bytes
                decoded_flag_matches = finder.find_flags(decoded.data)
                decoded_flags = [m.flag for m in decoded_flag_matches]

                # Also check decoded.as_text if present
                text_flags = []
                if decoded.as_text:
                    text_flag_matches = finder._find_in_text(decoded.as_text)
                    text_flags = [m.flag for m in text_flag_matches]

                # Combine all found flags for this decoded variant
                flags = list(dict.fromkeys(raw_flags + decoded_flags + text_flags))
                
                # Calculate combined confidence
                combined_confidence = (
                    extraction.confidence * 0.5 + 
                    decoded.confidence * 0.5
                )
                
                # Boost confidence if flags found
                if flags:
                    combined_confidence = min(1.0, combined_confidence + 0.3)
                
                result = AnalysisResult(
                    confidence=combined_confidence,
                    text=decoded.as_text,
                    data=decoded.data,
                    modules_used=[
                        extraction.extractor_name,
                        decoded.decoder_name,
                    ],
                    notes=f"{extraction.description} + {decoded.notes}",
                    flags_found=flags,
                    metadata={
                        "extraction": extraction.metadata,
                        "decode": decoded.metadata,
                    }
                )
                analysis_results.append(result)
        
        # Sort by confidence
        analysis_results.sort()
        
        return analysis_results
    
    def _run_detectors(
        self, file_path: Path, file_data: bytes
    ) -> List[DetectorResult]:
        """Run all registered detectors."""
        results = []
        for detector in Plugin.detectors:
            try:
                result = detector.detect(file_path, file_data)
                results.append(result)
            except Exception as e:
                print(f"Detector {detector.name} failed: {e}")
        return results
    
    def _run_extractors(
        self,
        file_path: Path,
        file_data: bytes,
        tags: Set[str],
        metadata: dict,
    ) -> List[ExtractionResult]:
        """Run applicable extractors."""
        results = []
        
        # Determine which extractors to run
        extractors_to_run = []
        for extractor in Plugin.extractors:
            if self.run_all or extractor.can_extract(tags, metadata):
                extractors_to_run.append(extractor)
        
        # Run extractors in parallel
        if self.threads > 1:
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {
                    executor.submit(
                        extractor.extract, file_path, file_data, metadata
                    ): extractor
                    for extractor in extractors_to_run
                }
                
                for future in as_completed(futures):
                    extractor = futures[future]
                    try:
                        extraction_results = future.result()
                        for result in extraction_results:
                            result.extractor_name = extractor.name
                            results.append(result)
                    except Exception as e:
                        print(f"Extractor {extractor.name} failed: {e}")
        else:
            # Sequential execution
            for extractor in extractors_to_run:
                try:
                    extraction_results = extractor.extract(
                        file_path, file_data, metadata
                    )
                    for result in extraction_results:
                        result.extractor_name = extractor.name
                        results.append(result)
                except Exception as e:
                    print(f"Extractor {extractor.name} failed: {e}")
        
        return results
    
    def _run_decoders(self, data: bytes, metadata: dict) -> List[DecodeResult]:
        """Run applicable decoders on extracted data."""
        results = []
        
        for decoder in Plugin.decoders:
            # Skip expensive decoders unless in deep mode
            if decoder.is_expensive and not self.deep_mode:
                continue
            
            try:
                if decoder.can_decode(data, metadata):
                    decode_results = decoder.decode(data, metadata)
                    for result in decode_results:
                        result.decoder_name = decoder.name
                        results.append(result)
            except Exception as e:
                print(f"Decoder {decoder.name} failed: {e}")
        
        # Always include raw data as a fallback
        if not results:
            results.append(DecodeResult(
                data=data,
                as_text=None,
                confidence=0.3,
                notes="raw data (no decoding applied)",
                decoder_name="RawDecoder",
            ))
        
        return results
    
    def _find_flags(self, text: str) -> List[str]:
        """
        Find flag patterns in text.
        
        Args:
            text: Text to search
            
        Returns:
            List of found flags
        """
        if not text:
            return []
        
        flags = []
        for pattern in self.flag_patterns:
            if pattern in text:
                # Extract the full flag
                start = text.find(pattern)
                end = text.find('}', start)
                if end != -1:
                    flag = text[start:end + 1]
                    flags.append(flag)
        
        return flags