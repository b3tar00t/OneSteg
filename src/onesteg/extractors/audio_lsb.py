"""
Audio LSB Steganography Extractor
Extracts hidden data from audio files using LSB and phase coding techniques.
"""

import wave
from pathlib import Path
from typing import Any, Dict, List, Set

import numpy as np

from ..plugin_base import ExtractionResult, Extractor
from ..utils.binary_utils import bits_to_bytes


class AudioLSBExtractor(Extractor):
    """Extracts hidden data from audio files using LSB techniques."""

    def supported_tags(self) -> Set[str]:
        """Return set of supported format tags."""
        return {'audio', 'wav', 'mp3'}
        
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """Check if this extractor can handle the file."""
        # Check if it's an audio file based on tags
        return bool(tags & {'wav', 'mp3', 'audio'})

    def extract(self, file_path: Path, file_data: bytes, metadata: Dict[str, Any]) -> List[ExtractionResult]:
        """
        Extract hidden data from audio files.
        
        Args:
            file_path: Path to the audio file
            file_data: Raw file contents
            metadata: File metadata from detectors
            
        Returns:
            List of extraction results
        """
        results = []
        
        # Handle WAV files
        if metadata.get('file_type') == 'wav':
            try:
                wav_results = self._extract_wav_lsb(file_path)
                results.extend(wav_results)
            except Exception as e:
                pass  # Skip if WAV processing fails
        
        return results

    def _extract_wav_lsb(self, file_path: Path) -> List[ExtractionResult]:
        """Extract LSB data from WAV file samples."""
        results = []
        
        with wave.open(str(file_path), 'rb') as wav:
            # Get WAV properties
            n_channels = wav.getnchannels()
            sampwidth = wav.getsampwidth()
            n_frames = wav.getnframes()
            
            # Read all frames
            frames = wav.readframes(n_frames)
            
            # Convert to numpy array
            samples = np.frombuffer(frames, dtype=np.int16)
            
            # Extract LSBs from each channel
            for channel in range(n_channels):
                channel_samples = samples[channel::n_channels]
                
                # Extract 1-bit LSB
                lsb_bits = (channel_samples & 1).tolist()
                lsb_data = bits_to_bytes(lsb_bits)
                
                results.append(ExtractionResult(
                    payload=lsb_data,
                    description=f"1-bit LSB from audio channel {channel+1}",
                    confidence=0.6,
                    metadata={
                        'technique': 'audio_lsb',
                        'channel': channel,
                        'bits_per_sample': 1
                    },
                    extractor_name=self.__class__.__name__
                ))
                
                # Extract 2-bit LSB
                lsb2_bits = []
                for sample in channel_samples:
                    lsb2_bits.extend([sample & 1, (sample >> 1) & 1])
                lsb2_data = bits_to_bytes(lsb2_bits)
                
                results.append(ExtractionResult(
                    payload=lsb2_data,
                    description=f"2-bit LSB from audio channel {channel+1}",
                    confidence=0.4,  # Lower confidence for 2-bit LSB
                    metadata={
                        'technique': 'audio_lsb',
                        'channel': channel,
                        'bits_per_sample': 2
                    },
                    extractor_name=self.__class__.__name__
                ))
                
                # Try phase coding extraction if enough samples
                if len(channel_samples) >= 1024:
                    try:
                        phase_data = self._extract_phase_coding(channel_samples)
                        results.append(ExtractionResult(
                            payload=phase_data,
                            description=f"Phase coding from audio channel {channel+1}",
                            confidence=0.3,  # Phase coding is less common
                            metadata={
                                'technique': 'phase_coding',
                                'channel': channel
                            },
                            extractor_name=self.__class__.__name__
                        ))
                    except Exception:
                        pass
                        
        return results

    def _extract_phase_coding(self, samples: np.ndarray) -> bytes:
        """Extract data hidden using phase coding technique."""
        # Use FFT to get phase information
        fft = np.fft.fft(samples)
        phases = np.angle(fft)
        
        # Extract potential bits from phase differences
        bits = []
        for i in range(len(phases) // 2):
            phase_diff = phases[i*2] - phases[i*2 + 1]
            bits.append(1 if phase_diff > 0 else 0)
            
        return bits_to_bytes(bits)