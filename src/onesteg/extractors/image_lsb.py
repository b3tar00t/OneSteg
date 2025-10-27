"""
Image LSB Extractor
Extracts data hidden in the Least Significant Bits of image pixels.
"""

from pathlib import Path
from typing import Any, Dict, List, Set

try:
    from PIL import Image
    import numpy as np
    PILLOW_AVAILABLE = True
except ImportError:
    PILLOW_AVAILABLE = False

from ..plugin_base import Extractor, ExtractionResult


class ImageLSBExtractor(Extractor):
    """Extracts data from LSB of image pixels."""
    
    @property
    def priority(self) -> int:
        return 90  # High priority for images
    
    def can_extract(self, tags: Set[str], metadata: Dict[str, Any]) -> bool:
        """Check if file is an image."""
        return bool(tags & {'image', 'png', 'bmp', 'jpg', 'jpeg', 'gif'})
    
    def extract(
        self, file_path: Path, file_data: bytes, metadata: Dict[str, Any]
    ) -> List[ExtractionResult]:
        """Extract LSB data from image."""
        
        if not PILLOW_AVAILABLE:
            return []
        
        results = []
        
        try:
            # Open image
            img = Image.open(file_path)
            
            # Convert to RGB if necessary
            if img.mode not in ('RGB', 'RGBA'):
                img = img.convert('RGB')
            
            # Extract LSBs from different channels
            results.extend(self._extract_rgb_lsb(img))
            results.extend(self._extract_sequential_lsb(img))
            
            # Try different bit planes
            for bit_plane in range(2, 4):  # Try 2 and 3 LSBs
                results.extend(self._extract_multi_bit_lsb(img, bit_plane))
            
        except Exception as e:
            # Return empty if image can't be processed
            pass
        
        return results
    
    def _extract_rgb_lsb(self, img: Image.Image) -> List[ExtractionResult]:
        """Extract LSB from each RGB channel separately."""
        results = []
        
        # Convert to numpy array for faster processing
        pixels = np.array(img)
        
        # Handle RGBA by taking only RGB
        if pixels.shape[2] == 4:
            pixels = pixels[:, :, :3]
        
        channels = ['R', 'G', 'B']
        
        for i, channel_name in enumerate(channels):
            # Extract LSB from this channel
            channel_data = pixels[:, :, i]
            lsb_bits = channel_data & 1
            
            # Convert bits to bytes
            payload = self._bits_to_bytes(lsb_bits.flatten())
            
            # Only return if we got substantial data
            if len(payload) > 10:
                results.append(ExtractionResult(
                    payload=payload,
                    description=f"LSB from {channel_name} channel",
                    confidence=0.6,
                    metadata={
                        'channel': channel_name,
                        'method': 'single-channel-lsb'
                    }
                ))
        
        return results
    
    def _extract_sequential_lsb(self, img: Image.Image) -> List[ExtractionResult]:
        """Extract LSBs sequentially from all pixels (RGB interleaved)."""
        results = []
        
        pixels = np.array(img)
        
        # Handle RGBA
        if pixels.shape[2] == 4:
            pixels = pixels[:, :, :3]
        
        # Flatten to get all pixel values in sequence
        all_values = pixels.flatten()
        
        # Extract LSBs
        lsb_bits = all_values & 1
        payload = self._bits_to_bytes(lsb_bits)
        
        if len(payload) > 10:
            results.append(ExtractionResult(
                payload=payload,
                description="Sequential LSB (RGB interleaved)",
                confidence=0.7,
                metadata={'method': 'sequential-lsb'}
            ))
        
        return results
    
    def _extract_multi_bit_lsb(
        self, img: Image.Image, num_bits: int
    ) -> List[ExtractionResult]:
        """Extract multiple LSBs per pixel."""
        results = []
        
        pixels = np.array(img)
        
        if pixels.shape[2] == 4:
            pixels = pixels[:, :, :3]
        
        all_values = pixels.flatten()
        
        # Extract n least significant bits
        mask = (1 << num_bits) - 1
        extracted_values = all_values & mask
        
        # Convert to bits
        bits = []
        for val in extracted_values:
            for bit_pos in range(num_bits):
                bits.append((val >> bit_pos) & 1)
        
        payload = self._bits_to_bytes(np.array(bits))
        
        if len(payload) > 10:
            results.append(ExtractionResult(
                payload=payload,
                description=f"Multi-bit LSB ({num_bits} bits per channel)",
                confidence=0.5,
                metadata={
                    'method': 'multi-bit-lsb',
                    'bits': num_bits
                }
            ))
        
        return results
    
    def _bits_to_bytes(self, bits: np.ndarray) -> bytes:
        """Convert array of bits to bytes."""
        # Pad to multiple of 8
        remainder = len(bits) % 8
        if remainder:
            bits = np.append(bits, np.zeros(8 - remainder, dtype=bits.dtype))
        
        # Reshape to groups of 8 bits
        bit_groups = bits.reshape(-1, 8)
        
        # Convert each group to a byte
        byte_values = []
        for group in bit_groups:
            byte_val = 0
            for i, bit in enumerate(group):
                byte_val |= (int(bit) << i)
            byte_values.append(byte_val)
        
        return bytes(byte_values)