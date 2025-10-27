"""
Binary Data Manipulation Utilities
Helper functions for working with binary data and bitstreams.
"""

import math
from typing import Iterator, List, Tuple


def bits_to_bytes(bits: List[int]) -> bytes:
    """
    Convert a list of bits to bytes.
    
    Args:
        bits: List of 1s and 0s
        
    Returns:
        Bytes object
    """
    # Pad to multiple of 8 bits
    while len(bits) % 8:
        bits.append(0)
    
    result = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit_idx, bit in enumerate(bits[i:i+8]):
            byte |= (bit & 1) << (7 - bit_idx)
        result.append(byte)
    
    return bytes(result)


def bytes_to_bits(data: bytes) -> List[int]:
    """
    Convert bytes to a list of bits.
    
    Args:
        data: Input bytes
        
    Returns:
        List of 1s and 0s
    """
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def extract_lsb(data: bytes, num_lsb: int = 1) -> Iterator[int]:
    """
    Extract least significant bits from bytes.
    
    Args:
        data: Input bytes
        num_lsb: Number of least significant bits to extract per byte
        
    Returns:
        Iterator yielding extracted bits
    """
    if not 1 <= num_lsb <= 8:
        raise ValueError("num_lsb must be between 1 and 8")
        
    mask = (1 << num_lsb) - 1
    for byte in data:
        yield byte & mask


def set_lsb(data: bytes, bits: List[int], num_lsb: int = 1) -> bytes:
    """
    Set least significant bits in bytes.
    
    Args:
        data: Original bytes
        bits: New bits to set
        num_lsb: Number of least significant bits to set per byte
        
    Returns:
        Modified bytes
    """
    if not 1 <= num_lsb <= 8:
        raise ValueError("num_lsb must be between 1 and 8")
        
    mask = ~((1 << num_lsb) - 1) & 0xFF
    result = bytearray()
    bit_index = 0
    
    for byte in data:
        if bit_index >= len(bits):
            result.append(byte)
            continue
            
        new_bits = 0
        for i in range(num_lsb):
            if bit_index + i < len(bits):
                new_bits |= (bits[bit_index + i] & 1) << i
                
        new_byte = (byte & mask) | new_bits
        result.append(new_byte)
        bit_index += num_lsb
    
    return bytes(result)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """
    XOR bytes with a repeating key.
    
    Args:
        data: Data to XOR
        key: XOR key (will be repeated)
        
    Returns:
        XORed bytes
    """
    if not key:
        raise ValueError("Key cannot be empty")
        
    result = bytearray()
    for i, byte in enumerate(data):
        result.append(byte ^ key[i % len(key)])
    return bytes(result)


def hamming_distance(data1: bytes, data2: bytes) -> int:
    """
    Calculate Hamming distance between two byte sequences.
    
    Args:
        data1: First byte sequence
        data2: Second byte sequence
        
    Returns:
        Number of differing bits
    """
    if len(data1) != len(data2):
        raise ValueError("Sequences must be same length")
        
    distance = 0
    for b1, b2 in zip(data1, data2):
        xored = b1 ^ b2
        distance += bin(xored).count('1')
    return distance


def sliding_chunks(data: bytes, chunk_size: int, overlap: int = 0) -> Iterator[Tuple[int, bytes]]:
    """
    Iterate over chunks of bytes with optional overlap.
    
    Args:
        data: Input bytes
        chunk_size: Size of each chunk
        overlap: Number of bytes to overlap between chunks
        
    Returns:
        Iterator yielding (offset, chunk) tuples
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if overlap < 0:
        raise ValueError("overlap cannot be negative")
    if overlap >= chunk_size:
        raise ValueError("overlap must be less than chunk_size")
        
    stride = chunk_size - overlap
    for offset in range(0, len(data) - chunk_size + 1, stride):
        yield offset, data[offset:offset + chunk_size]


def calculate_entropy(data: bytes, chunk_size: int = 256) -> float:
    """
    Calculate Shannon entropy of byte sequence.
    
    Args:
        data: Input bytes
        chunk_size: Size of chunks to calculate entropy over
        
    Returns:
        Entropy value between 0 and 8
    """
    if not data:
        return 0.0
        
    # Count byte frequencies
    freqs = [0] * 256
    for byte in data[:chunk_size]:
        freqs[byte] += 1
    
    # Calculate entropy
    entropy = 0.0
    for freq in freqs:
        if freq:
            p = freq / chunk_size
            entropy -= p * math.log2(p)
            
    return entropy