"""
Color and Image Processing Utilities
Helper functions for working with image data and color transformations.
"""

import math
from typing import Iterator, List, Tuple

import numpy as np
from PIL import Image


def rgb_to_hsv(r: int, g: int, b: int) -> Tuple[float, float, float]:
    """
    Convert RGB to HSV color space.
    
    Args:
        r: Red component (0-255)
        g: Green component (0-255)
        b: Blue component (0-255)
        
    Returns:
        Tuple of (hue, saturation, value)
        hue: 0-360 degrees
        saturation: 0-1
        value: 0-1
    """
    r, g, b = r/255.0, g/255.0, b/255.0
    cmax = max(r, g, b)
    cmin = min(r, g, b)
    diff = cmax - cmin
    
    if cmax == cmin:
        h = 0
    elif cmax == r:
        h = (60 * ((g-b)/diff) + 360) % 360
    elif cmax == g:
        h = (60 * ((b-r)/diff) + 120) % 360
    else:
        h = (60 * ((r-g)/diff) + 240) % 360
    
    s = 0 if cmax == 0 else diff/cmax
    v = cmax
    
    return h, s, v


def hsv_to_rgb(h: float, s: float, v: float) -> Tuple[int, int, int]:
    """
    Convert HSV to RGB color space.
    
    Args:
        h: Hue angle (0-360)
        s: Saturation (0-1)
        v: Value (0-1)
        
    Returns:
        Tuple of (red, green, blue) components (0-255)
    """
    h = float(h)
    s = float(s)
    v = float(v)
    
    h60 = h / 60.0
    h60f = math.floor(h60)
    hi = int(h60f) % 6
    f = h60 - h60f
    p = v * (1 - s)
    q = v * (1 - f * s)
    t = v * (1 - (1 - f) * s)
    
    r, g, b = 0, 0, 0
    if hi == 0: r, g, b = v, t, p
    elif hi == 1: r, g, b = q, v, p
    elif hi == 2: r, g, b = p, v, t
    elif hi == 3: r, g, b = p, q, v
    elif hi == 4: r, g, b = t, p, v
    elif hi == 5: r, g, b = v, p, q
    
    return (
        int(r * 255),
        int(g * 255),
        int(b * 255)
    )


def get_pixel_bit_planes(image: Image.Image) -> Iterator[np.ndarray]:
    """
    Extract bit planes from an image.
    
    Args:
        image: PIL Image object
        
    Returns:
        Iterator yielding boolean arrays for each bit plane
    """
    # Convert to numpy array
    arr = np.array(image)
    
    # For each bit position (0-7)
    for bit in range(8):
        # Extract the bit plane
        plane = ((arr >> bit) & 1).astype(bool)
        yield plane


def apply_color_filter(image: Image.Image, 
                      r_filter: Tuple[float, float, float] = (1, 0, 0),
                      g_filter: Tuple[float, float, float] = (0, 1, 0),
                      b_filter: Tuple[float, float, float] = (0, 0, 1)) -> Image.Image:
    """
    Apply RGB color filtering matrix to image.
    
    Args:
        image: PIL Image object
        r_filter: Filter coefficients for red channel
        g_filter: Filter coefficients for green channel
        b_filter: Filter coefficients for blue channel
        
    Returns:
        Filtered image
    """
    # Convert to numpy array
    arr = np.array(image)
    
    # Create filter matrix
    filter_matrix = np.array([
        r_filter,
        g_filter,
        b_filter
    ])
    
    # Apply filter
    filtered = np.clip(np.dot(arr, filter_matrix.T), 0, 255).astype(np.uint8)
    
    return Image.fromarray(filtered)


def extract_channel_data(image: Image.Image, channel: int) -> bytes:
    """
    Extract raw bytes from an image color channel.
    
    Args:
        image: PIL Image object
        channel: Color channel index (0=R, 1=G, 2=B)
        
    Returns:
        Raw bytes from the channel
    """
    if channel not in (0, 1, 2):
        raise ValueError("Channel must be 0 (R), 1 (G), or 2 (B)")
        
    # Convert to numpy array and extract channel
    arr = np.array(image)
    channel_data = arr[:, :, channel].tobytes()
    
    return channel_data


def detect_color_bands(image: Image.Image, threshold: float = 0.1) -> List[Tuple[int, float]]:
    """
    Detect unusual color banding that might indicate steganography.
    
    Args:
        image: PIL Image object
        threshold: Color variation threshold
        
    Returns:
        List of (color_value, frequency) for suspicious colors
    """
    # Convert to numpy array
    arr = np.array(image)
    
    # Calculate color value frequencies
    frequencies = []
    
    for channel in range(3):
        values, counts = np.unique(arr[:, :, channel], return_counts=True)
        total = counts.sum()
        
        # Look for suspiciously frequent values
        for value, count in zip(values, counts):
            freq = count / total
            if freq > threshold:
                frequencies.append((value, freq))
                
    return sorted(frequencies, key=lambda x: x[1], reverse=True)


def calculate_image_entropy(image: Image.Image) -> List[float]:
    """
    Calculate entropy for each color channel.
    
    Args:
        image: PIL Image object
        
    Returns:
        List of entropy values [R, G, B]
    """
    # Convert to numpy array
    arr = np.array(image)
    entropy = []
    
    for channel in range(3):
        # Calculate histogram
        hist, _ = np.histogram(arr[:, :, channel], bins=256, range=(0, 256))
        hist = hist / hist.sum()
        
        # Calculate entropy
        entropy.append(-np.sum(hist * np.log2(hist + 1e-10)))
        
    return entropy