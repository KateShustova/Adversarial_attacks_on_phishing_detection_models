"""
Color utilities for terminal output.

This module provides ANSI color codes and highlighting functions
for displaying adversarial URL modifications in the terminal.
"""

import sys
from urllib.parse import urlparse


class Colors:
    """ANSI color codes for terminal output."""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    RESET = '\033[0m'


def supports_color() -> bool:
    """Check if the terminal supports ANSI colors."""
    if not hasattr(sys.stdout, 'isatty'):
        return False
    if not sys.stdout.isatty():
        return False
    return True


def highlight_differences(original: str, modified: str, use_color: bool = True) -> str:
    """
    Create a string with modified characters highlighted.
    
    Handles strings of different lengths (for typosquatting).
    
    Args:
        original: Original string
        modified: Modified string
        use_color: Whether to use ANSI colors
        
    Returns:
        String with differences highlighted in red
    """
    if not use_color:
        return modified
    
    result = []
    min_len = min(len(original), len(modified))
    
    # Find first difference
    first_diff = 0
    for i in range(min_len):
        if original[i] != modified[i]:
            first_diff = i
            break
    else:
        first_diff = min_len
    
    # Add unchanged prefix
    result.append(modified[:first_diff])
    
    # Highlight the different part
    if len(modified) > len(original):
        # Insertion case
        diff_len = len(modified) - len(original) + 1
        result.append(f"{Colors.RED}{Colors.BOLD}{modified[first_diff:first_diff + diff_len]}{Colors.RESET}")
        result.append(modified[first_diff + diff_len:])
    elif len(modified) < len(original):
        # Deletion case
        if first_diff < len(modified):
            result.append(f"{Colors.YELLOW}{Colors.BOLD}[deleted]{Colors.RESET}")
            result.append(modified[first_diff:])
        else:
            result.append(f"{Colors.YELLOW}{Colors.BOLD}[deleted]{Colors.RESET}")
    else:
        # Same length - highlight changed chars
        for i in range(first_diff, len(modified)):
            if i < len(original) and original[i] != modified[i]:
                result.append(f"{Colors.RED}{Colors.BOLD}{modified[i]}{Colors.RESET}")
            else:
                result.append(modified[i])
    
    return ''.join(result)


def highlight_injected_domain(url: str, original_domain: str, use_color: bool = True) -> str:
    """
    Highlight only the injected/different parts in a subdomain injection URL.
    
    Args:
        url: The modified URL with injected domain
        original_domain: The original legitimate domain
        use_color: Whether to use ANSI colors
        
    Returns:
        URL string with only the different parts highlighted
        
    Examples:
        original: example.com
        example.evil.com → example[.evil].com (highlights ".evil")
        example-com.evil.com → example[-com.evil].com (highlights "-com.evil")
    """
    if not use_color:
        return url
    
    parsed = urlparse(url)
    new_domain = parsed.netloc
    
    # Find where the domain starts in the URL
    domain_start = url.find(new_domain)
    if domain_start == -1:
        return url
    
    # Get the original domain name (without TLD)
    orig_parts = original_domain.split('.')
    orig_name = orig_parts[0] if orig_parts else original_domain
    orig_tld = '.' + orig_parts[-1] if len(orig_parts) > 1 else ''
    
    # Find common prefix (the legitimate domain name that was injected)
    common_prefix_len = 0
    for i, char in enumerate(new_domain):
        if i < len(orig_name) and char == orig_name[i]:
            common_prefix_len += 1
        else:
            break
    
    # Find common suffix (usually the TLD like .com)
    common_suffix_len = 0
    for i in range(1, min(len(new_domain), len(orig_tld)) + 1):
        if new_domain[-i] == orig_tld[-i]:
            common_suffix_len += 1
        else:
            break
    
    # Build the highlighted domain
    if common_prefix_len > 0 or common_suffix_len > 0:
        prefix = new_domain[:common_prefix_len]
        
        if common_suffix_len > 0:
            suffix = new_domain[-common_suffix_len:]
            middle = new_domain[common_prefix_len:-common_suffix_len]
        else:
            suffix = ""
            middle = new_domain[common_prefix_len:]
        
        if middle:
            highlighted_domain = f"{prefix}{Colors.RED}{Colors.BOLD}{middle}{Colors.RESET}{suffix}"
        else:
            highlighted_domain = new_domain
    else:
        # No common parts, highlight everything
        highlighted_domain = f"{Colors.RED}{Colors.BOLD}{new_domain}{Colors.RESET}"
    
    before = url[:domain_start]
    after = url[domain_start + len(new_domain):]
    
    return f"{before}{highlighted_domain}{after}"


def highlight_padding_params(url: str, original_url: str, use_color: bool = True) -> str:
    """
    Highlight the added parameters in a padded URL.
    
    Args:
        url: The padded URL with added parameters
        original_url: The original URL
        use_color: Whether to use ANSI colors
        
    Returns:
        URL with added parameters highlighted
    """
    if not use_color:
        return url
    
    # Find where the query string starts
    if '?' not in original_url:
        # Original had no params, highlight everything after ?
        if '?' in url:
            idx = url.index('?')
            return f"{url[:idx]}{Colors.RED}{Colors.BOLD}{url[idx:]}{Colors.RESET}"
    else:
        # Original had params, find the new ones
        orig_idx = original_url.index('?')
        orig_params = original_url[orig_idx:]
        
        if '?' in url:
            idx = url.index('?')
            new_params = url[idx:]
            
            # Highlight the added portion
            if new_params.startswith(orig_params):
                # Original params preserved at start
                added = new_params[len(orig_params):]
                return f"{url[:idx]}{orig_params}{Colors.RED}{Colors.BOLD}{added}{Colors.RESET}"
            else:
                # All params are new/reorganized
                return f"{url[:idx]}{Colors.RED}{Colors.BOLD}{new_params}{Colors.RESET}"
    
    return url


def highlight_composite_diff(original: str, modified: str, use_color: bool = True) -> str:
    """
    Highlight all differences between original and modified URL.
    
    Works for composite attacks where multiple changes may have occurred.
    
    Args:
        original: Original URL
        modified: Modified URL after composite attack
        use_color: Whether to use ANSI colors
        
    Returns:
        String with all differences highlighted
    """
    if not use_color:
        return modified
    
    result = []
    min_len = min(len(original), len(modified))
    i = 0
    
    while i < min_len:
        if original[i] == modified[i]:
            result.append(modified[i])
            i += 1
        else:
            # Find the extent of the difference
            diff_start = i
            j = i
            while j < min_len and original[j] != modified[j]:
                j += 1
            
            # Highlight the different portion
            diff_portion = modified[diff_start:j]
            result.append(f"{Colors.RED}{Colors.BOLD}{diff_portion}{Colors.RESET}")
            i = j
    
    # Handle any remaining characters in modified (additions)
    if len(modified) > min_len:
        remaining = modified[min_len:]
        result.append(f"{Colors.RED}{Colors.BOLD}{remaining}{Colors.RESET}")
    
    return ''.join(result)
