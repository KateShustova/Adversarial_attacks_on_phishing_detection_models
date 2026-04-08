"""
Typosquatting Attack Implementation

This module implements adversarial attacks on URLs by introducing typos
that are hard to notice for humans. These include:
- Character duplication (google → gooogle)
- Character omission (google → gogle)
- Adjacent character swaps (google → googel)
- Wrong key adjacency (google → googke)

Reference: This is part of diploma work on analyzing ML/DL robustness
against adversarial attacks for phishing detection.
"""

import random
from enum import Enum
from urllib.parse import urlparse
from typing import List, Dict, Set, Optional, Tuple

# QWERTY keyboard layout for adjacent key typos
KEYBOARD_ADJACENT: Dict[str, List[str]] = {
    'q': ['w', 'a', 's'],
    'w': ['q', 'e', 'a', 's', 'd'],
    'e': ['w', 'r', 's', 'd', 'f'],
    'r': ['e', 't', 'd', 'f', 'g'],
    't': ['r', 'y', 'f', 'g', 'h'],
    'y': ['t', 'u', 'g', 'h', 'j'],
    'u': ['y', 'i', 'h', 'j', 'k'],
    'i': ['u', 'o', 'j', 'k', 'l'],
    'o': ['i', 'p', 'k', 'l'],
    'p': ['o', 'l'],
    'a': ['q', 'w', 's', 'z'],
    's': ['q', 'w', 'e', 'a', 'd', 'z', 'x'],
    'd': ['w', 'e', 'r', 's', 'f', 'x', 'c'],
    'f': ['e', 'r', 't', 'd', 'g', 'c', 'v'],
    'g': ['r', 't', 'y', 'f', 'h', 'v', 'b'],
    'h': ['t', 'y', 'u', 'g', 'j', 'b', 'n'],
    'j': ['y', 'u', 'i', 'h', 'k', 'n', 'm'],
    'k': ['u', 'i', 'o', 'j', 'l', 'm'],
    'l': ['i', 'o', 'p', 'k'],
    'z': ['a', 's', 'x'],
    'x': ['z', 's', 'd', 'c'],
    'c': ['x', 'd', 'f', 'v'],
    'v': ['c', 'f', 'g', 'b'],
    'b': ['v', 'g', 'h', 'n'],
    'n': ['b', 'h', 'j', 'm'],
    'm': ['n', 'j', 'k'],
    '1': ['2', 'q'],
    '2': ['1', '3', 'q', 'w'],
    '3': ['2', '4', 'w', 'e'],
    '4': ['3', '5', 'e', 'r'],
    '5': ['4', '6', 'r', 't'],
    '6': ['5', '7', 't', 'y'],
    '7': ['6', '8', 'y', 'u'],
    '8': ['7', '9', 'u', 'i'],
    '9': ['8', '0', 'i', 'o'],
    '0': ['9', 'o', 'p'],
}


class TypoType(Enum):
    """Types of typosquatting modifications."""
    DUPLICATION = "duplication"      # google → gooogle
    OMISSION = "omission"            # google → gogle
    SWAP = "swap"                    # google → googel
    ADJACENT_KEY = "adjacent_key"    # google → googke
    ALL = "all"                      # All types combined


class TyposquattingAttack:
    """
    Generates adversarial URL variants using typosquatting techniques.
    
    Creates domains with common typos that are hard to notice:
    - Character duplication
    - Character omission (deletion)
    - Adjacent character swaps
    - Wrong adjacent key on keyboard
    
    Attributes:
        url: Original URL to attack
        count: Number of distinct modified URLs to generate
        typo_types: Types of typos to apply
    """
    
    def __init__(
        self,
        url: str,
        count: int = 10,
        typo_types: Optional[List[TypoType]] = None,
        domain_depth: Optional[int] = None,
        seed: Optional[int] = None
    ):
        """
        Initialize the typosquatting attack.
        
        Args:
            url: Target URL to generate adversarial variants for
            count: Number of distinct modified URLs to return
            typo_types: List of typo types to apply. Default: all types
            domain_depth: Number of domain levels to target from left.
                         None = all levels, 1 = first level only, etc.
            seed: Random seed for reproducibility
        """
        self.url = url
        self.count = count
        self.domain_depth = domain_depth
        
        if typo_types is None:
            self.typo_types = [
                TypoType.DUPLICATION,
                TypoType.OMISSION,
                TypoType.SWAP,
                TypoType.ADJACENT_KEY
            ]
        elif TypoType.ALL in typo_types:
            self.typo_types = [
                TypoType.DUPLICATION,
                TypoType.OMISSION,
                TypoType.SWAP,
                TypoType.ADJACENT_KEY
            ]
        else:
            self.typo_types = typo_types
        
        if seed is not None:
            random.seed(seed)
        
        self._parsed_url = urlparse(url)
        self._domain = self._parsed_url.netloc
        self._domain_start = url.find(self._domain)
        self._target_range = self._get_target_range()
    
    def _get_target_range(self) -> Tuple[int, int]:
        """Get the character range to target based on domain_depth."""
        if self._domain_start == -1:
            return (0, len(self.url))
        
        domain = self._domain
        domain_start = self._domain_start
        
        if self.domain_depth is None or self.domain_depth <= 0:
            return (domain_start, domain_start + len(domain))
        
        parts = domain.split('.')
        if self.domain_depth >= len(parts):
            return (domain_start, domain_start + len(domain))
        
        target_parts = parts[:self.domain_depth]
        target_domain = '.'.join(target_parts)
        
        return (domain_start, domain_start + len(target_domain))
    
    def _get_target_string(self) -> str:
        """Get the target portion of the URL for modification."""
        start, end = self._target_range
        return self.url[start:end]
    
    def _apply_modification(self, target: str, position: int, mod_type: TypoType) -> Optional[str]:
        """
        Apply a single typo modification at the given position.
        
        Returns None if modification is not possible at this position.
        """
        if position < 0 or position >= len(target):
            return None
        
        char = target[position]
        
        # Skip dots and special characters
        if char in './-_:':
            return None
        
        if mod_type == TypoType.DUPLICATION:
            # Duplicate the character: google → gooogle
            return target[:position] + char + target[position:]
        
        elif mod_type == TypoType.OMISSION:
            # Remove the character: google → gogle
            if len(target) <= 1:
                return None
            return target[:position] + target[position + 1:]
        
        elif mod_type == TypoType.SWAP:
            # Swap with next character: google → googel
            if position >= len(target) - 1:
                return None
            next_char = target[position + 1]
            if next_char in './-_:':
                return None
            chars = list(target)
            chars[position], chars[position + 1] = chars[position + 1], chars[position]
            return ''.join(chars)
        
        elif mod_type == TypoType.ADJACENT_KEY:
            # Replace with adjacent keyboard key: google → googke
            char_lower = char.lower()
            if char_lower not in KEYBOARD_ADJACENT:
                return None
            adjacent = random.choice(KEYBOARD_ADJACENT[char_lower])
            # Preserve case
            if char.isupper():
                adjacent = adjacent.upper()
            return target[:position] + adjacent + target[position + 1:]
        
        return None
    
    def _generate_single_variant(self) -> Optional[str]:
        """Generate a single typosquatting variant."""
        target = self._get_target_string()
        start, _ = self._target_range
        
        # Choose random typo type and position
        typo_type = random.choice(self.typo_types)
        
        # Get valid positions (excluding dots and special chars)
        valid_positions = [
            i for i, c in enumerate(target)
            if c not in './-_:'
        ]
        
        if not valid_positions:
            return None
        
        # For swap, exclude last position
        if typo_type == TypoType.SWAP:
            valid_positions = [
                p for p in valid_positions
                if p < len(target) - 1 and target[p + 1] not in './-_:'
            ]
        
        if not valid_positions:
            return None
        
        position = random.choice(valid_positions)
        modified_target = self._apply_modification(target, position, typo_type)
        
        if modified_target is None:
            return None
        
        # Reconstruct the full URL
        return self.url[:start] + modified_target + self.url[start + len(target):]
    
    def generate(self) -> List[str]:
        """
        Generate adversarial URL variants using typosquatting.
        
        Returns:
            List of distinct modified URLs with typos
        """
        generated_urls: Set[str] = set()
        attempts = 0
        max_attempts = self.count * 100
        
        while len(generated_urls) < self.count and attempts < max_attempts:
            attempts += 1
            
            variant = self._generate_single_variant()
            if variant and variant != self.url:
                generated_urls.add(variant)
        
        return list(generated_urls)
    
    def generate_by_type(self) -> Dict[str, List[str]]:
        """
        Generate variants organized by typo type.
        
        Returns:
            Dictionary mapping typo type to list of variants
        """
        results: Dict[str, List[str]] = {}
        
        for typo_type in self.typo_types:
            variants: Set[str] = set()
            target = self._get_target_string()
            start, _ = self._target_range
            
            for position in range(len(target)):
                modified = self._apply_modification(target, position, typo_type)
                if modified and modified != target:
                    full_url = self.url[:start] + modified + self.url[start + len(target):]
                    if full_url != self.url:
                        variants.add(full_url)
            
            results[typo_type.value] = list(variants)
        
        return results
    
    def generate_exhaustive(self) -> List[Tuple[str, str, int]]:
        """
        Generate all possible typosquatting variants.
        
        Returns:
            List of tuples (modified_url, typo_type, position)
        """
        results: List[Tuple[str, str, int]] = []
        seen: Set[str] = set()
        target = self._get_target_string()
        start, _ = self._target_range
        
        for typo_type in self.typo_types:
            for position in range(len(target)):
                modified = self._apply_modification(target, position, typo_type)
                if modified and modified != target:
                    full_url = self.url[:start] + modified + self.url[start + len(target):]
                    if full_url != self.url and full_url not in seen:
                        seen.add(full_url)
                        results.append((full_url, typo_type.value, position))
        
        return results
    
    def get_attack_info(self) -> Dict:
        """
        Get detailed information about the attack configuration.
        
        Returns:
            Dictionary with attack parameters and statistics
        """
        by_type = self.generate_by_type()
        
        return {
            'original_url': self.url,
            'parsed_domain': self._domain,
            'target_portion': self._get_target_string(),
            'domain_depth': self.domain_depth,
            'typo_types': [t.value for t in self.typo_types],
            'requested_variants': self.count,
            'variants_by_type': {
                typo_type: len(variants)
                for typo_type, variants in by_type.items()
            },
            'total_possible_variants': sum(len(v) for v in by_type.values()),
        }


def typosquat_url(
    url: str,
    count: int = 10,
    typo_types: Optional[List[str]] = None,
    domain_depth: Optional[int] = None,
    seed: Optional[int] = None
) -> List[str]:
    """
    Convenience function to generate typosquatting URL variants.
    
    Args:
        url: Target URL to attack
        count: Number of variants to generate
        typo_types: List of typo types: "duplication", "omission", "swap", "adjacent_key", "all"
        domain_depth: Domain levels to target from left (None = all)
        seed: Random seed for reproducibility
        
    Returns:
        List of adversarial URL variants
        
    Example:
        >>> variants = typosquat_url("https://google.com/login", count=5)
        >>> for v in variants:
        ...     print(v)
    """
    type_map = {
        "duplication": TypoType.DUPLICATION,
        "omission": TypoType.OMISSION,
        "swap": TypoType.SWAP,
        "adjacent_key": TypoType.ADJACENT_KEY,
        "all": TypoType.ALL,
    }
    
    parsed_types = None
    if typo_types:
        parsed_types = [type_map.get(t.lower(), TypoType.ALL) for t in typo_types]
    
    attacker = TyposquattingAttack(
        url=url,
        count=count,
        typo_types=parsed_types,
        domain_depth=domain_depth,
        seed=seed
    )
    return attacker.generate()


def typosquat_url_exhaustive(
    url: str,
    typo_types: Optional[List[str]] = None,
    domain_depth: Optional[int] = None
) -> Dict[str, List[str]]:
    """
    Generate all possible typosquatting variants organized by type.
    
    Args:
        url: Target URL to attack
        typo_types: List of typo types to include
        domain_depth: Domain levels to target from left (None = all)
        
    Returns:
        Dictionary mapping typo type to list of all possible variants
    """
    type_map = {
        "duplication": TypoType.DUPLICATION,
        "omission": TypoType.OMISSION,
        "swap": TypoType.SWAP,
        "adjacent_key": TypoType.ADJACENT_KEY,
        "all": TypoType.ALL,
    }
    
    parsed_types = None
    if typo_types:
        parsed_types = [type_map.get(t.lower(), TypoType.ALL) for t in typo_types]
    
    attacker = TyposquattingAttack(
        url=url,
        count=0,
        typo_types=parsed_types,
        domain_depth=domain_depth
    )
    return attacker.generate_by_type()
