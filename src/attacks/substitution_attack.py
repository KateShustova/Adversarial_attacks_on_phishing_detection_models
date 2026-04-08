"""
Substitution Attack (Homograph Attack) Implementation

This module implements adversarial attacks on URLs by substituting characters
with visually similar characters from other alphabets (primarily Cyrillic).
These attacks are designed to evade ML/DL phishing detection systems while
remaining difficult for humans to detect.

Reference: This is part of diploma work on analyzing ML/DL robustness
against adversarial attacks for phishing detection.
"""

import random
import itertools
from urllib.parse import urlparse
from typing import Iterator, Optional, List, Dict, Tuple, Set

from .homoglyphs import (
    HOMOGLYPH_MAP,
    CYRILLIC_PRIORITY,
    VisualSimilarity,
    get_homoglyphs_for_char,
    get_substitutable_chars,
)


class SubstitutionAttack:
    """
    Generates adversarial URL variants using homoglyph substitution.
    
    The attack replaces characters in URLs with visually similar characters
    from different Unicode scripts (e.g., Latin 'a' -> Cyrillic 'а').
    
    Attributes:
        url: Original URL to attack
        substitution_coefficient: Fraction of substitutable chars to modify (0.0-1.0)
        count: Number of distinct modified URLs to generate
        visual_similarity: Quality level of substitutions (high/medium/low)
        prioritize_cyrillic: Whether to prefer Cyrillic substitutions
    """
    
    def __init__(
        self,
        url: str,
        count: int = 10,
        substitution_coefficient: float = 0.3,
        visual_similarity: str = "high",
        prioritize_cyrillic: bool = True,
        seed: Optional[int] = None
    ):
        """
        Initialize the substitution attack.
        
        Args:
            url: Target URL to generate adversarial variants for
            count: Number of distinct modified URLs to return
            substitution_coefficient: Fraction of characters to substitute (0.0-1.0)
                                     0.1 = 10% of substitutable chars modified
                                     0.5 = 50% of substitutable chars modified
                                     1.0 = all substitutable chars modified
            visual_similarity: Quality of visual similarity for substitutions:
                - "high": Only near-identical characters (hardest to detect)
                - "medium": Include moderately similar characters
                - "low": Use all available substitutions (easiest to detect)
            prioritize_cyrillic: Prefer Cyrillic lookalikes (harder to detect)
            seed: Random seed for reproducibility
        """
        self.url = url
        self.count = count
        self.substitution_coefficient = max(0.0, min(1.0, substitution_coefficient))
        self.prioritize_cyrillic = prioritize_cyrillic
        
        # Parse visual similarity level
        similarity_map = {
            "high": VisualSimilarity.HIGH,
            "medium": VisualSimilarity.MEDIUM,
            "low": VisualSimilarity.LOW,
        }
        if isinstance(visual_similarity, VisualSimilarity):
            self.visual_similarity = visual_similarity
        else:
            self.visual_similarity = similarity_map.get(
                visual_similarity.lower(), VisualSimilarity.HIGH
            )
        
        if seed is not None:
            random.seed(seed)
        
        self._parsed_url = urlparse(url)
        self._substitutable_positions = self._find_substitutable_positions()
    
    def _find_substitutable_positions(self) -> List[Tuple[int, str, List[str]]]:
        """
        Find all positions in URL where substitution is possible.
        
        Returns:
            List of tuples (position, original_char, list_of_homoglyphs)
        """
        positions = []
        for i, char in enumerate(self.url):
            homoglyphs = get_homoglyphs_for_char(
                char,
                similarity=self.visual_similarity,
                prioritize_cyrillic=self.prioritize_cyrillic
            )
            if homoglyphs:
                positions.append((i, char, homoglyphs))
        return positions
    
    def _calculate_substitution_count(self) -> int:
        """Calculate how many characters to substitute based on coefficient."""
        total_substitutable = len(self._substitutable_positions)
        if total_substitutable == 0:
            return 0
        
        count = max(1, int(total_substitutable * self.substitution_coefficient))
        return min(count, total_substitutable)
    
    def _apply_substitutions(
        self,
        positions_to_substitute: List[Tuple[int, str, List[str]]],
        homoglyph_indices: List[int]
    ) -> str:
        """
        Apply substitutions at specified positions.
        
        Args:
            positions_to_substitute: List of (position, original_char, homoglyphs)
            homoglyph_indices: Which homoglyph to use at each position
            
        Returns:
            Modified URL string
        """
        url_chars = list(self.url)
        
        for (pos, _, homoglyphs), idx in zip(positions_to_substitute, homoglyph_indices):
            homoglyph_idx = idx % len(homoglyphs)
            url_chars[pos] = homoglyphs[homoglyph_idx]
        
        return ''.join(url_chars)
    
    def generate(self) -> List[str]:
        """
        Generate adversarial URL variants.
        
        Returns:
            List of distinct modified URLs with homoglyph substitutions
        """
        if not self._substitutable_positions:
            return []
        
        num_to_substitute = self._calculate_substitution_count()
        generated_urls: Set[str] = set()
        attempts = 0
        max_attempts = self.count * 100
        
        while len(generated_urls) < self.count and attempts < max_attempts:
            attempts += 1
            
            selected_positions = random.sample(
                self._substitutable_positions,
                min(num_to_substitute, len(self._substitutable_positions))
            )
            
            homoglyph_choices = [
                random.randint(0, len(pos[2]) - 1) for pos in selected_positions
            ]
            
            modified_url = self._apply_substitutions(selected_positions, homoglyph_choices)
            
            if modified_url != self.url:
                generated_urls.add(modified_url)
        
        return list(generated_urls)
    
    def generate_exhaustive(self, max_results: Optional[int] = None) -> Iterator[str]:
        """
        Generate all possible URL variants systematically.
        
        This generator yields all unique combinations of substitutions.
        Use with caution as the number of combinations can be very large.
        
        Args:
            max_results: Maximum number of results to yield (None for unlimited)
            
        Yields:
            Modified URL strings
        """
        if not self._substitutable_positions:
            return
        
        num_to_substitute = self._calculate_substitution_count()
        seen: Set[str] = set()
        count = 0
        
        for positions in itertools.combinations(
            self._substitutable_positions, num_to_substitute
        ):
            homoglyph_options = [range(len(pos[2])) for pos in positions]
            
            for homoglyph_choices in itertools.product(*homoglyph_options):
                modified_url = self._apply_substitutions(
                    list(positions), list(homoglyph_choices)
                )
                
                if modified_url != self.url and modified_url not in seen:
                    seen.add(modified_url)
                    yield modified_url
                    count += 1
                    
                    if max_results and count >= max_results:
                        return
    
    def _get_domain_parts_range(
        self,
        domain: str,
        domain_start: int,
        depth: Optional[int] = None
    ) -> Tuple[int, int]:
        """
        Calculate the character range for domain parts up to specified depth.
        
        Args:
            domain: The domain string (e.g., "login.paypal.com")
            domain_start: Starting position of domain in URL
            depth: Number of domain parts from left to include (None = all)
                   e.g., for "login.paypal.com": depth=1 -> "login",
                   depth=2 -> "login.paypal"
        
        Returns:
            Tuple of (start_position, end_position) in the URL
        """
        if depth is None or depth <= 0:
            return (domain_start, domain_start + len(domain))
        
        parts = domain.split('.')
        if depth >= len(parts):
            return (domain_start, domain_start + len(domain))
        
        target_parts = parts[:depth]
        target_domain = '.'.join(target_parts)
        
        return (domain_start, domain_start + len(target_domain))
    
    def generate_targeted(
        self,
        target_domain_only: bool = True,
        domain_depth: Optional[int] = None
    ) -> List[str]:
        """
        Generate variants focusing on the domain part of the URL.
        
        Attacks on the domain are more effective for phishing as they
        create lookalike domains (IDN homograph attack).
        
        Args:
            target_domain_only: If True, only substitute in domain part
            domain_depth: Number of domain levels to target from left to right.
                         None or 0 = all levels (e.g., "login.paypal.com")
                         1 = first level only (e.g., "login" in "login.paypal.com")
                         2 = first two levels (e.g., "login.paypal")
                         This is useful because TLDs (.com, .org) are hard to spoof.
            
        Returns:
            List of modified URLs
            
        Example:
            For URL "https://login.paypal.com/signin":
            - domain_depth=None: modify any char in "login.paypal.com"
            - domain_depth=1: modify only chars in "login"
            - domain_depth=2: modify chars in "login.paypal"
        """
        domain = self._parsed_url.netloc
        domain_start = self.url.find(domain)
        
        if domain_start == -1:
            return self.generate()
        
        target_start, target_end = self._get_domain_parts_range(
            domain, domain_start, domain_depth
        )
        
        domain_positions = [
            pos for pos in self._substitutable_positions
            if target_start <= pos[0] < target_end
        ]
        
        if not domain_positions:
            return []
        
        num_to_substitute = max(1, int(len(domain_positions) * self.substitution_coefficient))
        generated_urls: Set[str] = set()
        attempts = 0
        max_attempts = self.count * 100
        
        while len(generated_urls) < self.count and attempts < max_attempts:
            attempts += 1
            
            selected = random.sample(
                domain_positions,
                min(num_to_substitute, len(domain_positions))
            )
            homoglyph_choices = [random.randint(0, len(p[2]) - 1) for p in selected]
            
            modified = self._apply_substitutions(selected, homoglyph_choices)
            if modified != self.url:
                generated_urls.add(modified)
        
        return list(generated_urls)
    
    def get_attack_info(self) -> Dict:
        """
        Get detailed information about the attack configuration.
        
        Returns:
            Dictionary with attack parameters and statistics
        """
        return {
            'original_url': self.url,
            'parsed_domain': self._parsed_url.netloc,
            'total_chars': len(self.url),
            'substitutable_chars': len(self._substitutable_positions),
            'chars_to_substitute': self._calculate_substitution_count(),
            'substitution_coefficient': self.substitution_coefficient,
            'visual_similarity': self.visual_similarity.value,
            'requested_variants': self.count,
            'substitutable_positions': [
                {
                    'position': pos,
                    'char': char,
                    'homoglyphs': homoglyphs,
                    'homoglyph_codepoints': [f'U+{ord(h):04X}' for h in homoglyphs]
                }
                for pos, char, homoglyphs in self._substitutable_positions
            ]
        }


def attack_url(
    url: str,
    count: int = 10,
    substitution_coefficient: float = 0.3,
    visual_similarity: str = "high",
    prioritize_cyrillic: bool = True,
    seed: Optional[int] = None
) -> List[str]:
    """
    Convenience function to generate adversarial URL variants.
    
    Args:
        url: Target URL to attack
        count: Number of variants to generate
        substitution_coefficient: Fraction of chars to substitute (0.0-1.0)
        visual_similarity: Quality of substitutions ("high", "medium", "low")
            - "high": Near-identical characters only (hardest to detect)
            - "medium": Include moderately similar characters
            - "low": All available substitutions
        prioritize_cyrillic: Prefer Cyrillic substitutions
        seed: Random seed for reproducibility
        
    Returns:
        List of adversarial URL variants
        
    Example:
        >>> variants = attack_url("https://google.com/login", count=5, visual_similarity="high")
        >>> for v in variants:
        ...     print(v)
    """
    attacker = SubstitutionAttack(
        url=url,
        count=count,
        substitution_coefficient=substitution_coefficient,
        visual_similarity=visual_similarity,
        prioritize_cyrillic=prioritize_cyrillic,
        seed=seed
    )
    return attacker.generate()


def attack_url_domain(
    url: str,
    count: int = 10,
    substitution_coefficient: float = 0.5,
    visual_similarity: str = "high",
    domain_depth: Optional[int] = None,
    seed: Optional[int] = None
) -> List[str]:
    """
    Generate adversarial variants targeting only the domain portion.
    
    This creates IDN homograph attack variants which are particularly
    effective for phishing.
    
    Args:
        url: Target URL
        count: Number of variants
        substitution_coefficient: Fraction of domain chars to substitute
        visual_similarity: Quality of substitutions ("high", "medium", "low")
        domain_depth: Number of domain levels to target from left to right.
                     None = all levels, 1 = first level only, etc.
                     Example for "login.paypal.com": depth=1 targets only "login"
        seed: Random seed
        
    Returns:
        List of adversarial URL variants with modified domains
    """
    attacker = SubstitutionAttack(
        url=url,
        count=count,
        substitution_coefficient=substitution_coefficient,
        visual_similarity=visual_similarity,
        seed=seed
    )
    return attacker.generate_targeted(target_domain_only=True, domain_depth=domain_depth)
