"""
URL Length Padding Attack Implementation

This module implements adversarial attacks on URLs by adding many URL parameters
to pad the URL length. This can evade ML/DL phishing detection models that use
URL length or parameter count as features.

Classical ML models (e.g., RandomForest) are particularly vulnerable to this attack.

Example: phish.com/login → phish.com/login?ref=abc123&id=xyz999&track=0001&sess=...

Reference: This is part of diploma work on analyzing ML/DL robustness
against adversarial attacks for phishing detection.
"""

import random
import string
from urllib.parse import urlparse, urlunparse, urlencode, parse_qs
from typing import List, Dict, Set, Optional, Tuple

# Common legitimate-looking parameter names
COMMON_PARAM_NAMES: List[str] = [
    # Tracking/Analytics
    "ref", "src", "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "fbclid", "gclid", "msclkid", "dclid", "twclid",
    "mc_cid", "mc_eid", "tracking_id", "track", "tracker",
    
    # Session/Auth
    "session", "sess", "sid", "ssid", "token", "auth", "key", "apikey",
    "access_token", "refresh_token", "jwt", "csrf", "nonce",
    
    # User/Account
    "user", "uid", "user_id", "account", "account_id", "customer_id",
    "client_id", "member_id", "profile", "username",
    
    # Content/Page
    "id", "page", "p", "post", "article", "content_id", "item", "product",
    "category", "cat", "tag", "type", "view", "action", "mode",
    
    # Search/Filter
    "q", "query", "search", "keyword", "filter", "sort", "order",
    "limit", "offset", "page_size", "per_page",
    
    # Time/Date
    "timestamp", "ts", "time", "date", "start", "end", "from", "to",
    "created", "updated", "expires",
    
    # Location/Language
    "lang", "language", "locale", "country", "region", "geo", "location",
    
    # Device/Platform
    "device", "platform", "os", "browser", "version", "app", "client",
    
    # Misc common
    "data", "info", "meta", "extra", "context", "state", "status",
    "callback", "redirect", "return_url", "next", "continue",
    "format", "output", "response_type", "scope",
]

# Prefixes for generating more parameter names
PARAM_PREFIXES: List[str] = [
    "x_", "X-", "_", "param_", "var_", "arg_", "opt_", "cfg_",
    "tmp_", "temp_", "cache_", "hash_", "sig_", "v_", "val_",
]

# Value patterns
VALUE_PATTERNS: List[str] = [
    "hex",      # a1b2c3d4
    "numeric",  # 123456789
    "alpha",    # abcdefgh
    "alnum",    # abc123def
    "uuid",     # 550e8400-e29b-41d4-a716-446655440000
    "base64",   # SGVsbG8gV29ybGQ=
    "timestamp", # 1609459200
]


class LengthPaddingAttack:
    """
    Generates adversarial URL variants by adding URL parameters.
    
    The attack pads the URL with many parameters to evade detection
    models that use URL length or structure as features.
    
    Attributes:
        url: Original URL to attack
        param_count: Number of parameters to add
        count: Number of distinct modified URLs to generate
    """
    
    def __init__(
        self,
        url: str,
        param_count: int = 10,
        count: int = 10,
        preserve_existing: bool = True,
        value_length: Tuple[int, int] = (6, 32),
        seed: Optional[int] = None
    ):
        """
        Initialize the length padding attack.
        
        Args:
            url: Target URL to generate adversarial variants for
            param_count: Number of URL parameters to add
            count: Number of distinct modified URLs to return
            preserve_existing: Keep existing URL parameters
            value_length: Min and max length for generated values
            seed: Random seed for reproducibility
        """
        self.url = url
        self.param_count = param_count
        self.count = count
        self.preserve_existing = preserve_existing
        self.value_length = value_length
        
        if seed is not None:
            random.seed(seed)
        
        self._parsed_url = urlparse(url)
        self._existing_params = parse_qs(self._parsed_url.query)
    
    def _generate_param_name(self, used_names: Set[str]) -> str:
        """Generate a unique parameter name."""
        # Try common names first
        available_common = [n for n in COMMON_PARAM_NAMES if n not in used_names]
        if available_common and random.random() < 0.7:
            return random.choice(available_common)
        
        # Generate a random name with prefix
        prefix = random.choice(PARAM_PREFIXES) if random.random() < 0.5 else ""
        
        # Random word-like name
        length = random.randint(3, 10)
        name = ''.join(random.choices(string.ascii_lowercase, k=length))
        
        full_name = f"{prefix}{name}"
        
        # Ensure uniqueness
        while full_name in used_names:
            suffix = random.randint(1, 99)
            full_name = f"{prefix}{name}{suffix}"
        
        return full_name
    
    def _generate_value(self, pattern: Optional[str] = None) -> str:
        """Generate a random parameter value."""
        if pattern is None:
            pattern = random.choice(VALUE_PATTERNS)
        
        min_len, max_len = self.value_length
        length = random.randint(min_len, max_len)
        
        if pattern == "hex":
            return ''.join(random.choices("0123456789abcdef", k=length))
        
        elif pattern == "numeric":
            return ''.join(random.choices(string.digits, k=length))
        
        elif pattern == "alpha":
            return ''.join(random.choices(string.ascii_lowercase, k=length))
        
        elif pattern == "alnum":
            return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))
        
        elif pattern == "uuid":
            # Generate UUID-like string
            parts = [
                ''.join(random.choices("0123456789abcdef", k=8)),
                ''.join(random.choices("0123456789abcdef", k=4)),
                ''.join(random.choices("0123456789abcdef", k=4)),
                ''.join(random.choices("0123456789abcdef", k=4)),
                ''.join(random.choices("0123456789abcdef", k=12)),
            ]
            return '-'.join(parts)
        
        elif pattern == "base64":
            # Generate base64-like string
            chars = string.ascii_letters + string.digits + "+/"
            result = ''.join(random.choices(chars, k=length))
            # Add padding
            padding = (4 - len(result) % 4) % 4
            return result + "=" * padding
        
        elif pattern == "timestamp":
            # Generate Unix timestamp (recent years)
            return str(random.randint(1577836800, 1735689600))
        
        else:
            return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))
    
    def _generate_params(self) -> Dict[str, str]:
        """Generate a set of random parameters."""
        params = {}
        used_names: Set[str] = set()
        
        # Add existing params if preserving
        if self.preserve_existing:
            for name, values in self._existing_params.items():
                params[name] = values[0] if values else ""
                used_names.add(name)
        
        # Generate new params
        for _ in range(self.param_count):
            name = self._generate_param_name(used_names)
            used_names.add(name)
            value = self._generate_value()
            params[name] = value
        
        return params
    
    def _build_url(self, params: Dict[str, str]) -> str:
        """Build a URL with the given parameters."""
        # Encode parameters
        query_string = urlencode(params)
        
        # Reconstruct URL
        new_url = urlunparse((
            self._parsed_url.scheme,
            self._parsed_url.netloc,
            self._parsed_url.path,
            self._parsed_url.params,
            query_string,
            self._parsed_url.fragment
        ))
        
        return new_url
    
    def generate(self) -> List[str]:
        """
        Generate adversarial URL variants with added parameters.
        
        Returns:
            List of distinct modified URLs with padding parameters
        """
        generated_urls: Set[str] = set()
        attempts = 0
        max_attempts = self.count * 10
        
        while len(generated_urls) < self.count and attempts < max_attempts:
            attempts += 1
            
            params = self._generate_params()
            new_url = self._build_url(params)
            
            if new_url != self.url:
                generated_urls.add(new_url)
        
        return list(generated_urls)
    
    def generate_progressive(self, step: int = 5) -> Dict[int, str]:
        """
        Generate variants with progressively increasing parameter counts.
        
        Useful for testing model sensitivity to URL length.
        
        Args:
            step: Increment step for parameter count
            
        Returns:
            Dictionary mapping param count to URL variant
        """
        results = {}
        
        for count in range(step, self.param_count + 1, step):
            original_count = self.param_count
            self.param_count = count
            
            params = self._generate_params()
            results[count] = self._build_url(params)
            
            self.param_count = original_count
        
        return results
    
    def generate_by_pattern(self) -> Dict[str, str]:
        """
        Generate variants using different value patterns.
        
        Returns:
            Dictionary mapping pattern name to URL variant
        """
        results = {}
        
        for pattern in VALUE_PATTERNS:
            params = {}
            used_names: Set[str] = set()
            
            if self.preserve_existing:
                for name, values in self._existing_params.items():
                    params[name] = values[0] if values else ""
                    used_names.add(name)
            
            for _ in range(self.param_count):
                name = self._generate_param_name(used_names)
                used_names.add(name)
                value = self._generate_value(pattern)
                params[name] = value
            
            results[pattern] = self._build_url(params)
        
        return results
    
    def get_attack_info(self) -> Dict:
        """
        Get detailed information about the attack configuration.
        
        Returns:
            Dictionary with attack parameters and statistics
        """
        sample_params = self._generate_params()
        sample_url = self._build_url(sample_params)
        
        return {
            'original_url': self.url,
            'original_length': len(self.url),
            'param_count': self.param_count,
            'existing_params': len(self._existing_params),
            'preserve_existing': self.preserve_existing,
            'value_length_range': self.value_length,
            'sample_padded_url': sample_url,
            'sample_padded_length': len(sample_url),
            'length_increase': len(sample_url) - len(self.url),
            'requested_variants': self.count,
        }


def pad_url(
    url: str,
    param_count: int = 10,
    count: int = 10,
    preserve_existing: bool = True,
    seed: Optional[int] = None
) -> List[str]:
    """
    Convenience function to generate length-padded URL variants.
    
    Args:
        url: Target URL to attack
        param_count: Number of parameters to add
        count: Number of variants to generate
        preserve_existing: Keep existing URL parameters
        seed: Random seed for reproducibility
        
    Returns:
        List of adversarial URL variants
        
    Example:
        >>> variants = pad_url("https://example.com/login", param_count=5)
        >>> print(variants[0])
        https://example.com/login?ref=abc123&uid=xyz789&...
    """
    attacker = LengthPaddingAttack(
        url=url,
        param_count=param_count,
        count=count,
        preserve_existing=preserve_existing,
        seed=seed
    )
    return attacker.generate()


def pad_url_progressive(
    url: str,
    max_params: int = 50,
    step: int = 10,
    seed: Optional[int] = None
) -> Dict[int, str]:
    """
    Generate URLs with progressively increasing parameter counts.
    
    Useful for testing model sensitivity to URL length.
    
    Args:
        url: Target URL
        max_params: Maximum number of parameters
        step: Increment step
        seed: Random seed
        
    Returns:
        Dictionary mapping param count to URL variant
    """
    attacker = LengthPaddingAttack(
        url=url,
        param_count=max_params,
        seed=seed
    )
    return attacker.generate_progressive(step=step)
