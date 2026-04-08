"""
Subdomain Injection Attack Implementation

This module implements adversarial attacks on URLs by injecting the legitimate
domain as a subdomain of a malicious domain. This makes phishing URLs appear
legitimate at first glance.

Example: google.com → google.secure-login.com

The attack exploits the fact that users often only check the beginning
of a URL for familiar domain names.

Reference: This is part of diploma work on analyzing ML/DL robustness
against adversarial attacks for phishing detection.
"""

import random
from urllib.parse import urlparse, urlunparse
from typing import List, Dict, Set, Optional, Tuple

# Common malicious-looking base domains patterns
# These are designed to look legitimate/trustworthy
MALICIOUS_BASE_DOMAINS: List[str] = [
    # Security-themed
    "secure-login.com",
    "secure-auth.com",
    "security-check.com",
    "ssl-secure.com",
    "verify-secure.com",
    "account-secure.com",
    "safe-login.com",
    "protected-access.com",
    
    # Service-themed
    "cloud-service.com",
    "web-service.net",
    "online-services.com",
    "app-services.net",
    "account-services.com",
    "user-services.net",
    
    # Authentication-themed
    "login-verify.com",
    "auth-portal.com",
    "signin-page.com",
    "account-verify.net",
    "identity-check.com",
    "auth-gateway.com",
    
    # Support-themed
    "support-center.com",
    "help-center.net",
    "customer-support.com",
    "tech-support.net",
    
    # Update-themed
    "update-center.com",
    "security-update.com",
    "system-update.net",
    
    # Generic professional
    "portal-access.com",
    "web-portal.net",
    "access-portal.com",
    "client-portal.com",
    "member-access.com",
]

# Domain-specific malicious bases (keyed by common legitimate domains)
TARGETED_BASES: Dict[str, List[str]] = {
    "google": [
        "docs-drive.com", "mail-inbox.com", "account-settings.com",
        "drive-share.com", "photos-backup.com", "meet-conference.com",
    ],
    "facebook": [
        "messenger-chat.com", "social-login.com", "fb-secure.com",
        "meta-verify.com", "profile-settings.com",
    ],
    "apple": [
        "icloud-login.com", "itunes-billing.com", "appstore-verify.com",
        "apple-id-secure.com", "device-support.com",
    ],
    "microsoft": [
        "office-365.net", "outlook-mail.com", "azure-portal.net",
        "teams-meeting.com", "onedrive-share.com",
    ],
    "amazon": [
        "prime-account.com", "aws-console.net", "order-tracking.com",
        "seller-central.net", "kindle-store.com",
    ],
    "paypal": [
        "payment-secure.com", "billing-center.com", "transfer-money.net",
        "checkout-secure.com", "invoice-pay.com",
    ],
    "netflix": [
        "streaming-account.com", "subscription-billing.com",
        "watch-unlimited.com", "profile-manage.com",
    ],
    "bank": [
        "online-banking.net", "secure-banking.com", "account-alert.com",
        "card-services.com", "banking-portal.net",
    ],
}

# TLDs that look trustworthy
TRUSTED_TLDS: List[str] = [
    ".com", ".net", ".org", ".io", ".co", ".app", ".dev", ".cloud",
]


class SubdomainInjectionAttack:
    """
    Generates adversarial URL variants using subdomain injection.
    
    The attack injects the legitimate domain as a subdomain of a
    malicious domain, making phishing URLs appear legitimate.
    
    Example: https://google.com/login → https://google.secure-auth.com/login
    
    Attributes:
        url: Original URL to attack
        count: Number of distinct modified URLs to generate
    """
    
    def __init__(
        self,
        url: str,
        count: int = 10,
        use_targeted_bases: bool = True,
        custom_bases: Optional[List[str]] = None,
        seed: Optional[int] = None
    ):
        """
        Initialize the subdomain injection attack.
        
        Args:
            url: Target URL to generate adversarial variants for
            count: Number of distinct modified URLs to return
            use_targeted_bases: Use domain-specific malicious bases when available
            custom_bases: Custom list of malicious base domains to use
            seed: Random seed for reproducibility
        """
        self.url = url
        self.count = count
        self.use_targeted_bases = use_targeted_bases
        self.custom_bases = custom_bases or []
        
        if seed is not None:
            random.seed(seed)
        
        self._parsed_url = urlparse(url)
        self._domain = self._parsed_url.netloc
        self._domain_parts = self._parse_domain()
    
    def _parse_domain(self) -> Dict[str, str]:
        """Parse domain into components."""
        domain = self._domain
        
        # Remove port if present
        if ':' in domain:
            domain, port = domain.rsplit(':', 1)
        else:
            port = None
        
        # Split domain parts
        parts = domain.split('.')
        
        if len(parts) >= 2:
            tld = '.' + parts[-1]
            sld = parts[-2]  # Second-level domain
            subdomains = parts[:-2] if len(parts) > 2 else []
        else:
            tld = ''
            sld = domain
            subdomains = []
        
        return {
            'full': domain,
            'tld': tld,
            'sld': sld,
            'subdomains': subdomains,
            'port': port,
            'name': sld,  # Main identifiable name
        }
    
    def _get_malicious_bases(self) -> List[str]:
        """Get list of malicious base domains to use."""
        # If custom bases provided, use ONLY those
        if self.custom_bases:
            return self.custom_bases.copy()
        
        bases = []
        
        # Add targeted bases if available
        if self.use_targeted_bases:
            domain_name = self._domain_parts['name'].lower()
            for key, targeted in TARGETED_BASES.items():
                if key in domain_name or domain_name in key:
                    bases.extend(targeted)
        
        # Add generic malicious bases
        bases.extend(MALICIOUS_BASE_DOMAINS)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_bases = []
        for base in bases:
            if base not in seen:
                seen.add(base)
                unique_bases.append(base)
        
        return unique_bases
    
    def _create_injected_domain(
        self,
        malicious_base: str,
        injection_style: str = "full"
    ) -> str:
        """
        Create a new domain with the legitimate domain injected as subdomain.
        
        Args:
            malicious_base: The malicious base domain
            injection_style: How to inject the legitimate domain:
                - "full": Use full domain (google.com.malicious.com)
                - "name": Use only the name (google.malicious.com)
                - "hyphenated": Use hyphenated version (google-com.malicious.com)
        """
        domain_parts = self._domain_parts
        
        if injection_style == "full":
            # google.com → google.com.secure-login.com
            injected = domain_parts['full'].replace('.', '-')
            return f"{injected}.{malicious_base}"
        
        elif injection_style == "name":
            # google.com → google.secure-login.com
            return f"{domain_parts['name']}.{malicious_base}"
        
        elif injection_style == "hyphenated":
            # google.com → google-com.secure-login.com
            hyphenated = domain_parts['full'].replace('.', '-')
            return f"{hyphenated}.{malicious_base}"
        
        elif injection_style == "with_subdomains":
            # Include original subdomains: mail.google.com → mail.google.secure-login.com
            subdomains = domain_parts['subdomains']
            name = domain_parts['name']
            if subdomains:
                prefix = '.'.join(subdomains) + '.'
            else:
                prefix = ''
            return f"{prefix}{name}.{malicious_base}"
        
        else:
            return f"{domain_parts['name']}.{malicious_base}"
    
    def _build_url(self, new_domain: str) -> str:
        """Build a new URL with the injected domain."""
        parsed = self._parsed_url
        
        # Add port back if it was present
        if self._domain_parts['port']:
            new_domain = f"{new_domain}:{self._domain_parts['port']}"
        
        # Reconstruct URL
        new_url = urlunparse((
            parsed.scheme,
            new_domain,
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment
        ))
        
        return new_url
    
    def generate(self) -> List[str]:
        """
        Generate adversarial URL variants using subdomain injection.
        
        Returns:
            List of distinct modified URLs with injected subdomains
        """
        malicious_bases = self._get_malicious_bases()
        injection_styles = ["name", "full", "hyphenated", "with_subdomains"]
        
        generated_urls: Set[str] = set()
        attempts = 0
        max_attempts = self.count * 10
        
        while len(generated_urls) < self.count and attempts < max_attempts:
            attempts += 1
            
            base = random.choice(malicious_bases)
            style = random.choice(injection_styles)
            
            new_domain = self._create_injected_domain(base, style)
            new_url = self._build_url(new_domain)
            
            if new_url != self.url:
                generated_urls.add(new_url)
        
        return list(generated_urls)
    
    def generate_all_styles(self) -> Dict[str, List[str]]:
        """
        Generate variants for each injection style.
        
        Returns:
            Dictionary mapping injection style to list of variants
        """
        malicious_bases = self._get_malicious_bases()
        styles = ["name", "full", "hyphenated", "with_subdomains"]
        
        results: Dict[str, List[str]] = {}
        
        for style in styles:
            variants: Set[str] = set()
            for base in malicious_bases[:self.count]:
                new_domain = self._create_injected_domain(base, style)
                new_url = self._build_url(new_domain)
                if new_url != self.url:
                    variants.add(new_url)
            results[style] = list(variants)
        
        return results
    
    def generate_targeted(self) -> List[str]:
        """
        Generate variants using only domain-specific malicious bases.
        
        Returns:
            List of targeted adversarial variants
        """
        domain_name = self._domain_parts['name'].lower()
        targeted_bases = []
        
        for key, bases in TARGETED_BASES.items():
            if key in domain_name or domain_name in key:
                targeted_bases.extend(bases)
        
        if not targeted_bases:
            # Fall back to generic bases
            targeted_bases = MALICIOUS_BASE_DOMAINS[:10]
        
        generated_urls: Set[str] = set()
        
        for base in targeted_bases:
            for style in ["name", "hyphenated"]:
                new_domain = self._create_injected_domain(base, style)
                new_url = self._build_url(new_domain)
                if new_url != self.url:
                    generated_urls.add(new_url)
                    if len(generated_urls) >= self.count:
                        return list(generated_urls)
        
        return list(generated_urls)
    
    def get_attack_info(self) -> Dict:
        """
        Get detailed information about the attack configuration.
        
        Returns:
            Dictionary with attack parameters and statistics
        """
        malicious_bases = self._get_malicious_bases()
        
        return {
            'original_url': self.url,
            'parsed_domain': self._domain,
            'domain_parts': self._domain_parts,
            'available_malicious_bases': len(malicious_bases),
            'sample_bases': malicious_bases[:10],
            'use_targeted_bases': self.use_targeted_bases,
            'has_targeted_bases': any(
                key in self._domain_parts['name'].lower()
                for key in TARGETED_BASES.keys()
            ),
            'requested_variants': self.count,
        }


def inject_subdomain(
    url: str,
    count: int = 10,
    use_targeted: bool = True,
    custom_bases: Optional[List[str]] = None,
    seed: Optional[int] = None
) -> List[str]:
    """
    Convenience function to generate subdomain injection variants.
    
    Args:
        url: Target URL to attack
        count: Number of variants to generate
        use_targeted: Use domain-specific malicious bases
        custom_bases: Custom malicious base domains
        seed: Random seed for reproducibility
        
    Returns:
        List of adversarial URL variants
        
    Example:
        >>> variants = inject_subdomain("https://google.com/login", count=5)
        >>> for v in variants:
        ...     print(v)
        https://google.secure-login.com/login
        https://google.docs-drive.com/login
        ...
    """
    attacker = SubdomainInjectionAttack(
        url=url,
        count=count,
        use_targeted_bases=use_targeted,
        custom_bases=custom_bases,
        seed=seed
    )
    return attacker.generate()


def inject_subdomain_targeted(
    url: str,
    count: int = 10,
    seed: Optional[int] = None
) -> List[str]:
    """
    Generate subdomain injection variants using only targeted bases.
    
    Uses domain-specific malicious bases that are more convincing
    for the specific legitimate domain.
    
    Args:
        url: Target URL
        count: Number of variants
        seed: Random seed
        
    Returns:
        List of targeted adversarial URL variants
    """
    attacker = SubdomainInjectionAttack(
        url=url,
        count=count,
        use_targeted_bases=True,
        seed=seed
    )
    return attacker.generate_targeted()
