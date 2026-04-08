"""
Composite Attack Implementation

This module implements a composite attack that chains multiple attack types
sequentially. Each attack is applied to the results of the previous one,
creating more sophisticated adversarial URL variants.

Example: URL → Typosquatting → Substitution → Padding
         google.com → gooogle.com → gоооgle.com → gоооgle.com?ref=...

Reference: This is part of diploma work on analyzing ML/DL robustness
against adversarial attacks for phishing detection.
"""

from enum import Enum
from typing import List, Dict, Set, Optional, Any, Union
from dataclasses import dataclass, field

from .substitution_attack import SubstitutionAttack
from .typosquatting_attack import TyposquattingAttack, TypoType
from .subdomain_injection_attack import SubdomainInjectionAttack
from .length_padding_attack import LengthPaddingAttack


class AttackType(Enum):
    """Available attack types for composition."""
    SUBSTITUTION = "substitution"
    TYPOSQUATTING = "typosquatting"
    SUBDOMAIN = "subdomain"
    PADDING = "padding"


@dataclass
class AttackConfig:
    """Configuration for a single attack in the chain."""
    attack_type: AttackType
    params: Dict[str, Any] = field(default_factory=dict)
    
    @classmethod
    def substitution(
        cls,
        coefficient: float = 0.3,
        visual_similarity: str = "high",
        domain_only: bool = False,
        domain_depth: Optional[int] = None
    ) -> "AttackConfig":
        """Create a substitution attack configuration."""
        return cls(
            attack_type=AttackType.SUBSTITUTION,
            params={
                "substitution_coefficient": coefficient,
                "visual_similarity": visual_similarity,
                "domain_only": domain_only,
                "domain_depth": domain_depth,
            }
        )
    
    @classmethod
    def typosquatting(
        cls,
        typo_types: Optional[List[str]] = None,
        domain_depth: Optional[int] = None
    ) -> "AttackConfig":
        """Create a typosquatting attack configuration."""
        parsed_types = None
        if typo_types:
            type_map = {
                "duplication": TypoType.DUPLICATION,
                "omission": TypoType.OMISSION,
                "swap": TypoType.SWAP,
                "adjacent_key": TypoType.ADJACENT_KEY,
            }
            parsed_types = [type_map[t] for t in typo_types if t in type_map]
        
        return cls(
            attack_type=AttackType.TYPOSQUATTING,
            params={
                "typo_types": parsed_types,
                "domain_depth": domain_depth,
            }
        )
    
    @classmethod
    def subdomain(
        cls,
        use_targeted: bool = True,
        custom_bases: Optional[List[str]] = None
    ) -> "AttackConfig":
        """Create a subdomain injection attack configuration."""
        return cls(
            attack_type=AttackType.SUBDOMAIN,
            params={
                "use_targeted_bases": use_targeted,
                "custom_bases": custom_bases,
            }
        )
    
    @classmethod
    def padding(
        cls,
        param_count: int = 10,
        value_length: tuple = (6, 32)
    ) -> "AttackConfig":
        """Create a length padding attack configuration."""
        return cls(
            attack_type=AttackType.PADDING,
            params={
                "param_count": param_count,
                "value_length": value_length,
            }
        )


class CompositeAttack:
    """
    Chains multiple attack types sequentially to create composite attacks.
    
    Each attack in the chain is applied to the results of the previous one,
    allowing for sophisticated multi-layered adversarial URL generation.
    
    Example:
        # Create a chain: typosquatting → substitution → padding
        attack = CompositeAttack(
            url="https://google.com/login",
            attacks=[
                AttackConfig.typosquatting(typo_types=["duplication"]),
                AttackConfig.substitution(coefficient=0.3),
                AttackConfig.padding(param_count=5),
            ]
        )
        variants = attack.generate()
    
    Attributes:
        url: Original URL to attack
        attacks: List of attack configurations to apply sequentially
        count: Number of final variants to generate
        variants_per_stage: Number of variants to generate at each stage
    """
    
    def __init__(
        self,
        url: str,
        attacks: List[AttackConfig],
        count: int = 10,
        variants_per_stage: int = 5,
        seed: Optional[int] = None
    ):
        """
        Initialize the composite attack.
        
        Args:
            url: Target URL to generate adversarial variants for
            attacks: List of attack configurations to apply in order
            count: Number of final variants to return
            variants_per_stage: Max variants to generate at each intermediate stage
            seed: Random seed for reproducibility
        """
        self.url = url
        self.attacks = attacks
        self.count = count
        self.variants_per_stage = variants_per_stage
        self.seed = seed
    
    def _apply_attack(
        self,
        url: str,
        config: AttackConfig,
        count: int
    ) -> List[str]:
        """Apply a single attack to a URL."""
        attack_type = config.attack_type
        params = config.params
        
        if attack_type == AttackType.SUBSTITUTION:
            attacker = SubstitutionAttack(
                url=url,
                count=count,
                substitution_coefficient=params.get("substitution_coefficient", 0.3),
                visual_similarity=params.get("visual_similarity", "high"),
                seed=self.seed
            )
            if params.get("domain_only"):
                return attacker.generate_targeted(
                    domain_depth=params.get("domain_depth")
                )
            return attacker.generate()
        
        elif attack_type == AttackType.TYPOSQUATTING:
            attacker = TyposquattingAttack(
                url=url,
                count=count,
                typo_types=params.get("typo_types"),
                domain_depth=params.get("domain_depth"),
                seed=self.seed
            )
            return attacker.generate()
        
        elif attack_type == AttackType.SUBDOMAIN:
            attacker = SubdomainInjectionAttack(
                url=url,
                count=count,
                use_targeted_bases=params.get("use_targeted_bases", True),
                custom_bases=params.get("custom_bases"),
                seed=self.seed
            )
            return attacker.generate()
        
        elif attack_type == AttackType.PADDING:
            attacker = LengthPaddingAttack(
                url=url,
                count=count,
                param_count=params.get("param_count", 10),
                value_length=params.get("value_length", (6, 32)),
                seed=self.seed
            )
            return attacker.generate()
        
        return [url]
    
    def generate(self) -> List[str]:
        """
        Generate adversarial URL variants by applying attacks sequentially.
        
        Returns:
            List of distinct modified URLs after all attacks applied
        """
        if not self.attacks:
            return [self.url]
        
        # Start with the original URL
        current_urls = [self.url]
        
        # Apply each attack in sequence
        for i, config in enumerate(self.attacks):
            is_last = (i == len(self.attacks) - 1)
            stage_count = self.count if is_last else self.variants_per_stage
            
            next_urls: Set[str] = set()
            
            for url in current_urls:
                variants = self._apply_attack(url, config, stage_count)
                next_urls.update(variants)
                
                # Limit intermediate results to avoid explosion
                if len(next_urls) >= stage_count * len(current_urls):
                    break
            
            current_urls = list(next_urls)
            
            # Trim to avoid exponential growth
            if len(current_urls) > self.variants_per_stage * 10:
                current_urls = current_urls[:self.variants_per_stage * 10]
        
        # Remove original and duplicates, return requested count
        final_urls = [u for u in current_urls if u != self.url]
        return final_urls[:self.count]
    
    def generate_with_trace(self) -> List[Dict[str, Any]]:
        """
        Generate variants with full trace of transformations.
        
        Returns:
            List of dicts with 'final_url' and 'stages' showing each transformation
        """
        if not self.attacks:
            return [{"final_url": self.url, "stages": []}]
        
        # Track transformations: list of (url, stage_history)
        current_traces = [(self.url, [])]
        
        for i, config in enumerate(self.attacks):
            is_last = (i == len(self.attacks) - 1)
            stage_count = self.count if is_last else self.variants_per_stage
            
            next_traces = []
            
            for url, history in current_traces:
                variants = self._apply_attack(url, config, stage_count)
                
                for variant in variants:
                    if variant != url:
                        new_history = history + [{
                            "stage": i + 1,
                            "attack": config.attack_type.value,
                            "input": url,
                            "output": variant,
                        }]
                        next_traces.append((variant, new_history))
                
                if len(next_traces) >= stage_count * 5:
                    break
            
            if next_traces:
                current_traces = next_traces
        
        # Format results
        results = []
        seen = set()
        for url, history in current_traces:
            if url not in seen and url != self.url:
                seen.add(url)
                results.append({
                    "final_url": url,
                    "stages": history,
                })
                if len(results) >= self.count:
                    break
        
        return results
    
    def get_attack_info(self) -> Dict:
        """
        Get detailed information about the composite attack configuration.
        
        Returns:
            Dictionary with attack chain and parameters
        """
        return {
            "original_url": self.url,
            "attack_chain": [
                {
                    "stage": i + 1,
                    "type": config.attack_type.value,
                    "params": {
                        k: str(v) if isinstance(v, (list, tuple)) else v
                        for k, v in config.params.items()
                        if v is not None
                    },
                }
                for i, config in enumerate(self.attacks)
            ],
            "count": self.count,
            "variants_per_stage": self.variants_per_stage,
        }


def composite_attack(
    url: str,
    attack_types: List[str],
    count: int = 10,
    seed: Optional[int] = None
) -> List[str]:
    """
    Convenience function to create and run a composite attack.
    
    Args:
        url: Target URL to attack
        attack_types: List of attack type names in order:
                     "substitution", "typosquatting", "subdomain", "padding"
        count: Number of final variants to generate
        seed: Random seed for reproducibility
        
    Returns:
        List of adversarial URL variants
        
    Example:
        >>> variants = composite_attack(
        ...     "https://google.com",
        ...     ["typosquatting", "substitution"],
        ...     count=5
        ... )
    """
    config_map = {
        "substitution": AttackConfig.substitution(),
        "typosquatting": AttackConfig.typosquatting(),
        "subdomain": AttackConfig.subdomain(),
        "padding": AttackConfig.padding(),
    }
    
    attacks = [
        config_map[t] for t in attack_types
        if t in config_map
    ]
    
    attacker = CompositeAttack(
        url=url,
        attacks=attacks,
        count=count,
        seed=seed
    )
    return attacker.generate()


# Predefined attack chains for common scenarios
PRESET_CHAINS = {
    "stealth": [
        AttackConfig.substitution(coefficient=0.2, visual_similarity="high"),
    ],
    "typo_homoglyph": [
        AttackConfig.typosquatting(typo_types=["duplication", "swap"]),
        AttackConfig.substitution(coefficient=0.3, visual_similarity="high"),
    ],
    "full_evasion": [
        AttackConfig.typosquatting(typo_types=["duplication"]),
        AttackConfig.substitution(coefficient=0.2, visual_similarity="high"),
        AttackConfig.padding(param_count=10),
    ],
    "subdomain_padded": [
        AttackConfig.subdomain(use_targeted=True),
        AttackConfig.padding(param_count=15),
    ],
    "maximum": [
        AttackConfig.subdomain(use_targeted=True),
        AttackConfig.typosquatting(typo_types=["duplication", "omission"]),
        AttackConfig.substitution(coefficient=0.4, visual_similarity="medium"),
        AttackConfig.padding(param_count=20),
    ],
}


def preset_attack(
    url: str,
    preset: str,
    count: int = 10,
    seed: Optional[int] = None
) -> List[str]:
    """
    Run a predefined attack chain.
    
    Args:
        url: Target URL to attack
        preset: Preset name:
            - "stealth": Subtle homoglyph substitution only
            - "typo_homoglyph": Typosquatting + substitution
            - "full_evasion": Typo + substitution + padding
            - "subdomain_padded": Subdomain injection + padding
            - "maximum": All attack types combined
        count: Number of variants to generate
        seed: Random seed
        
    Returns:
        List of adversarial URL variants
    """
    if preset not in PRESET_CHAINS:
        available = ", ".join(PRESET_CHAINS.keys())
        raise ValueError(f"Unknown preset '{preset}'. Available: {available}")
    
    attacker = CompositeAttack(
        url=url,
        attacks=PRESET_CHAINS[preset],
        count=count,
        seed=seed
    )
    return attacker.generate()
