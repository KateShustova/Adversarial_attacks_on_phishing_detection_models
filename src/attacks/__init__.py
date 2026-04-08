from .substitution_attack import SubstitutionAttack, attack_url, attack_url_domain
from .typosquatting_attack import (
    TyposquattingAttack,
    TypoType,
    typosquat_url,
    typosquat_url_exhaustive,
)
from .subdomain_injection_attack import (
    SubdomainInjectionAttack,
    inject_subdomain,
    inject_subdomain_targeted,
    MALICIOUS_BASE_DOMAINS,
    TARGETED_BASES,
)
from .length_padding_attack import (
    LengthPaddingAttack,
    pad_url,
    pad_url_progressive,
)
from .composite_attack import (
    CompositeAttack,
    AttackConfig,
    AttackType,
    composite_attack,
    preset_attack,
    PRESET_CHAINS,
)
from .homoglyphs import (
    HOMOGLYPH_MAP,
    HOMOGLYPH_MAP_TIERED,
    VisualSimilarity,
    get_homoglyphs_for_char,
    get_similarity_stats,
)

__all__ = [
    # Substitution attack
    'SubstitutionAttack',
    'attack_url',
    'attack_url_domain',
    # Typosquatting attack
    'TyposquattingAttack',
    'TypoType',
    'typosquat_url',
    'typosquat_url_exhaustive',
    # Subdomain injection attack
    'SubdomainInjectionAttack',
    'inject_subdomain',
    'inject_subdomain_targeted',
    'MALICIOUS_BASE_DOMAINS',
    'TARGETED_BASES',
    # Length padding attack
    'LengthPaddingAttack',
    'pad_url',
    'pad_url_progressive',
    # Composite attack
    'CompositeAttack',
    'AttackConfig',
    'AttackType',
    'composite_attack',
    'preset_attack',
    'PRESET_CHAINS',
    # Homoglyphs
    'HOMOGLYPH_MAP',
    'HOMOGLYPH_MAP_TIERED',
    'VisualSimilarity',
    'get_homoglyphs_for_char',
    'get_similarity_stats',
]
