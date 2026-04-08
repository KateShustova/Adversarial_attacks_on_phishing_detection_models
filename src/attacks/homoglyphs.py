"""
Homoglyph dictionary mapping Latin characters to visually similar 
characters from Cyrillic and other scripts.

These substitutions are designed to be hard to detect by humans
while potentially evading ML/DL phishing detection systems.

Visual similarity levels:
- HIGH: Nearly indistinguishable, pixel-perfect or near-perfect matches
- MEDIUM: Similar but may have small visible differences (slight shape variations)
- LOW: Recognizable as different on close inspection (diacritics, dots, different glyphs)
"""

from enum import Enum
from typing import Dict, List, Set, Optional


class VisualSimilarity(Enum):
    """Visual similarity level for homoglyph substitutions."""
    HIGH = "high"      # Almost indistinguishable
    MEDIUM = "medium"  # Similar, small differences visible
    LOW = "low"        # Noticeable differences on inspection


# Homoglyphs organized by visual similarity level
# Format: {original_char: {similarity_level: [list of homoglyphs]}}
HOMOGLYPH_MAP_TIERED: Dict[str, Dict[VisualSimilarity, List[str]]] = {
    # Latin lowercase
    'a': {
        VisualSimilarity.HIGH: ['а'],           # Cyrillic а (U+0430) - identical
        VisualSimilarity.MEDIUM: ['ɑ', 'α'],    # Latin alpha, Greek alpha
        VisualSimilarity.LOW: ['ạ', 'ą', 'ä', 'à', 'á'],  # With diacritics
    },
    'b': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['Ƅ'],
        VisualSimilarity.LOW: ['ḅ', 'ɓ', 'ƀ'],
    },
    'c': {
        VisualSimilarity.HIGH: ['с', 'ϲ'],      # Cyrillic с (U+0441), Greek lunate sigma
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ċ', 'ç', 'ć', 'č'],
    },
    'd': {
        VisualSimilarity.HIGH: ['ԁ'],           # Cyrillic ԁ (U+0501)
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ḍ', 'ɗ', 'đ'],
    },
    'e': {
        VisualSimilarity.HIGH: ['е'],           # Cyrillic е (U+0435) - identical
        VisualSimilarity.MEDIUM: ['ə'],         # Schwa
        VisualSimilarity.LOW: ['ė', 'ẹ', 'ё', 'é', 'è', 'ε'],
    },
    'f': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['ƒ'],         # Function symbol
        VisualSimilarity.LOW: ['ḟ'],
    },
    'g': {
        VisualSimilarity.HIGH: ['ɡ'],           # Latin small letter script g
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ġ', 'ǵ', 'ğ'],
    },
    'h': {
        VisualSimilarity.HIGH: ['һ'],           # Cyrillic һ (U+04BB)
        VisualSimilarity.MEDIUM: ['ℎ'],         # Planck constant
        VisualSimilarity.LOW: ['ḥ', 'ħ'],
    },
    'i': {
        VisualSimilarity.HIGH: ['і', 'ɩ'],      # Cyrillic і (U+0456)
        VisualSimilarity.MEDIUM: ['ı'],         # Dotless i
        VisualSimilarity.LOW: ['ị', 'í', 'ì', 'ï'],
    },
    'j': {
        VisualSimilarity.HIGH: ['ј'],           # Cyrillic ј (U+0458) - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ʝ', 'ĵ'],
    },
    'k': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['κ'],         # Greek kappa
        VisualSimilarity.LOW: ['ķ', 'ḳ', 'ǩ'],
    },
    'l': {
        VisualSimilarity.HIGH: ['ӏ', 'ⅼ'],      # Cyrillic palochka (U+04CF), Roman numeral
        VisualSimilarity.MEDIUM: ['ℓ', '1'],    # Script l, digit 1
        VisualSimilarity.LOW: ['ḷ', 'ł', 'ľ'],
    },
    'm': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['м'],         # Cyrillic м (different shape in some fonts)
        VisualSimilarity.LOW: ['ṃ', 'ɱ'],
    },
    'n': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['ո'],         # Armenian
        VisualSimilarity.LOW: ['ṇ', 'ň', 'ŋ', 'ñ'],
    },
    'o': {
        VisualSimilarity.HIGH: ['о', 'ο'],      # Cyrillic о (U+043E), Greek omicron - identical
        VisualSimilarity.MEDIUM: ['ө', '0'],    # Cyrillic barred o, digit zero
        VisualSimilarity.LOW: ['ọ', 'ö', 'ó', 'ò', 'ô'],
    },
    'p': {
        VisualSimilarity.HIGH: ['р'],           # Cyrillic р (U+0440) - identical
        VisualSimilarity.MEDIUM: ['ρ'],         # Greek rho
        VisualSimilarity.LOW: ['ṗ'],
    },
    'q': {
        VisualSimilarity.HIGH: ['ԛ'],           # Cyrillic ԛ (U+051B)
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ɋ'],
    },
    'r': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['ɾ'],         # Flap r
        VisualSimilarity.LOW: ['ṛ', 'ř', 'г'],  # Cyrillic г has different shape
    },
    's': {
        VisualSimilarity.HIGH: ['ѕ'],           # Cyrillic ѕ (U+0455) - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ș', 'ṡ', 'š', 'ś'],
    },
    't': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ṭ', 'ţ', 'ŧ', 'ť'],
    },
    'u': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['υ', 'ս'],    # Greek upsilon, Armenian
        VisualSimilarity.LOW: ['ụ', 'ü', 'ú', 'ù'],
    },
    'v': {
        VisualSimilarity.HIGH: ['ν'],           # Greek ν (U+03BD) - very similar
        VisualSimilarity.MEDIUM: ['ѵ'],         # Cyrillic izhitsa
        VisualSimilarity.LOW: ['ṿ'],
    },
    'w': {
        VisualSimilarity.HIGH: ['ԝ'],           # Cyrillic ԝ (U+051D)
        VisualSimilarity.MEDIUM: ['ω'],         # Greek omega
        VisualSimilarity.LOW: ['ẉ', 'ŵ'],
    },
    'x': {
        VisualSimilarity.HIGH: ['х', 'χ'],      # Cyrillic х (U+0445), Greek chi - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ẋ'],
    },
    'y': {
        VisualSimilarity.HIGH: ['у'],           # Cyrillic у (U+0443) - identical
        VisualSimilarity.MEDIUM: ['γ'],         # Greek gamma
        VisualSimilarity.LOW: ['ý', 'ỵ', 'ÿ'],
    },
    'z': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['ẓ', 'ż', 'ź', 'ž'],
    },
    
    # Latin uppercase
    'A': {
        VisualSimilarity.HIGH: ['А', 'Α'],      # Cyrillic А (U+0410), Greek Α - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ạ', 'Ä', 'À', 'Á'],
    },
    'B': {
        VisualSimilarity.HIGH: ['В', 'Β'],      # Cyrillic В (U+0412), Greek Β - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ḅ'],
    },
    'C': {
        VisualSimilarity.HIGH: ['С', 'Ϲ'],      # Cyrillic С (U+0421), Greek lunate sigma - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ċ', 'Ç', 'Č'],
    },
    'D': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ḍ', 'Ɗ', 'Đ'],
    },
    'E': {
        VisualSimilarity.HIGH: ['Е', 'Ε'],      # Cyrillic Е (U+0415), Greek Ε - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ė', 'É', 'È'],
    },
    'F': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ḟ'],
    },
    'G': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ġ', 'Ǵ', 'Ğ'],
    },
    'H': {
        VisualSimilarity.HIGH: ['Н', 'Η'],      # Cyrillic Н (U+041D), Greek Η - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ḥ'],
    },
    'I': {
        VisualSimilarity.HIGH: ['І', 'Ι'],      # Cyrillic І (U+0406), Greek Ι - identical
        VisualSimilarity.MEDIUM: ['ӏ', '1'],    # Cyrillic palochka, digit 1
        VisualSimilarity.LOW: ['Ị', 'Í', 'Ì'],
    },
    'J': {
        VisualSimilarity.HIGH: ['Ј'],           # Cyrillic Ј (U+0408) - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ĵ'],
    },
    'K': {
        VisualSimilarity.HIGH: ['К', 'Κ'],      # Cyrillic К (U+041A), Greek Κ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ķ'],
    },
    'L': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['Ⅼ'],         # Roman numeral L
        VisualSimilarity.LOW: ['Ḷ', 'Ł'],
    },
    'M': {
        VisualSimilarity.HIGH: ['М', 'Μ'],      # Cyrillic М (U+041C), Greek Μ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṃ'],
    },
    'N': {
        VisualSimilarity.HIGH: ['Ν'],           # Greek Ν - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṇ', 'Ñ'],
    },
    'O': {
        VisualSimilarity.HIGH: ['О', 'Ο'],      # Cyrillic О (U+041E), Greek Ο - identical
        VisualSimilarity.MEDIUM: ['0', 'Ө'],    # Digit zero, Cyrillic barred O
        VisualSimilarity.LOW: ['Ọ', 'Ö', 'Ó'],
    },
    'P': {
        VisualSimilarity.HIGH: ['Р', 'Ρ'],      # Cyrillic Р (U+0420), Greek Ρ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṗ'],
    },
    'Q': {
        VisualSimilarity.HIGH: ['Ԛ'],           # Cyrillic Ԛ
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: [],
    },
    'R': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṛ', 'Ř'],
    },
    'S': {
        VisualSimilarity.HIGH: ['Ѕ'],           # Cyrillic Ѕ (U+0405) - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ș', 'Š', 'Ś'],
    },
    'T': {
        VisualSimilarity.HIGH: ['Т', 'Τ'],      # Cyrillic Т (U+0422), Greek Τ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṭ', 'Ť'],
    },
    'U': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['Ս'],         # Armenian
        VisualSimilarity.LOW: ['Ụ', 'Ü', 'Ú'],
    },
    'V': {
        VisualSimilarity.HIGH: ['Ѵ'],           # Cyrillic Ѵ (U+0474)
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ṿ'],
    },
    'W': {
        VisualSimilarity.HIGH: ['Ԝ'],           # Cyrillic Ԝ
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ẉ', 'Ŵ'],
    },
    'X': {
        VisualSimilarity.HIGH: ['Х', 'Χ'],      # Cyrillic Х (U+0425), Greek Χ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ẋ'],
    },
    'Y': {
        VisualSimilarity.HIGH: ['У', 'Υ'],      # Cyrillic У (U+0423), Greek Υ - identical
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ỵ', 'Ý'],
    },
    'Z': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['Ẓ', 'Ż', 'Ž'],
    },
    
    # Digits
    '0': {
        VisualSimilarity.HIGH: ['о', 'О', 'ο', 'Ο'],  # Cyrillic/Greek o - very similar
        VisualSimilarity.MEDIUM: ['ө', 'Ө'],
        VisualSimilarity.LOW: [],
    },
    '1': {
        VisualSimilarity.HIGH: ['ӏ', 'І', 'Ι'],       # Cyrillic palochka, Ukrainian I
        VisualSimilarity.MEDIUM: ['l', 'ⅼ', 'ı'],     # Lowercase L, roman numeral
        VisualSimilarity.LOW: [],
    },
    '3': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['з', 'З'],          # Cyrillic ze
        VisualSimilarity.LOW: [],
    },
    '5': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: ['ѕ', 'Ѕ'],          # Cyrillic dze
        VisualSimilarity.LOW: [],
    },
    '6': {
        VisualSimilarity.HIGH: [],
        VisualSimilarity.MEDIUM: [],
        VisualSimilarity.LOW: ['б'],                  # Cyrillic б (limited similarity)
    },
}

# Legacy flat map for backward compatibility
HOMOGLYPH_MAP: Dict[str, List[str]] = {
    char: (
        data.get(VisualSimilarity.HIGH, []) +
        data.get(VisualSimilarity.MEDIUM, []) +
        data.get(VisualSimilarity.LOW, [])
    )
    for char, data in HOMOGLYPH_MAP_TIERED.items()
}

# Characters with HIGH similarity Cyrillic substitutions (best for attacks)
CYRILLIC_PRIORITY: Dict[str, str] = {
    'a': 'а', 'c': 'с', 'e': 'е', 'h': 'һ', 'i': 'і', 'j': 'ј',
    'o': 'о', 'p': 'р', 's': 'ѕ', 'x': 'х', 'y': 'у',
    'A': 'А', 'B': 'В', 'C': 'С', 'E': 'Е', 'H': 'Н', 'I': 'І',
    'J': 'Ј', 'K': 'К', 'M': 'М', 'O': 'О', 'P': 'Р', 'S': 'Ѕ',
    'T': 'Т', 'X': 'Х', 'Y': 'У',
}


def get_homoglyphs_for_char(
    char: str,
    similarity: VisualSimilarity = VisualSimilarity.LOW,
    prioritize_cyrillic: bool = True
) -> List[str]:
    """
    Get list of homoglyphs for a given character filtered by similarity level.
    
    Args:
        char: Single character to find homoglyphs for
        similarity: Minimum visual similarity level
            - HIGH: Only near-identical substitutions
            - MEDIUM: HIGH + moderately similar
            - LOW: All substitutions (HIGH + MEDIUM + LOW)
        prioritize_cyrillic: If True, return Cyrillic lookalike first when available
        
    Returns:
        List of visually similar characters, empty if none found
    """
    if char not in HOMOGLYPH_MAP_TIERED:
        return []
    
    char_data = HOMOGLYPH_MAP_TIERED[char]
    
    if similarity == VisualSimilarity.HIGH:
        homoglyphs = char_data.get(VisualSimilarity.HIGH, []).copy()
    elif similarity == VisualSimilarity.MEDIUM:
        homoglyphs = (
            char_data.get(VisualSimilarity.HIGH, []) +
            char_data.get(VisualSimilarity.MEDIUM, [])
        )
    else:  # LOW - include all
        homoglyphs = (
            char_data.get(VisualSimilarity.HIGH, []) +
            char_data.get(VisualSimilarity.MEDIUM, []) +
            char_data.get(VisualSimilarity.LOW, [])
        )
    
    if prioritize_cyrillic and char in CYRILLIC_PRIORITY:
        cyrillic = CYRILLIC_PRIORITY[char]
        if cyrillic in homoglyphs:
            homoglyphs.remove(cyrillic)
            homoglyphs.insert(0, cyrillic)
    
    return homoglyphs


def get_substitutable_chars(similarity: VisualSimilarity = VisualSimilarity.LOW) -> Set[str]:
    """
    Return set of characters that have homoglyph substitutions at given similarity level.
    
    Args:
        similarity: Minimum visual similarity level to consider
        
    Returns:
        Set of characters that can be substituted
    """
    result = set()
    for char in HOMOGLYPH_MAP_TIERED:
        if get_homoglyphs_for_char(char, similarity):
            result.add(char)
    return result


def get_similarity_stats() -> Dict[str, Dict[str, int]]:
    """
    Get statistics about available substitutions per similarity level.
    
    Returns:
        Dictionary with counts per character and level
    """
    stats = {}
    for char, data in HOMOGLYPH_MAP_TIERED.items():
        stats[char] = {
            'high': len(data.get(VisualSimilarity.HIGH, [])),
            'medium': len(data.get(VisualSimilarity.MEDIUM, [])),
            'low': len(data.get(VisualSimilarity.LOW, [])),
            'total': len(get_homoglyphs_for_char(char, VisualSimilarity.LOW)),
        }
    return stats


def char_info(char: str) -> dict:
    """
    Get detailed information about a character including Unicode data.
    
    Useful for debugging and understanding substitutions.
    """
    import unicodedata
    
    homoglyphs_by_level = {}
    if char in HOMOGLYPH_MAP_TIERED:
        for level in VisualSimilarity:
            chars = HOMOGLYPH_MAP_TIERED[char].get(level, [])
            homoglyphs_by_level[level.value] = [
                {
                    'char': c,
                    'name': unicodedata.name(c, 'UNKNOWN'),
                    'codepoint': f'U+{ord(c):04X}'
                }
                for c in chars
            ]
    
    return {
        'char': char,
        'name': unicodedata.name(char, 'UNKNOWN'),
        'category': unicodedata.category(char),
        'codepoint': f'U+{ord(char):04X}',
        'homoglyphs_by_similarity': homoglyphs_by_level
    }
