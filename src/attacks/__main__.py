"""
CLI entry point for adversarial URL attacks.

Run with: python -m src.attacks <url> [options]

Supported attack types:
- substitution: Homoglyph substitution (Cyrillic/Greek lookalikes)
- typosquatting: Typos (duplication, omission, swaps, wrong keys)
- subdomain: Subdomain injection (legitimate domain as subdomain)
- padding: URL length padding (adds many URL parameters)
- composite: Chain multiple attacks sequentially
"""

import argparse
import json

from .substitution_attack import SubstitutionAttack
from .typosquatting_attack import TyposquattingAttack, TypoType
from .subdomain_injection_attack import SubdomainInjectionAttack
from .length_padding_attack import LengthPaddingAttack
from .composite_attack import CompositeAttack, AttackConfig, PRESET_CHAINS

from ..utils import (
    supports_color,
    highlight_differences,
    highlight_injected_domain,
    highlight_padding_params,
    highlight_composite_diff,
)


def run_substitution_attack(args, use_color: bool):
    """Run homoglyph substitution attack."""
    attacker = SubstitutionAttack(
        url=args.url,
        count=args.count,
        substitution_coefficient=args.coefficient,
        visual_similarity=args.quality,
        seed=args.seed
    )
    
    if args.verbose:
        info = attacker.get_attack_info()
        print("Attack Configuration:")
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("\nGenerated Variants:")
        print("-" * 60)
    
    if args.domain_only:
        variants = attacker.generate_targeted(domain_depth=args.depth)
    else:
        variants = attacker.generate()
    
    print(f"Original: {args.url}")
    print(f"Attack type: substitution (homoglyph)")
    print(f"Visual similarity: {args.quality}")
    print(f"Generated {len(variants)} adversarial variants:\n")
    
    for i, variant in enumerate(variants, 1):
        if args.verbose:
            diff_positions = [
                j for j, (a, b) in enumerate(zip(args.url, variant))
                if a != b
            ]
            highlighted = highlight_differences(args.url, variant, use_color)
            print(f"{i:3d}. {highlighted}")
            print(f"     Modified positions: {diff_positions}")
        else:
            print(f"{i:3d}. {variant}")


def run_typosquatting_attack(args, use_color: bool):
    """Run typosquatting attack."""
    # Parse typo types
    typo_types = None
    if args.typo_types:
        type_map = {
            "duplication": TypoType.DUPLICATION,
            "omission": TypoType.OMISSION,
            "swap": TypoType.SWAP,
            "adjacent_key": TypoType.ADJACENT_KEY,
            "all": TypoType.ALL,
        }
        typo_types = [type_map[t] for t in args.typo_types if t in type_map]
    
    attacker = TyposquattingAttack(
        url=args.url,
        count=args.count,
        typo_types=typo_types,
        domain_depth=args.depth,
        seed=args.seed
    )
    
    if args.verbose:
        info = attacker.get_attack_info()
        print("Attack Configuration:")
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("\nGenerated Variants:")
        print("-" * 60)
    
    if args.exhaustive:
        by_type = attacker.generate_by_type()
        print(f"Original: {args.url}")
        print(f"Attack type: typosquatting")
        print(f"Target: {attacker._get_target_string()}")
        
        total = sum(len(v) for v in by_type.values())
        print(f"Generated {total} adversarial variants:\n")
        
        for typo_type, variants in by_type.items():
            print(f"\n  {typo_type.upper()} ({len(variants)} variants):")
            for i, variant in enumerate(variants, 1):
                if args.verbose:
                    highlighted = highlight_differences(args.url, variant, use_color)
                    print(f"    {i:3d}. {highlighted}")
                else:
                    print(f"    {i:3d}. {variant}")
    else:
        variants = attacker.generate()
        
        print(f"Original: {args.url}")
        print(f"Attack type: typosquatting")
        print(f"Target: {attacker._get_target_string()}")
        print(f"Generated {len(variants)} adversarial variants:\n")
        
        for i, variant in enumerate(variants, 1):
            if args.verbose:
                highlighted = highlight_differences(args.url, variant, use_color)
                print(f"{i:3d}. {highlighted}")
            else:
                print(f"{i:3d}. {variant}")


def run_subdomain_injection_attack(args, use_color: bool):
    """Run subdomain injection attack."""
    custom_bases = None
    if args.custom_bases:
        custom_bases = args.custom_bases
    
    attacker = SubdomainInjectionAttack(
        url=args.url,
        count=args.count,
        use_targeted_bases=not args.no_targeted,
        custom_bases=custom_bases,
        seed=args.seed
    )
    
    original_domain = attacker._domain
    
    if args.verbose:
        info = attacker.get_attack_info()
        print("Attack Configuration:")
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("\nGenerated Variants:")
        print("-" * 60)
    
    if args.by_style:
        by_style = attacker.generate_all_styles()
        print(f"Original: {args.url}")
        print(f"Attack type: subdomain injection")
        print(f"Domain: {original_domain}")
        
        total = sum(len(v) for v in by_style.values())
        print(f"Generated {total} adversarial variants:\n")
        
        for style, variants in by_style.items():
            print(f"\n  {style.upper()} ({len(variants)} variants):")
            for i, variant in enumerate(variants[:10], 1):
                if args.verbose:
                    highlighted = highlight_injected_domain(variant, original_domain, use_color)
                    print(f"    {i:3d}. {highlighted}")
                else:
                    print(f"    {i:3d}. {variant}")
            if len(variants) > 10:
                print(f"    ... and {len(variants) - 10} more")
    elif args.targeted_only:
        variants = attacker.generate_targeted()
        
        print(f"Original: {args.url}")
        print(f"Attack type: subdomain injection (targeted)")
        print(f"Domain: {original_domain}")
        print(f"Generated {len(variants)} adversarial variants:\n")
        
        for i, variant in enumerate(variants, 1):
            if args.verbose:
                highlighted = highlight_injected_domain(variant, original_domain, use_color)
                print(f"{i:3d}. {highlighted}")
            else:
                print(f"{i:3d}. {variant}")
    else:
        variants = attacker.generate()
        
        print(f"Original: {args.url}")
        print(f"Attack type: subdomain injection")
        print(f"Domain: {original_domain}")
        print(f"Generated {len(variants)} adversarial variants:\n")
        
        for i, variant in enumerate(variants, 1):
            if args.verbose:
                highlighted = highlight_injected_domain(variant, original_domain, use_color)
                print(f"{i:3d}. {highlighted}")
            else:
                print(f"{i:3d}. {variant}")


def run_length_padding_attack(args, use_color: bool):
    """Run URL length padding attack."""
    attacker = LengthPaddingAttack(
        url=args.url,
        param_count=args.param_count,
        count=args.count,
        preserve_existing=not args.replace_params,
        value_length=(args.value_min, args.value_max),
        seed=args.seed
    )
    
    if args.verbose:
        info = attacker.get_attack_info()
        print("Attack Configuration:")
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("\nGenerated Variants:")
        print("-" * 60)
    
    if args.progressive:
        variants = attacker.generate_progressive(step=args.progressive_step)
        
        print(f"Original: {args.url}")
        print(f"Original length: {len(args.url)} chars")
        print(f"Attack type: length padding (progressive)")
        print(f"Generated {len(variants)} progressive variants:\n")
        
        for param_count, variant in sorted(variants.items()):
            length_diff = len(variant) - len(args.url)
            if args.verbose:
                highlighted = highlight_padding_params(variant, args.url, use_color)
                print(f"  {param_count:3d} params (+{length_diff:4d} chars): {highlighted}")
            else:
                print(f"  {param_count:3d} params (+{length_diff:4d} chars): {variant}")
    
    elif args.by_pattern:
        variants = attacker.generate_by_pattern()
        
        print(f"Original: {args.url}")
        print(f"Attack type: length padding (by pattern)")
        print(f"Generated {len(variants)} pattern variants:\n")
        
        for pattern, variant in variants.items():
            length_diff = len(variant) - len(args.url)
            if args.verbose:
                highlighted = highlight_padding_params(variant, args.url, use_color)
                print(f"  {pattern:12s} (+{length_diff:4d} chars): {highlighted}")
            else:
                print(f"  {pattern:12s} (+{length_diff:4d} chars): {variant}")
    
    else:
        variants = attacker.generate()
        
        print(f"Original: {args.url}")
        print(f"Original length: {len(args.url)} chars")
        print(f"Attack type: length padding")
        print(f"Added params: {args.param_count}")
        print(f"Generated {len(variants)} adversarial variants:\n")
        
        for i, variant in enumerate(variants, 1):
            length_diff = len(variant) - len(args.url)
            if args.verbose:
                highlighted = highlight_padding_params(variant, args.url, use_color)
                print(f"{i:3d}. (+{length_diff:4d} chars) {highlighted}")
            else:
                print(f"{i:3d}. (+{length_diff:4d} chars) {variant}")


def run_composite_attack(args, use_color: bool):
    """Run composite (chained) attack."""
    # Build attack chain
    attacks = []
    
    if args.preset:
        if args.preset not in PRESET_CHAINS:
            print(f"Unknown preset '{args.preset}'")
            print(f"Available presets: {', '.join(PRESET_CHAINS.keys())}")
            return
        attacks = PRESET_CHAINS[args.preset]
    elif args.chain:
        # Parse chain from command line
        config_map = {
            "substitution": AttackConfig.substitution(
                coefficient=args.coefficient,
                visual_similarity=args.quality
            ),
            "typosquatting": AttackConfig.typosquatting(),
            "subdomain": AttackConfig.subdomain(),
            "padding": AttackConfig.padding(param_count=args.param_count),
        }
        for attack_name in args.chain:
            if attack_name in config_map:
                attacks.append(config_map[attack_name])
            else:
                print(f"Unknown attack type in chain: {attack_name}")
                return
    else:
        print("Composite attack requires --chain or --preset")
        print("Example: --chain typosquatting substitution padding")
        print(f"Available presets: {', '.join(PRESET_CHAINS.keys())}")
        return
    
    attacker = CompositeAttack(
        url=args.url,
        attacks=attacks,
        count=args.count,
        variants_per_stage=args.variants_per_stage,
        seed=args.seed
    )
    
    if args.verbose:
        info = attacker.get_attack_info()
        print("Attack Configuration:")
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("\nGenerated Variants:")
        print("-" * 60)
    
    if args.trace:
        results = attacker.generate_with_trace()
        
        print(f"Original: {args.url}")
        print(f"Attack type: composite ({' → '.join(a.attack_type.value for a in attacks)})")
        print(f"Generated {len(results)} adversarial variants:\n")
        
        for i, result in enumerate(results, 1):
            if args.verbose:
                highlighted = highlight_composite_diff(args.url, result['final_url'], use_color)
                print(f"{i:3d}. {highlighted}")
                for stage in result['stages']:
                    stage_highlighted = highlight_composite_diff(
                        stage['input'], stage['output'], use_color
                    )
                    print(f"     Stage {stage['stage']} ({stage['attack']}):")
                    print(f"       {stage['input'][:60]}{'...' if len(stage['input']) > 60 else ''}")
                    print(f"       → {stage_highlighted[:80]}{'...' if len(stage['output']) > 80 else ''}")
            else:
                print(f"{i:3d}. {result['final_url']}")
    else:
        variants = attacker.generate()
        
        chain_str = ' → '.join(a.attack_type.value for a in attacks)
        print(f"Original: {args.url}")
        print(f"Attack type: composite")
        print(f"Chain: {chain_str}")
        print(f"Generated {len(variants)} adversarial variants:\n")
        
        for i, variant in enumerate(variants, 1):
            if args.verbose:
                highlighted = highlight_composite_diff(args.url, variant, use_color)
                print(f"{i:3d}. {highlighted}")
            else:
                print(f"{i:3d}. {variant}")


def main():
    parser = argparse.ArgumentParser(
        description='Generate adversarial URL variants for phishing detection testing',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Substitution attack (homoglyphs)
  python -m src.attacks https://google.com -a substitution -q high
  
  # Typosquatting attack
  python -m src.attacks https://paypal.com -a typosquatting --typo-types duplication swap
  
  # Subdomain injection attack
  python -m src.attacks https://google.com -a subdomain --targeted-only
  
  # Length padding attack
  python -m src.attacks https://phish.com/login -a padding --param-count 20
  
  # Composite attack (chain multiple)
  python -m src.attacks https://google.com -a composite --chain typosquatting substitution
  python -m src.attacks https://google.com -a composite --preset full_evasion
  
  # Domain-only with depth
  python -m src.attacks https://login.paypal.com -a substitution -d --depth 2
"""
    )
    
    parser.add_argument('url', help='URL to attack')
    parser.add_argument(
        '-a', '--attack',
        choices=['substitution', 'typosquatting', 'subdomain', 'padding', 'composite'],
        default='substitution',
        help='Attack type: substitution, typosquatting, subdomain, padding, or composite'
    )
    parser.add_argument(
        '-n', '--count',
        type=int,
        default=10,
        help='Number of variants to generate (default: 10)'
    )
    
    # Substitution-specific options
    parser.add_argument(
        '-c', '--coefficient',
        type=float,
        default=0.3,
        help='[substitution] Fraction of chars to substitute 0.0-1.0 (default: 0.3)'
    )
    parser.add_argument(
        '-q', '--quality',
        choices=['high', 'medium', 'low'],
        default='high',
        help='[substitution] Visual similarity: high (default), medium, low'
    )
    
    # Typosquatting-specific options
    parser.add_argument(
        '--typo-types',
        nargs='+',
        choices=['duplication', 'omission', 'swap', 'adjacent_key', 'all'],
        default=None,
        help='[typosquatting] Types of typos to apply (default: all)'
    )
    parser.add_argument(
        '--exhaustive',
        action='store_true',
        help='[typosquatting] Generate all possible variants organized by type'
    )
    
    # Subdomain injection-specific options
    parser.add_argument(
        '--targeted-only',
        action='store_true',
        help='[subdomain] Use only domain-specific malicious bases'
    )
    parser.add_argument(
        '--no-targeted',
        action='store_true',
        help='[subdomain] Do not use domain-specific bases, only generic'
    )
    parser.add_argument(
        '--by-style',
        action='store_true',
        help='[subdomain] Show variants organized by injection style'
    )
    parser.add_argument(
        '--custom-bases',
        nargs='+',
        default=None,
        help='[subdomain] Custom malicious base domains to use'
    )
    
    # Length padding-specific options
    parser.add_argument(
        '--param-count',
        type=int,
        default=10,
        help='[padding] Number of URL parameters to add (default: 10)'
    )
    parser.add_argument(
        '--replace-params',
        action='store_true',
        help='[padding] Replace existing URL parameters instead of preserving'
    )
    parser.add_argument(
        '--value-min',
        type=int,
        default=6,
        help='[padding] Minimum length for parameter values (default: 6)'
    )
    parser.add_argument(
        '--value-max',
        type=int,
        default=32,
        help='[padding] Maximum length for parameter values (default: 32)'
    )
    parser.add_argument(
        '--progressive',
        action='store_true',
        help='[padding] Generate URLs with progressively increasing param counts'
    )
    parser.add_argument(
        '--progressive-step',
        type=int,
        default=5,
        help='[padding] Step size for progressive mode (default: 5)'
    )
    parser.add_argument(
        '--by-pattern',
        action='store_true',
        help='[padding] Generate variants using different value patterns'
    )
    
    # Composite attack-specific options
    parser.add_argument(
        '--chain',
        nargs='+',
        choices=['substitution', 'typosquatting', 'subdomain', 'padding'],
        default=None,
        help='[composite] Attack types to chain in order'
    )
    parser.add_argument(
        '--preset',
        choices=['stealth', 'typo_homoglyph', 'full_evasion', 'subdomain_padded', 'maximum'],
        default=None,
        help='[composite] Use a predefined attack chain'
    )
    parser.add_argument(
        '--variants-per-stage',
        type=int,
        default=5,
        help='[composite] Max variants per intermediate stage (default: 5)'
    )
    parser.add_argument(
        '--trace',
        action='store_true',
        help='[composite] Show transformation trace for each variant'
    )
    
    # Common options
    parser.add_argument(
        '-d', '--domain-only',
        action='store_true',
        help='Only modify characters in domain'
    )
    parser.add_argument(
        '--depth',
        type=int,
        default=None,
        help='Domain depth: levels from left to target. '
             'E.g., for "login.paypal.com": 1="login", 2="login.paypal"'
    )
    parser.add_argument(
        '-s', '--seed',
        type=int,
        default=None,
        help='Random seed for reproducibility'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show detailed info with colored modifications'
    )
    parser.add_argument(
        '--color',
        choices=['auto', 'always', 'never'],
        default='auto',
        help='Color output: auto (default), always, or never'
    )
    
    args = parser.parse_args()
    
    # Determine color support
    if args.color == 'always':
        use_color = True
    elif args.color == 'never':
        use_color = False
    else:
        use_color = supports_color()
    
    # Run appropriate attack
    if args.attack == 'substitution':
        run_substitution_attack(args, use_color)
    elif args.attack == 'typosquatting':
        run_typosquatting_attack(args, use_color)
    elif args.attack == 'subdomain':
        run_subdomain_injection_attack(args, use_color)
    elif args.attack == 'padding':
        run_length_padding_attack(args, use_color)
    elif args.attack == 'composite':
        run_composite_attack(args, use_color)


if __name__ == '__main__':
    main()
