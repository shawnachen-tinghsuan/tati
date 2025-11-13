import re

def parse_rule_name_from_announcement(announcement: str, removal_patterns: str, match_pattern: str = r'\((.+)\)') -> str:
    _removal_patterns = re.compile(removal_patterns)
    _match_pattern = re.compile(match_pattern)
    announcement = re.sub(_removal_patterns, "", announcement)
    if (rule := _match_pattern.search(announcement)): return rule.group(1)
    return ""

def parse_CVE_from_announcement(announcement: str, pattern: str = r'(CVE-\d{4}-\d{4,7})') -> str:
    if (cve := re.compile(pattern).findall(announcement)): return '|'.join(list(set(cve)))
    return ""