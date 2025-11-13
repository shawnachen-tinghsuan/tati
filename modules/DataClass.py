from typing import TypedDict
from datetime import datetime

class AnnounceDict(TypedDict):
    date: datetime
    annSource: int
    rulename: str
    gist: str

class AllRuleDict(TypedDict):
    id: int
    rule_name: str
    source: int

class SnortRuleDict(TypedDict):
    rule_id: str
    rule_name: str
    rule_explanation: str
    tactic: str
    technique: str

class FortinetRuleDict(TypedDict):
    rule_id: str
    rule_name: str
    rule_desc: str
    impact_data: str
    recommend_act: str
    create_src: str
    update_src: str
    severity_num: int

class CVEAssetDict(TypedDict):
    cve_id: str
    vector_string: str
    base_score: float
    epss: float
    product: str

class RuleIdCVEIdDict(TypedDict):
    rule_id: str
    cve_id: str

class ClusteredCacheDict(TypedDict):
    rule_name: str
    main_category: int
    sub_category: str
    label: int
    malware_type: str
    malware_medium: str
    weakness: str
    technique: str
    rule_id: str