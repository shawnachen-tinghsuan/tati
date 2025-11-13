import pandas as pd
import re
from modules.Configures import CoreConfigures
from modules.Core.DataProcessing import format_rule_name

core_configs = CoreConfigures()

class SnortTagger(object):
    snort_malware_types = core_configs.snort_malware_types
    snort_malware_mediums = core_configs.snort_malware_mediums
    snort_weaknesses = core_configs.snort_weaknesses
    snort_techniques = core_configs.snort_techniques

    def __init__(self, snort_rules: pd.DataFrame):
        self._snort_rules = snort_rules.copy()
        self._snort_rules['malware_type'] = self._snort_rules['rule_name'].apply(self._set_malware_type)
        self._snort_rules['malware_medium'] = self._snort_rules['rule_name'].apply(self._set_malware_medium)
        self._snort_rules['weakness'] = self._snort_rules['rule_name'].apply(self._set_weakness)
        self._snort_rules['technique'] = self._snort_rules['rule_name'].apply(self._set_technique)

    @format_rule_name(remove_prefix=True)
    def _set_malware_type(self, formatted_rule_name: str) -> str:

        # get malware type patterns
        malware_type_patterns = self.snort_malware_types

        # iterate over malware type patterns to append matched malware types
        # if no match is found, return an empty list
        matched_malware_types = []
        for malware_type, pattern in malware_type_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_types.append(malware_type)
        return '|'.join(matched_malware_types)
    
    @format_rule_name(remove_prefix=True)
    def _set_malware_medium(self, formatted_rule_name: str) -> str:

        # get malware medium patterns
        malware_medium_patterns = self.snort_malware_mediums

        # iterate over malware medium patterns to append matched malware mediums
        # if no match is found, return an empty list
        matched_malware_mediums = []
        for malware_medium, pattern in malware_medium_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_mediums.append(malware_medium)
        return '|'.join(matched_malware_mediums)
    
    @format_rule_name(remove_prefix=True)
    def _set_weakness(self, formatted_rule_name: str) -> str:

        # get weakness patterns
        weakness_patterns = self.snort_weaknesses

        # iterate over weakness patterns to append matched weaknesses
        # if no match is found, return an empty list
        matched_weaknesses = []
        for weakness, pattern in weakness_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_weaknesses.append(weakness)
        return '|'.join(matched_weaknesses)
    
    @format_rule_name(remove_prefix=True)
    def _set_technique(self, formatted_rule_name: str) -> str:
        
        # get technique patterns
        technique_patterns = self.snort_techniques

        # iterate over technique patterns to append matched techniques
        # if no match is found, return an empty list
        matched_techniques = []
        for technique, pattern in technique_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_techniques.append(technique)
        return '|'.join(matched_techniques)
    
    @property
    def snort_rules(self):
        return self._snort_rules.copy()
    
class FortinetTagger(object):
    fortinet_malware_types = core_configs.fortinet_malware_types
    fortinet_malware_mediums = core_configs.fortinet_malware_mediums
    fortinet_weaknesses = core_configs.fortinet_weaknesses
    fortinet_techniques = core_configs.fortinet_techniques

    def __init__(self, fortinet_rules: pd.DataFrame):
        self._fortinet_rules = fortinet_rules.copy()
        self._fortinet_rules['malware_type'] = self._fortinet_rules['rule_name'].apply(self._set_malware_type)
        self._fortinet_rules['malware_medium'] = self._fortinet_rules['rule_name'].apply(self._set_malware_medium)
        self._fortinet_rules['weakness'] = self._fortinet_rules['rule_name'].apply(self._set_weakness)
        self._fortinet_rules['technique'] = self._fortinet_rules['rule_name'].apply(self._set_technique)

    @format_rule_name(remove_dot=True)
    def _set_malware_type(self, formatted_rule_name: str) -> str:

        # get malware type patterns
        malware_type_patterns = self.fortinet_malware_types

        # iterate over malware type patterns to append matched malware types
        # if no match is found, return an empty list
        matched_malware_types = []
        for malware_type, pattern in malware_type_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_types.append(malware_type)
        return '|'.join(matched_malware_types)
    
    @format_rule_name(remove_dot=True)
    def _set_malware_medium(self, formatted_rule_name: str) -> str:

        # get malware medium patterns
        malware_medium_patterns = self.fortinet_malware_mediums

        # iterate over malware medium patterns to append matched malware mediums
        # if no match is found, return an empty list
        matched_malware_mediums = []
        for malware_medium, pattern in malware_medium_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_mediums.append(malware_medium)
        return '|'.join(matched_malware_mediums)
    
    @format_rule_name(remove_dot=True)
    def _set_weakness(self, formatted_rule_name: str) -> str:

        # get weakness patterns
        weakness_patterns = self.fortinet_weaknesses

        # iterate over weakness patterns to append matched weaknesses
        # if no match is found, return an empty list
        matched_weaknesses = []
        for weakness, pattern in weakness_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_weaknesses.append(weakness)
        return '|'.join(matched_weaknesses)
    
    @format_rule_name(remove_dot=True)
    def _set_technique(self, formatted_rule_name: str) -> str:
        
        # get technique patterns
        technique_patterns = self.fortinet_techniques

        # iterate over technique patterns to append matched techniques
        # if no match is found, return an empty list
        matched_techniques = []
        for technique, pattern in technique_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_techniques.append(technique)
        return '|'.join(matched_techniques)
    
    @property
    def fortinet_rules(self):
        return self._fortinet_rules.copy()
    
class NonASOCTagger(object):
    non_asoc_malware_types = core_configs.non_asoc_malware_types
    non_asoc_malware_mediums = core_configs.non_asoc_malware_mediums
    non_asoc_weaknesses = core_configs.non_asoc_weaknesses
    non_asoc_techniques = core_configs.non_asoc_techniques

    def __init__(self, non_asoc_rules: pd.DataFrame):
        self._non_asoc_rules = non_asoc_rules.copy()
        self._non_asoc_rules['malware_type'] = self._non_asoc_rules['rule_name'].apply(self._set_malware_type)
        self._non_asoc_rules['malware_medium'] = self._non_asoc_rules['rule_name'].apply(self._set_malware_medium)
        self._non_asoc_rules['weakness'] = self._non_asoc_rules['rule_name'].apply(self._set_weakness)
        self._non_asoc_rules['technique'] = self._non_asoc_rules['rule_name'].apply(self._set_technique)

    @format_rule_name(remove_prefix=True)
    def _set_malware_type(self, formatted_rule_name: str) -> str:

        # get malware type patterns
        malware_type_patterns = self.non_asoc_malware_types

        # iterate over malware type patterns to append matched malware types
        # if no match is found, return an empty list
        matched_malware_types = []
        for malware_type, pattern in malware_type_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_types.append(malware_type)
        return '|'.join(matched_malware_types)
    
    @format_rule_name(remove_prefix=True)
    def _set_malware_medium(self, formatted_rule_name: str) -> str:

        # get malware medium patterns
        malware_medium_patterns = self.non_asoc_malware_mediums

        # iterate over malware medium patterns to append matched malware mediums
        # if no match is found, return an empty list
        matched_malware_mediums = []
        for malware_medium, pattern in malware_medium_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_malware_mediums.append(malware_medium)
        return '|'.join(matched_malware_mediums)
    
    @format_rule_name(remove_prefix=True)
    def _set_weakness(self, formatted_rule_name: str) -> str:

        # get weakness patterns
        weakness_patterns = self.non_asoc_weaknesses

        # iterate over weakness patterns to append matched weaknesses
        # if no match is found, return an empty list
        matched_weaknesses = []
        for weakness, pattern in weakness_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_weaknesses.append(weakness)
        return '|'.join(matched_weaknesses)
    
    @format_rule_name(remove_prefix=True)
    def _set_technique(self, formatted_rule_name: str) -> str:
        
        # get technique patterns
        technique_patterns = self.non_asoc_techniques

        # iterate over technique patterns to append matched techniques
        # if no match is found, return an empty list
        matched_techniques = []
        for technique, pattern in technique_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                matched_techniques.append(technique)
        return '|'.join(matched_techniques)
    
    @property
    def non_asoc_rules(self):
        return self._non_asoc_rules.copy()