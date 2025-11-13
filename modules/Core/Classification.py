import pandas as pd
import re
from modules.Configures import CoreConfigures
from modules.Core.DataProcessing import format_rule_name

core_configs = CoreConfigures()

class SnortClassifier(object):
    snort_main_class = core_configs.snort_main_class
    snort_sub_class = core_configs.snort_sub_class

    def __init__(self, snort_rules: pd.DataFrame):
        self._snort_rules = snort_rules.copy()
        self._snort_rules['main_category'] = self._snort_rules['rule_name'].apply(self._set_main_category)
        # create a dictionary to map rule names to main categories for faster lookup
        rule_to_main_category = self._snort_rules.set_index('rule_name')['main_category'].to_dict()
        self._snort_rules['sub_category'] = self._snort_rules['rule_name'].apply(
            lambda rule_name: self._set_sub_category(rule_name, rule_to_main_category[rule_name])
        )
        # revise the category if the rule's main category is "Other" and sub category is "other"
        mask = (self._snort_rules['main_category'] == 'Other') & (self._snort_rules['sub_category'] == 'other')
        revised_category = self._snort_rules.loc[mask, 'rule_name'].apply(self._revise_category)
        self._snort_rules.loc[mask, ['main_category', 'sub_category']] = pd.DataFrame(revised_category.tolist(), index=revised_category.index)

    @format_rule_name(remove_prefix=False)
    def _set_main_category(self, formatted_rule_name: str) -> str:
        # get main category patterns
        main_category_patterns = self.snort_main_class
        # iterate over main category patterns to assign main category
        # if no match is found, assign "Other" as the main category
        for main_category, pattern in main_category_patterns.items():
            if re.match(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                return main_category
        return "Other"
    
    @format_rule_name(remove_prefix=False)
    def _set_sub_category(self, formatted_rule_name: str, main_category: str) -> str:
        # get sub category patterns
        sub_category_patterns: dict = self.snort_sub_class[main_category]
        # iterate over sub category patterns to assign sub category
        # if no match is found, assign "Other" as the sub category
        for sub_category, pattern in sub_category_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                return sub_category
        return "other"
    
    @format_rule_name(remove_prefix=False)
    def _revise_category(self, formatted_rule_name: str) -> dict:
        sub_category_patterns: dict[str, dict] = self.snort_sub_class
        for main_category, sub_categories in sub_category_patterns.items():
            for sub_category, pattern in sub_categories.items():
                if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                    return {
                        'main_category': main_category,
                        'sub_category': sub_category
                    }
        return {
            'main_category': 'Other',
            'sub_category': 'other'
        }
    
    @property
    def snort_rules(self):
        return self._snort_rules.copy()
    
class FortinetClassifier(object):
    fortinet_main_class = core_configs.fortinet_main_class
    fortinet_sub_class = core_configs.fortinet_sub_class

    def __init__(self, fortinet_rules: pd.DataFrame):
        self._fortinet_rules = fortinet_rules.copy()
        self._fortinet_rules['main_category'] = self._fortinet_rules['rule_name'].apply(self._set_main_category)
         # create a dictionary to map rule names to main categories for faster lookup
        rule_to_main_category = self._fortinet_rules.set_index('rule_name')['main_category'].to_dict()
        self._fortinet_rules['sub_category'] = self._fortinet_rules['rule_name'].apply(
            lambda rule_name: self._set_sub_category(rule_name, rule_to_main_category[rule_name])
        )

    @format_rule_name(remove_prefix=False)
    def _set_main_category(self, formatted_rule_name: str) -> str:
        # get main category patterns
        main_category_patterns: dict[str, list] = self.fortinet_main_class
        # iterate over main category patterns to assign main category
        # if no match is found, assign "Other" as the main category
        for main_category, patterns in main_category_patterns.items():
            for pattern in patterns:
                if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                    return main_category
        return "Other"
    
    @format_rule_name(remove_prefix=False)
    def _set_sub_category(self, formatted_rule_name: str, main_category: str) -> str:
        # get sub category patterns
        sub_category_patterns: dict = self.fortinet_sub_class[main_category]
        # iterate over sub category patterns to assign sub category
        # if no match is found, assign "Other" as the sub category
        for sub_category, pattern in sub_category_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                return sub_category
        return "other"
    
    @property
    def fortinet_rules(self):
        return self._fortinet_rules.copy()
    
class NonASOCClassifier(object):
    non_asoc_main_class = core_configs.non_asoc_main_class
    non_asoc_sub_class = core_configs.non_asoc_sub_class

    def __init__(self, non_asoc_rules: pd.DataFrame):
        self._non_asoc_rules = non_asoc_rules.copy()
        self._non_asoc_rules['main_category'] = self._non_asoc_rules['rule_name'].apply(self._set_main_category)
        # create a dictionary to map rule names to main categories for faster lookup
        rule_to_main_category = self._non_asoc_rules.set_index('rule_name')['main_category'].to_dict()
        self._non_asoc_rules['sub_category'] = self._non_asoc_rules['rule_name'].apply(
            lambda rule_name: self._set_sub_category(rule_name, rule_to_main_category[rule_name])
        )
        # revise the category if the rule's main category is "Other" and sub category is "other"
        mask = (self._non_asoc_rules['main_category'] == 'Other') & (self._non_asoc_rules['sub_category'] == 'other')
        revised_category = self._non_asoc_rules.loc[mask, 'rule_name'].apply(self._revise_category)
        self._non_asoc_rules.loc[mask, ['main_category', 'sub_category']] = pd.DataFrame(revised_category.tolist(), index=revised_category.index)

    @format_rule_name(remove_prefix=False)
    def _set_main_category(self, formatted_rule_name: str) -> str:
        # get main category patterns
        main_category_patterns = self.non_asoc_main_class
        # iterate over main category patterns to assign main category
        # if no match is found, assign "Other" as the main category
        for main_category, pattern in main_category_patterns.items():
            if re.match(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                return main_category
        return "Other"
    
    @format_rule_name(remove_prefix=False)
    def _set_sub_category(self, formatted_rule_name: str, main_category: str) -> str:
        # get sub category patterns
        sub_category_patterns: dict = self.non_asoc_sub_class[main_category]
        # iterate over sub category patterns to assign sub category
        # if no match is found, assign "Other" as the sub category
        for sub_category, pattern in sub_category_patterns.items():
            if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                return sub_category
        return "other"
    
    @format_rule_name(remove_prefix=False)
    def _revise_category(self, formatted_rule_name: str) -> dict:
        sub_category_patterns: dict[str, dict] = self.non_asoc_sub_class
        for main_category, sub_categories in sub_category_patterns.items():
            for sub_category, pattern in sub_categories.items():
                if re.search(pattern, formatted_rule_name, flags=re.IGNORECASE) is not None:
                    return {
                        'main_category': main_category,
                        'sub_category': sub_category
                    }
        return {
            'main_category': 'Other',
            'sub_category': 'other'
        }
    
    @property
    def non_asoc_rules(self):
        return self._non_asoc_rules.copy()