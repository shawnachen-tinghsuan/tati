import pandas as pd

from modules.extract import parse_rule_name_from_announcement
from modules.Configures import MiscConfigures
from modules.Database import TATIDatabase

configs = MiscConfigures()

class Kerberos:
    def __init__(self, database: TATIDatabase):
        self.database = database
        self._unseen_rules = None

    def _get_ann_data(self):
        ann_data = self.database.fetch_publish_gist()
        ann_data = pd.DataFrame(ann_data)
        return ann_data
    
    def _fetch_ann_snort_rules(self, ann_data: pd.DataFrame):
        snort_ann_data = ann_data[ann_data['annSource'] == 57].copy()
        snort_ann_data['rule_name'] = snort_ann_data['publishGist'].apply(
                                        lambda x: parse_rule_name_from_announcement(
                                            x, configs.regex_patterns.ann_removal_strings
                                            )
                                        )
        snort_ann_data = snort_ann_data[snort_ann_data['rule_name'] != ""].copy()
        snort_ann_data.drop_duplicates(subset=['rule_name'], inplace=True)
        snort_ann_data['key'] = snort_ann_data['rule_name'].str.lower().str.replace(' ', '')
        return snort_ann_data

    def _get_clustered_snort_cache(self):
        clustered_snort_cache = self.database.fetch_clustered_cache()
        clustered_snort_cache = pd.DataFrame(clustered_snort_cache)
        clustered_snort_cache['key'] = clustered_snort_cache['rule_name'].str.lower().str.replace(' ', '')
        return clustered_snort_cache

    def _fetch_unseen_rules(self):
        ann_data = self._get_ann_data()
        snort_ann_data = self._fetch_ann_snort_rules(ann_data)
        clustered_snort_cache = self._get_clustered_snort_cache()
        snort_ann_data = snort_ann_data.loc[
                                ~snort_ann_data['key'].isin(clustered_snort_cache['key']), 
                                ['rule_name', 'publishExplain', 'annSource']
                            ].copy()
        self._unseen_rules = snort_ann_data.loc[
            snort_ann_data['rule_name'].str.startswith('NASOC'),
            ['rule_name', 'publishExplain', 'annSource']
        ].copy()
        
    @property
    def unseen_rules(self) -> pd.DataFrame:
        if self._unseen_rules is None:
            self._fetch_unseen_rules()
        return self._unseen_rules