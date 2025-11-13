import pandas as pd
import re
from pandas import DataFrame

from modules.functions import remove_special_characters, remove_before_pattern, get_non_asoc_rule
from modules.Database import TATIDatabase
from modules.Configures import MiscConfigures

misc_config = MiscConfigures()

class TATIDataSetter:
    __instance = None
    __first_init = True

    def __new__(cls, *args, **kwargs):
        cls.__instance = cls.__instance if cls.__instance else super().__new__(cls)
        return cls.__instance
    
    def __init__(self, database: TATIDatabase):
        if not self.__first_init: return
        self.database = database
        self._cache_data = self._read_cache_from_database()
        self._rule_cve_map = self._set_rule_cve_map() 
        self._cluster_cve_map = self._set_cluster_cve_map()
        self._ann_data_without_cve = None
        self._aggregated_ann_data = None
        self._backup_data = {
            'original_cache_data': self._cache_data.copy(),
            'original_ann_data': self._read_announcement_data().copy()
        }
        self.__first_init = False

    @classmethod
    def get_instance(cls) -> 'TATIDataSetter':
        if cls.__instance is None: raise ValueError('Instance not created')
        return cls.__instance

    def _read_cache_from_database(self) -> DataFrame:
        cache_data = self.database.fetch_clustered_cache()
        cache_data = pd.DataFrame(cache_data)
        return cache_data
    
    def _read_announcement_data(self) -> DataFrame:
        ann_data = self.database.fetch_announce()
        ann_data = pd.DataFrame(ann_data)
        ann_data.rename(columns={'rulename': 'rule_name', 'annSource': 'source'}, inplace=True)
        return ann_data
    
    def _parse_asoc_data(self, asoc_data: DataFrame) -> DataFrame:
        # 標準化來自 [57, 98] 來源的偵測規則

        # remove "CVE-\d{4}-\d{4,7}\)" from the rule_name
        asoc_data['rule_name'] = asoc_data['rule_name'].apply(
            lambda x: re.sub(re.compile('^CVE-\d{4}-\d{4,7}\)$'), '', x)
        )
        # remove "CVE-\d{4}-\d{4,7}\" from the rule_name if it is only the rule_name
        asoc_data['rule_name'] = asoc_data['rule_name'].apply(
            lambda x: re.sub(re.compile('^CVE-\d{4}-\d{4,7}$'), '', x)
        )
        # remove the row which has chinese characters in the rule_name
        asoc_data = asoc_data.loc[~asoc_data['rule_name'].str.contains(r'[\u4e00-\u9fff]')]
        # remove the row which has empty
        asoc_data = asoc_data.loc[asoc_data['rule_name']!='', ['date', 'id', 'rule_name', 'source','eventtype']]
        # format the date column to pandas datetime(yyyy-mm-dd hh:mm:ss)
        asoc_data['date'] = pd.to_datetime(asoc_data['date'])
        asoc_data['key'] = asoc_data['rule_name'].str.lower().str.replace(' ', '')
        return asoc_data
    
    def _parse_non_asoc_data(self, non_asoc_data: DataFrame) -> DataFrame:
        # 標準化來自非 [57, 98] 來源的偵測規則

        non_asoc_data.fillna('', inplace=True)
        special_signs_patterns = misc_config.regex_patterns.non_asoc_special_characters
        remove_before_patterns = misc_config.regex_patterns.non_asoc_removal_before_strings
        non_asoc_data['gist'] = non_asoc_data['gist'].apply(lambda x: remove_special_characters(x, special_signs_patterns))
        non_asoc_data['gist'] = non_asoc_data['gist'].apply(lambda x: remove_before_pattern(x, remove_before_patterns))
        non_asoc_data = non_asoc_data.loc[non_asoc_data['gist'].str.strip() != '', ['date', 'id', 'gist', 'source', 'eventtype']]
        non_asoc_data['rule_name'] = non_asoc_data['gist'].apply(lambda x: get_non_asoc_rule(x))
        non_asoc_data.drop(columns=['gist'], inplace=True)
        non_asoc_data['date'] = pd.to_datetime(non_asoc_data['date'])
        non_asoc_data['key'] = non_asoc_data['rule_name'].str.lower().str.replace(' ', '')
        return non_asoc_data

    def _parse_ann_data(self) -> DataFrame:
        ann_data = self._read_announcement_data()

        # filter the data which has source 57 or 98
        asoc_data = ann_data.loc[ann_data['source'].isin([57, 98]), ['date','id', 'rule_name', 'source', 'eventtype']]
        asoc_data = self._parse_asoc_data(asoc_data)
        # filter the data whose source is not 57 or 98
        non_asoc_data = ann_data.loc[~ann_data['source'].isin([57, 98]), ['date', 'id', 'gist', 'source', 'eventtype']]
        non_asoc_data = self._parse_non_asoc_data(non_asoc_data)
        # merge the two dataframes
        ann_data = pd.concat([asoc_data, non_asoc_data], ignore_index=True)
        # sort the data by date
        ann_data.sort_values(by='date', ascending=False, inplace=True)
        return ann_data

    def _parse_cache(self) -> DataFrame:
        # cluster_snort_rule_cache
        cache_data = self._cache_data.copy()
        cache_data['key'] = cache_data['rule_name'].str.lower().str.replace(' ', '')
        return cache_data
    
    def _merge_ann_data(self, ann_data: DataFrame, cache: DataFrame) -> DataFrame:
        # 用來合併 annouce 與 clustered_cache 這兩張表

        ann_data = ann_data.merge(cache, on='key', how='left')
        ann_data.drop(columns=['key', 'rule_name_y'], inplace=True)
        ann_data.rename(columns={'rule_name_x': 'rule_name'}, inplace=True)
        ann_data.fillna('', inplace=True)
        # fill the empty main_category with "Other"
        ann_data.loc[ann_data['main_category']=='', 'main_category'] = 'Other'
        # file the empty sub_category with "other"
        ann_data.loc[ann_data['sub_category']=='', 'sub_category'] = 'other'
        return ann_data

    def _set_cve_data(self) -> pd.DataFrame:
        # 呼叫資料表 cve_asset_view
        # 並將同一 CVE 的 assets 使用 "|" 合併為一個欄位
        # 因此每筆 CVE 與之相關資訊會是唯一

        cve_asset_view = pd.DataFrame(self.database.fetch_cve_asset_view())
        cve_asset_view['product'] = cve_asset_view['product'].fillna('NO_PRODUCT').astype(str)

        collapsed_product_view = cve_asset_view.drop_duplicates(subset=['cve_id', 'product']).copy()
        collapsed_product_view.loc[:, 'product'] = (
              collapsed_product_view.groupby(['cve_id'])['product']
                                    .transform(lambda x: '|'.join(x))
        )
        collapsed_product_view.drop_duplicates(subset=['cve_id'], inplace=True)

        return collapsed_product_view

    def _set_snort_rule_cve_map(self) -> pd.DataFrame:
        # 呼叫資料表 snort_rule_cve

        snort_rule_cve_map = pd.DataFrame(self.database.fetch_snort_rule_cve())
        return snort_rule_cve_map
    
    def _set_fortinet_rule_cve_map(self) -> pd.DataFrame:
        # 呼叫資料表 fortinet_rule_cve

        fortinet_rule_cve_map = pd.DataFrame(self.database.fetch_fortinet_rule_cve())
        return fortinet_rule_cve_map
    # exact matchiing
    def _set_rule_cve_map(self) -> pd.DataFrame:
        # 目標：建立一個從 rule_id 到其直接對應的所有 CVE 資訊的 DataFrame
        # 這個表將取代舊有的 cluster_cve_map，用於更精確的 CVE 合併

        # 1. 取得 CVE 詳細資料
        cve_data = self._set_cve_data()

        # 2. 取得 rule_id 和 cve_id 的對應關係
        snort_rule_cve_map = self._set_snort_rule_cve_map()
        fortinet_rule_cve_map = self._set_fortinet_rule_cve_map()
        rule_cve_map = pd.concat([snort_rule_cve_map, fortinet_rule_cve_map], ignore_index=True)
        rule_cve_map.dropna(subset=['rule_id', 'cve_id'], inplace=True)

        # 3. 將 rule-cve 對應表與 CVE 詳細資料合併
        rule_cve_detail_map = rule_cve_map.merge(cve_data, on='cve_id', how='left')

        # 4. 處理缺失值與型態轉換
        rule_cve_detail_map['product'] = rule_cve_detail_map['product'].fillna('').astype(str)
        rule_cve_detail_map['cve_id'] = rule_cve_detail_map['cve_id'].astype(str)
        rule_cve_detail_map['vector_string'] = rule_cve_detail_map['vector_string'].fillna('NO_VECTOR').astype(str)
        rule_cve_detail_map['base_score'] = rule_cve_detail_map['base_score'].fillna(0.0)
        rule_cve_detail_map['epss'] = rule_cve_detail_map['epss'].fillna(0.0)
        
        # 5. 如果一個 rule_id 對應多個 CVE，將 CVE 資訊合併成單一字串
        rule_cve_detail_map = rule_cve_detail_map.drop_duplicates(subset=['rule_id', 'cve_id'])
        rule_cve_detail_map = rule_cve_detail_map.groupby('rule_id', as_index=False).agg({
            'cve_id': '|'.join,
            'vector_string': '|'.join,
            'base_score': lambda x: '|'.join(map(str, x)),
            'epss': lambda x: '|'.join(map(str, x)),
            'product': lambda x: ';'.join(x)
        })
        
        return rule_cve_detail_map
    # fuzzy matching
    def _set_cluster_cve_map(self) -> pd.DataFrame:
        # clustered_cache 與 snort_cve、fortinet_cve 合併
        # 最終輸出只會有 main_category、label 以及 cve 資訊
        # 本系統是先分主分類再分群
        # 因此 main_category 和 label 的組合可以對應到唯一的 CVE 資訊

        # cluster data
        cluster_data = self._cache_data[['main_category', 'label', 'rule_id']].copy()
        cluster_data.dropna(subset=['rule_id'], inplace=True)
        # cve data
        cve_data = self._set_cve_data()
        # rule cve map
        snort_rule_cve_map = self._set_snort_rule_cve_map()
        fortinet_rule_cve_map = self._set_fortinet_rule_cve_map()
        rule_cve_map = pd.concat([snort_rule_cve_map, fortinet_rule_cve_map])
        # merge the cluster data with the rule cve map
        cluster_cve_map = cluster_data.merge(rule_cve_map, on='rule_id', how='left')
        cluster_cve_map = cluster_cve_map.merge(cve_data, on='cve_id', how='left')
        # remove the duplicated product and fill the empty product with empty string
        cluster_cve_map['product'] = cluster_cve_map['product'].fillna('').astype(str)
        
        # remove the redundant column and the row which has empty cve_id
        cluster_cve_map = cluster_cve_map.drop(columns=['rule_id'])
        cluster_cve_map = cluster_cve_map.dropna(subset=['cve_id'])

        # convert the column to specific type and fill the empty with specific value
        cluster_cve_map['cve_id'] = cluster_cve_map['cve_id'].astype(str)
        cluster_cve_map['vector_string'] = cluster_cve_map['vector_string'].fillna('NO_VECTOR').astype(str)
        cluster_cve_map['base_score'] = cluster_cve_map['base_score'].fillna(0.0)
        cluster_cve_map['epss'] = cluster_cve_map['epss'].fillna(0.0)
            
        cluster_cve_map = cluster_cve_map.drop_duplicates(subset=['main_category', 'label', 'cve_id'])
        cluster_cve_map = cluster_cve_map.groupby(['main_category', 'label'], as_index=False).agg({
            'cve_id': '|'.join,  
            'vector_string': '|'.join,
            'base_score': lambda x: '|'.join(map(str, x)),
            'epss': lambda x: '|'.join(map(str, x)),
            'product': lambda x: ';'.join(x)
        })
        
        return cluster_cve_map

    def _set_announce_without_cve_data(self): #合併announce和rule
        # 合併 ann_data 和 clustered_cache
        # 並把 rule_id 移出
        # 因為如果和 CVE 合併的話 可能會產生多筆工單紀錄
        ann_data = self._parse_ann_data()
        # print("[DEBUG] ann_data.columns:", ann_data.columns.tolist())
        cache = self._parse_cache()
        ann_data = self._merge_ann_data(ann_data, cache)
        ann_data.drop(columns=['source'], inplace=True)
        # print("[DEBUG] ann_data.columns:", ann_data.columns.tolist())
        self._ann_data_without_cve = ann_data

    def _set_aggregated_ann_data(self):
        # 將已合併CVE資訊的clustered_cache資料表
        # 與沒有CVE資訊的工單資料(ann_data_without_cve)左合併
        # 採用 main_category 和 label 的組合可以對應到唯一的 CVE 資訊
        # 由於 cluster_cve_map 不會重複可以安心合併
        rule_cve_map = self._rule_cve_map
        #rule_cve_map['main_category'] = rule_cve_map['main_category'].astype(str)
        #rule_cve_map['label'] = rule_cve_map['label'].astype(str)
        cluster_cve_map = self._cluster_cve_map
        cluster_cve_map['main_category'] = cluster_cve_map['main_category'].astype(str)
        cluster_cve_map['label'] = cluster_cve_map['label'].astype(str)

        ann_data_with_rule_id = self.ann_data_without_cve # 此變數現在包含 rule_id
        ann_data_with_rule_id['main_category'] = ann_data_with_rule_id['main_category'].astype(str)
        ann_data_with_rule_id['label'] = ann_data_with_rule_id['label'].astype(str)
        # ann_data_without_cve = self._ann_data_without_cve
        # ann_data_without_cve['main_category'] = ann_data_without_cve['main_category'].astype(str)
        # ann_data_without_cve['label'] = ann_data_without_cve['label'].astype(str)
        result = ann_data_with_rule_id.merge(rule_cve_map, on='rule_id', how='left')
        #result = ann_data_without_cve.merge(cluster_cve_map, on=['main_category', 'label'], how='left')
        result['id'] = result['id'].astype(int)
        result['cve_id'].fillna('', inplace=True)
        result['vector_string'].fillna('', inplace=True)
        result['base_score'].fillna('', inplace=True)
        result['epss'].fillna('', inplace=True)
        result['product'].fillna('', inplace=True)
        self._aggregated_ann_data = result
        
    def renew(self, new_cache_data: pd.DataFrame):
        self.database.insert_data_from_dataframe(
                    'clustered_cache', 
                    new_cache_data,
                    'replace'
                    )
        self._cache_data = new_cache_data
        #self._cluster_cve_map = self._set_cluster_cve_map()
        self._rule_cve_map = self._set_rule_cve_map()
        self._set_announce_without_cve_data()
        self._set_aggregated_ann_data()
    
    @property
    def ann_data_without_cve(self) -> DataFrame:
        if self._ann_data_without_cve is None: self._set_announce_without_cve_data()
        return self._ann_data_without_cve
    
    @property
    def aggregated_ann_data(self) -> DataFrame:
        if self._aggregated_ann_data is None: self._set_aggregated_ann_data()
        return self._aggregated_ann_data.copy()
    
    @property
    def cache_data(self) -> DataFrame:
        return self._cache_data.copy()
    
    @property
    def cluster_cve_map(self) -> DataFrame:
        return self._cluster_cve_map.copy()