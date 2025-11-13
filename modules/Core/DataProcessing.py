import pandas as pd
import re
import numpy as np
from modules.Configures import MiscConfigures, CoreConfigures
from typing import Callable
from functools import wraps
from modules.Core.Embedding import EmbeddingModel, EmbeddingModelWithSelfTraining

misc_configs = MiscConfigures()
core_configs = CoreConfigures()

def format_rule_name(remove_prefix=False, remove_version=False, remove_dot=False):
    def decorator(method: Callable):
        @wraps(method)
        def wrapper(self: object, rule_name: str, *args, **kwargs):

            # covert rule name to lowercase
            formatted_rule_name = rule_name.lower()

            # remove special characters
            special_characters_pattern = misc_configs.regex_patterns.special_characters
            formatted_rule_name = re.sub(special_characters_pattern, ' ', formatted_rule_name, flags=re.IGNORECASE)

            # remove version number
            if remove_version:
                formatted_rule_name = re.sub(misc_configs.regex_patterns.version, ' ', formatted_rule_name, flags=re.IGNORECASE)

            # remove "snort rule" prefix if is_remove_prefix is True
            if remove_prefix:
                formatted_rule_name = re.sub(misc_configs.regex_patterns.prefix, '', formatted_rule_name, flags=re.IGNORECASE)

            # remove dot
            if remove_dot:
                formatted_rule_name = formatted_rule_name.replace('.', ' ')

            # remove redundant whitespaces
            formatted_rule_name = re.sub(r'\s+', ' ', formatted_rule_name)

            # strip whitespaces
            formatted_rule_name = formatted_rule_name.strip()

            return method(self, formatted_rule_name, *args, **kwargs)
        return wrapper
    return decorator

class KnowledgeBasedClassificationPreprocessor:
    def __init__(self, rules: pd.DataFrame):
        self._rules = rules.copy()
        self._rules = self._rules[self._rules['rule_name'] != '']
        self._rules.drop('id', axis=1, inplace=True)
        # Step 1.1: rename the "source" column to be more readable
        self._rules.loc[self._rules['source'] == 57, ['source']] = 'snort'
        self._rules.loc[self._rules['source'] == 98, ['source']] = 'fortinet'
        self._rules.loc[self._rules['source'] == 100, ['source']] = 'non_asoc'
        # Step 1.2: there are too many redundant whitespace in the rule_name column, 
        # so I use "matching_key" as the key to match the rules
        self._rules['matching_key'] = self._rules['rule_name'].str.lower()
        self._rules['matching_key'] = self._rules['matching_key'].str.replace(' ', '')
        self._rules.drop_duplicates(subset=['matching_key'], inplace=True)
        self._rules = self._rules[~self._rules['rule_name'].apply(self._contains_chinese)]

    def _contains_chinese(self, text):
        return bool(re.search(r"[\u4e00-\u9fff]", text))

    @property
    def rules(self):
        return self._rules

def embed_rule_name(rules: pd.DataFrame, embedding_model: EmbeddingModel) -> pd.DataFrame:
    rules = rules.copy()
    rule_names = rules['rule_name'].tolist()
    embeddings = embedding_model.get_embedding(rule_names)
    rules['embedding'] = embeddings.tolist()
    return rules

def embed_rule_name_with_self_training(rules: pd.DataFrame, cluster_centers: list[str], embedding_model: EmbeddingModelWithSelfTraining):
    rules = rules.copy()
    # Ensure the 'embedding' column exists
    rules['embedding'] = np.nan
    # group by with the "main_category" column
    grouped_rules = rules.groupby('main_category')
    for main_category, group in grouped_rules:
        # get the cluster centers of the current main category
        current_cluster_centers = [center for center in cluster_centers if center in group['rule_name'].tolist()]
        # get the embeddings of the current cluster centers
        known_cluster_center_embeddings = embedding_model.get_embedding(current_cluster_centers)
        # get the embeddings of the current group
        rule_name_embeddings = embedding_model.get_embedding(group['rule_name'].tolist())
        # train the embedding model with self-training
        embeddings_with_self_training = embedding_model.fit(rule_name_embeddings, known_cluster_center_embeddings, tau=0.05, lr=0.01, max_epochs=100)
        # convert Tenser to numpy
        embeddings_with_self_training = embeddings_with_self_training.cpu().detach().numpy()
       # create a DataFrame to store the embeddings
        group['embedding'] = embeddings_with_self_training.tolist()
        # update the rules with the new embeddings
        rules.update(group)
    return rules