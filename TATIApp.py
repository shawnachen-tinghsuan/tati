import pandas as pd
from modules.Database import TATIDatabase
from modules.Configures import MiscConfigures, CoreConfigures
from modules.Core.DataProcessing import KnowledgeBasedClassificationPreprocessor as KBPreprocessor, embed_rule_name
from modules.Core.Classification import SnortClassifier, FortinetClassifier, NonASOCClassifier
from modules.Core.Tagging import SnortTagger, FortinetTagger, NonASOCTagger
from modules.Core.Embedding import MNRLBERTEmbedding
from modules.Core.Clustering import clustering, AffinityPropagationCluster
from modules.functions import mapping_id_by_key

# set up the database and configures
database = TATIDatabase()
misc_config = MiscConfigures()
core_config = CoreConfigures()

# get the data from the research.allrules table
rules = database.fetch_all_rules()
rules = pd.DataFrame(rules, columns=misc_config.dataframe_columns.all)


## Step 1: pre-process the data
kb_preprocessor = KBPreprocessor(rules)
rules = kb_preprocessor.rules

## Step 2: Knowledge-based classification
# Step 2.1: classify the snort rules
snort_rules = rules.loc[rules['source'] == 'snort']
snort_classifier = SnortClassifier(snort_rules)
snort_rules = snort_classifier.snort_rules
# Step 2.2: classify the fortinet rules
fortinet_rules = rules.loc[rules['source'] == 'fortinet']
fortinet_classifier = FortinetClassifier(fortinet_rules)
fortinet_rules = fortinet_classifier.fortinet_rules
# Step 2.3: classify the non_asoc rules
non_asoc_rules = rules.loc[rules['source'] == 'non_asoc']
non_asoc_classifier = NonASOCClassifier(non_asoc_rules)
non_asoc_rules = non_asoc_classifier.non_asoc_rules

## Step 3: Tagging the rules with malware_types, malware_medium, weakness, and technique
# Step 3.1: tag the snort rules
snort_tagger = SnortTagger(snort_rules)
snort_rules = snort_tagger.snort_rules
# Step 3.2: tag the fortinet rules
fortinet_tagger = FortinetTagger(fortinet_rules)
fortinet_rules = fortinet_tagger.fortinet_rules
# Step 3.3: tag the non_asoc rules
non_asoc_tagger = NonASOCTagger(non_asoc_rules)
non_asoc_rules = non_asoc_tagger.non_asoc_rules


all_rules = pd.concat([snort_rules, fortinet_rules, non_asoc_rules], ignore_index=True)

## Step 4: Embedding the rules
# Step 4.1: embed the snort rules
MNRL_BERT_model = MNRLBERTEmbedding(core_config.MNRL_BERT_embedding_model)
all_rules = embed_rule_name(all_rules, MNRL_BERT_model)

## Step 6: Clustering the rules
parameters = AffinityPropagationCluster.get_parameter_dict()
parameters['percent'] = 50
parameters['damping'] = 0.85
parameters['max_iter'] = 5000
parameters['affinity'] = 'cosine'
clustered_rules = clustering('AffinityPropagation', all_rules, parameters)

## Step 7: Cache the clustered rules
# Step 7.1: map the snort rule id to the clustered rules
snort_id_names = pd.DataFrame(database.fetch_snort_rules_id_name())
snort_id_names.dropna(inplace=True, subset=['rule_name'])
snort_id_names['key'] = snort_id_names['rule_name'].str.lower().str.replace(' ', '')
snort_clustered_rules = clustered_rules.loc[clustered_rules['source'] == 'snort'].copy()
snort_clustered_rules['key'] = snort_clustered_rules['rule_name'].str.lower().str.replace(' ', '')
snort_clustered_rules['rule_id'] = snort_clustered_rules['key'].apply(lambda x: mapping_id_by_key(x, snort_id_names, 5))
# Step 7.2 map the fortinet rule id to the clustered rules
fortinet_id_names = pd.DataFrame(database.fetch_fortinet_rules_id_name())
fortinet_id_names.dropna(inplace=True, subset=['rule_name'])
fortinet_id_names['key'] = fortinet_id_names['rule_name'].str.lower().str.replace(' ', '')
fortinet_clustered_rules = clustered_rules.loc[clustered_rules['source'] == 'fortinet'].copy()
fortinet_clustered_rules['key'] = fortinet_clustered_rules['rule_name'].str.lower().str.replace(' ', '')
fortinet_clustered_rules['rule_id'] = fortinet_clustered_rules['key'].apply(lambda x: mapping_id_by_key(x, fortinet_id_names, 5))
# Step 7.3: map the non_asoc rule id to the clustered rules
non_asoc_clustered_rules = clustered_rules.loc[clustered_rules['source'] == 'non_asoc'].copy()
non_asoc_clustered_rules['key'] = non_asoc_clustered_rules['rule_name'].str.lower().str.replace(' ', '')
non_asoc_clustered_rules['rule_id'] = ""
# Step 7.3: concatenate the snort and fortinet clustered rules
new_clustered_cache = pd.concat([snort_clustered_rules, fortinet_clustered_rules, non_asoc_clustered_rules], ignore_index=True)
new_clustered_cache = new_clustered_cache[misc_config.dataframe_columns.clustered_rules]
# Step 7.4: update old clustered cache's labels
old_clustered_cache = database.fetch_clustered_cache()
old_clustered_cache = pd.DataFrame(old_clustered_cache, columns=misc_config.dataframe_columns.clustered_rules)
clustered_cache = old_clustered_cache.copy()
clustered_cache.set_index('rule_name', inplace=True)
new_labels = new_clustered_cache.set_index('rule_name')['label']
clustered_cache['label'].update(new_labels)
clustered_cache.reset_index(inplace=True)
# Step 7.5: insert the new clustered rules into the old clustered cache
new_rules_only = new_clustered_cache[~new_clustered_cache['rule_name'].isin(old_clustered_cache['rule_name'])]
clustered_cache = pd.concat([clustered_cache, new_rules_only], ignore_index=True)
# Step 7.4: cache the clustered rules
database.insert_data_from_dataframe(
                    'clustered_cache', 
                    clustered_cache[misc_config.dataframe_columns.clustered_rules],
                    'replace'
                    )

database.close()