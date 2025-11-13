import logging
logging.getLogger('numba').setLevel(logging.WARNING)
import re
import pandas as pd
import Levenshtein
import matplotlib.pyplot as plt
import pickle
import umap
import numpy as np

from typing import Type, TypeVar, Callable, Iterable, overload
from os import path, access, R_OK, W_OK
from jmespath.exceptions import JMESPathTypeError
from sklearn.manifold import TSNE
from sklearn.decomposition import PCA
from sklearn.feature_extraction.text import TfidfVectorizer
from openai import OpenAI

from modules.Configures import MiscConfigures, CoreConfigures

T = TypeVar('T')

misc_configs = MiscConfigures()
core_config = CoreConfigures()
logger = misc_configs.get_logger(__name__)
strings = misc_configs.strings

# Decorator for exception handling
def exception_handler(return_type: Type[T] = type(None), default_return_value: T = None):
    def decorator(method: Callable[..., Type[T]]):
        def wrapper(self: object, *args, **kwargs):
            try:
                return method(self, *args, **kwargs)
            except ValueError as e:
                logger.error(f"{e}")
                return default_return_value
            except TypeError as e:
                logger.error(f"{e}")
                return default_return_value
            except KeyError as e: 
                logger.error(f"{e}")
                return default_return_value
            except JMESPathTypeError as e:
                logger.error(f"{e}")
                return default_return_value
            except Exception as e:
                logger.error(f"{e}")
                return default_return_value
        return wrapper
    return decorator

def scatter_visualization(reduced_embeddings, labels=None, title="t-SNE Visualization"):
    plt.figure(figsize=(10, 10))
    if labels is None:
        plt.scatter(reduced_embeddings[:, 0], reduced_embeddings[:, 1])
    else:
        unique_labels = list(set(labels))
        for label in unique_labels:
            indices = [i for i in range(len(labels)) if labels[i] == label]
            plt.scatter(reduced_embeddings[indices, 0], reduced_embeddings[indices, 1], label=label)
    plt.title(title)
    plt.legend()
    plt.show()

@overload
def load_pickle(path: str, expected_type: Type[T]) -> T: ...

@overload
def load_pickle(path: str, expected_type: Type[T], is_iterable: bool) -> list[T]: ...

@overload
def load_pickle(path: str, expected_type: Type[T], *, is_dict: bool) -> dict[str, T]: ...

def load_pickle(_path: str, expected_type:Type[T], is_iterable: bool = False, is_dict: bool = False) -> T | list[T] | dict[str, T]:
    if not (path.exists(_path) and path.isfile(_path) and access(_path, R_OK)): raise FileNotFoundError(f"File not found or cannot be read: {_path}")
    
    try:
        with open(path, 'rb') as f: data = pickle.load(f)
    except Exception as e:
        logger.error(f"Error occurred while loading pickle file: {e}")
        raise
    
    valid_flag = False
    if is_iterable:
        valid_flag = isinstance(data, Iterable) and all(isinstance(item, expected_type) for item in data)

    elif is_dict:
        valid_flag = isinstance(data, dict) and all(isinstance(key, str) and isinstance(value, expected_type) for key, value in data.items())
    else:
        valid_flag = isinstance(data, expected_type)

    if not valid_flag: raise TypeError(f"Expected data type: {expected_type}")

    return data

def save_pickle(data: object, _path: str) -> None:
    if not path.exists(path.dirname(_path)): raise FileNotFoundError(f"Directory not found: {path.dirname(_path)}")
    if not access(path.dirname(_path), W_OK): raise PermissionError(f"Permission denied: {path.dirname(_path)}")

    try:
        with open(_path, 'wb') as f: pickle.dump(data, f)
    except Exception as e:
        logger.error(f"Error occurred while saving pickle file: {e}")
        raise

def format_string(string: str) -> str:
    string = re.sub(r'\s+', ' ', string)
    string = string.replace("\n", "").strip()
    return string

def mapping_id_by_key(key: str, mapping_df: pd.DataFrame, threshold: int = 5) -> str:
    mapping_df = mapping_df.copy()
    indexed_df = mapping_df.set_index(["key"])
    try:
        return indexed_df.loc[key, 'rule_id']
    except KeyError:
        pass
    mapping_df['distance'] = mapping_df['key'].apply(lambda x: Levenshtein.distance(key, x))
    if mapping_df['distance'].min() > threshold:
        return ""
    closest_match_row = mapping_df.loc[mapping_df['distance'].idxmin()]
    return closest_match_row['rule_id']

def umap_reduction(embeddings: np.ndarray, n_components: int) -> np.ndarray:
    reducer = umap.UMAP(n_components=n_components, n_neighbors=2, min_dist=0.1, metric='cosine', random_state=42)
    reduced_embeddings = reducer.fit_transform(embeddings)
    return reduced_embeddings

def tsne(embeddings: np.ndarray, dimension: int) -> np.ndarray:
    tsne = TSNE(n_components=dimension, random_state=42)
    reduced_embeddings = tsne.fit_transform(embeddings)
    return reduced_embeddings

def pca_reduction(embeddings: np.ndarray, n_components: int) -> np.ndarray:
    pca = PCA(n_components=n_components, random_state=42)
    reduced_embeddings = pca.fit_transform(embeddings)
    return reduced_embeddings


def compute_IDF(rules: list[str]):
    def space_tokenizer(text: str) -> list[str]:
        return text.split()
    # 初始化 TfidfVectorizer，只提取 IDF 值
    vectorizer = TfidfVectorizer(use_idf=True, smooth_idf=True, tokenizer=space_tokenizer, token_pattern=None)

    # 擬合語料庫並計算 IDF
    vectorizer.fit(rules)

    # 獲取 IDF 值和對應詞
    idf_values = vectorizer.idf_
    terms = vectorizer.get_feature_names_out()

    # 建立詞和IDF值的 pair
    idf_pairs = sorted(zip(terms, idf_values), key=lambda x: x[1])

    return idf_pairs

def remove_special_characters(text: str, re_pattern: str) -> str:
    text = re.sub(re_pattern, '', text)
    return text

def remove_before_pattern(text: str, re_pattern: str) -> str:
    matches = list(re.finditer(re_pattern, text))
    if matches:
        last_match = matches[-1]
        text = text[last_match.end():].strip()
    return text

def get_non_asoc_rule(gist: str) -> str:
    rule_and_gists_cache = core_config.non_asoc_cache
    for rule, gists in rule_and_gists_cache.items():
        if gist in gists:
            return f"Non-ASOC {rule}"
        
    # create system prompt
    template = core_config.non_asoc_system_prompt_example_template
    examples =""
    for rule, gists in rule_and_gists_cache.items():
        examples += template.format(gists=', '.join(gists), rule=rule)
    system_prompt = core_config.non_asoc_system_prompt + examples
    
    # create non-asoc rules
    user_prompt_template = core_config.non_asoc_user_prompt
    api_key = core_config.openai_api_key
    client = OpenAI(api_key=api_key)
    user_prompt = user_prompt_template + gist
    response = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[
        {
        "role": "system",
        "content": [
            {
            "type": "text",
            "text": system_prompt
            }
        ]
        },
        {
        "role": "user",
        "content": [
            {
            "type": "text",
            "text": user_prompt
            }
        ]
        }
    ],
    response_format={
        "type": "text"
    },
    temperature=1,
    max_completion_tokens=2048,
    top_p=1,
    frequency_penalty=0,
    presence_penalty=0,
    store=False
    )

    non_asoc_rule = f"Non-ASOC {response.choices[0].message.content.strip()}"
    return non_asoc_rule