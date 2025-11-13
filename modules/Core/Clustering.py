import numpy as np
from pandas import DataFrame
from sklearn.cluster import AffinityPropagation
from sklearn.metrics.pairwise import cosine_similarity
from modules.indicator import *
from typing import Literal, TypedDict
from abc import ABC, abstractmethod

Clusters = Literal['AffinityPropagation', 'Placeholder']

def clustering(cluster: Clusters, rules: DataFrame, parameters: dict) -> DataFrame:
    if cluster == 'AffinityPropagation':
        return AffinityPropagationCluster(rules).get_clustering_result(parameters)
    elif cluster == 'Placeholder':
        raise NotImplementedError("PlaceholderCluster is not implemented yet.")
    else:
        raise ValueError(f"Invalid cluster: {cluster}")


class Cluster(ABC):

    @abstractmethod
    def __init__(self, rules: DataFrame):...

    @abstractmethod
    def get_clustering_result(self, parameters : dict) -> DataFrame:...

    @staticmethod
    @abstractmethod
    def get_parameter_dict(self) -> dict:...

class AffinityPropagationCluster(Cluster):

    class Parameters(TypedDict):
        percent: float
        damping: float
        max_iter: int
        affinity: Literal['cosine', 'euclidean']

    def __init__(self, rules: DataFrame):
        self._rules = rules.copy()
        self._default_parameters = {
            # my parameter
            'percent': 50,
            # default parameter of Affinity Propagation
            'damping': 0.85,
            'max_iter': 5000,
            'affinity': 'cosine'
        }

    def _clustering(self, vectors: np.ndarray, 
                  parameters: Parameters) -> tuple[list, float]:
        
        if parameters['affinity'] == "euclidean":
            X = vectors
            affinity = 'euclidean'
            preference_value = None
        elif parameters['affinity'] == "cosine":
            X = cosine_similarity(vectors)
            affinity = 'precomputed'
            preference_value = np.percentile(X, parameters['percent'])
        else: raise ValueError(f"Invalid affinity: {parameters['affinity']}")

        clustering = AffinityPropagation(damping = parameters['damping'], 
                                         max_iter = parameters['max_iter'], 
                                         affinity = affinity, 
                                         preference = preference_value)
        clustering.fit(X)
        score = get_silhouette_score(vectors, clustering.labels_, parameters['affinity'])
        
        return clustering.labels_, score
    
    def get_clustering_result(self, parameters: Parameters) -> DataFrame:
        grouped_rules = self._rules.groupby('main_category')
        for group, rules in grouped_rules:
            vectors = np.vstack(rules['embedding'])
            labels, silhouette_coefficient = self._clustering(vectors, parameters)
            print(f"Silhouette coefficient for {group}: {silhouette_coefficient}")
            self._rules.loc[rules.index, 'label'] = labels
        return self._rules

    @staticmethod
    def get_parameter_dict() -> Parameters:
        return {
            # my parameter
            'percent': 50,
            # default parameter of Affinity Propagation
            'damping': 0.85,
            'max_iter': 5000,
            'affinity': 'cosine'
        }
    
class PlaceholderCluster(Cluster): ...