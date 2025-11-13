import numpy as np
from sklearn.metrics import silhouette_score
from typing import Literal

def get_silhouette_score(vectors: np.ndarray, labels: list, metric: Literal['euclidean', 'cosine']) -> float:
    try:
        silhouette_coefficient = silhouette_score(vectors, labels, metric=metric)
    except Exception as e:
        print(f"Error occurred while calculating silhouette score: {e}")
        silhouette_coefficient = -1
    return silhouette_coefficient