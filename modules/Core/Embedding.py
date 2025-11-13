import torch
import numpy as np
from abc import ABC, abstractmethod
from typing import Optional
from gensim.models import Word2Vec
from sentence_transformers import SentenceTransformer
import torch.nn as nn
import torch.nn.functional as F

class Autoencoder(nn.Module):
    def __init__(self, input_dim=768, latent_dim=256):
        super(Autoencoder, self).__init__()
        # 編碼器 (Encoder)
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 512),
            nn.LeakyReLU(),
            nn.Linear(512, latent_dim)
        )
        # 解碼器 (Decoder)
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 512),
            nn.LeakyReLU(),
            nn.Linear(512, input_dim)
        )

    def forward(self, x):
        z = self.encoder(x)
        x_hat = self.decoder(z)
        return x_hat, z
    
    def encode(self, x):
        return self.encoder(x)
    
class SelfTraining(nn.Module):
    def __init__(self, tau=1.0):
        super(SelfTraining, self).__init__()
        self.tau = tau  # 設定 Temperature 參數

    def forward(self, embeddings, cluster_centers) -> torch.Tensor:
        # Normalize embeddings and cluster centers
        embeddings_norm = F.normalize(embeddings, p=2, dim=1)
        centers_norm = F.normalize(cluster_centers, p=2, dim=1)
        
        # 計算 cosine similarity
        self.cosine_sim = torch.matmul(embeddings_norm, centers_norm.T)  # (batch_size, num_clusters)
        
        # 溫度調整後的 softmax
        q = F.softmax(self.cosine_sim / self.tau, dim=1)  

        return q

    def target_distribution(self, q) -> torch.Tensor:
        p = (q ** 2) / torch.sum(q ** 2, dim=0, keepdim=True)
        return p / p.sum(dim=1, keepdim=True)

class EmbeddingModel(ABC):
    is_loaded: bool

    @abstractmethod
    def __init__(self, model_path: Optional[str] = None): ...

    @abstractmethod
    def load(self, model_path: str): ...

    @abstractmethod
    def get_embedding(self, keyword: str|list[str]) -> np.ndarray: ...

    @property
    @abstractmethod
    def loaded(self) -> bool: ...

class W2VEmbedding(EmbeddingModel):

    def __init__(self, model_path: Optional[str] = None):
        if model_path is not None:
            self.load(model_path)
        else:
            self.model = None

    def load(self, model_path: str):
        self.model = Word2Vec.load(model_path)

    def get_embedding(self, keyword: str) -> np.ndarray:
        if not self.loaded: raise ValueError("The embedding model is not loaded.")

        embedding = np.zeros(self.model.vector_size)
        if keyword in self.model.wv:
            embedding = self.model.wv.get_vector(keyword, norm=True)
        return embedding

    @property
    def loaded(self) -> bool:
        return (self.model is not None)
    
class MNRLBERTEmbedding(EmbeddingModel):

    def __init__(self, model_path: Optional[str] = None):
        if model_path is not None:
            self.load(model_path)
        else:
            self.model = None

    def load(self, model_path: str):
        self.model = SentenceTransformer(model_path)

    def get_embedding(self, rule_names: list[str]) -> np.ndarray:
        if not self.loaded: raise ValueError("The embedding model is not loaded.")

        embeddings = self.model.encode(rule_names, normalize_embeddings=True, convert_to_numpy=True)
        return embeddings

    @property
    def loaded(self) -> bool:
        return (self.model is not None)
    
class EmbeddingModelWithSelfTraining(ABC):
    is_loaded: bool

    @abstractmethod
    def __init__(self, embedding_model_path: Optional[str] = None, reduction_model_path: Optional[str] = None): ...

    @abstractmethod
    def load(self, model_path: str, reduction_model_path: str): ...

    @abstractmethod
    def get_embedding(self, keywords: list[str]) -> torch.Tensor: ...

    @abstractmethod
    def fit(self, keyword_embeddings: torch.Tensor, cluster_center_embeddings: torch.Tensor, tau: float, lr: float, max_epochs: int) -> torch.Tensor: ...

    @property
    @abstractmethod
    def loaded(self) -> bool: ...

class MNRLBERTEmbeddingWithAutoencoder(EmbeddingModelWithSelfTraining):

    def __init__(self, embedding_model_path: Optional[str] = None, reduction_model_path: Optional[str] = None):
        if embedding_model_path is not None and reduction_model_path is not None:
            self.load(embedding_model_path, reduction_model_path)
        else:
            self.embedding_model = None
            self.reduction_model = None

    def load(self, embedding_model_path: str, reduction_model_path: str):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.embedding_model = SentenceTransformer(embedding_model_path, device=self.device)
        self.reduction_model = Autoencoder(input_dim=768, latent_dim=256).to(self.device)
        self.reduction_model.load_state_dict(torch.load(reduction_model_path, map_location=self.device))

    def get_embedding(self, rule_names: list[str]) -> torch.Tensor:
        
        if not self.loaded: raise ValueError("The embedding model is not loaded.")

        with torch.no_grad():
            embeddings = self.embedding_model.encode(
                rule_names,
                convert_to_tensor=True,
                normalize_embeddings=True,
                precision='float32'
            ).to(self.device)

        return embeddings
    
    def fit(self, rule_name_embeddings: torch.Tensor, cluster_center_embeddings: torch.Tensor, tau: float=1.0, lr: float=0.001, max_epochs: int=100) -> torch.Tensor:
        self_training_layer = SelfTraining(tau=tau).to(self.device)
        # create a new reduction model for fine-tuning to avoid modifying the original model
        reduction_model_finetuned = Autoencoder(input_dim=768, latent_dim=256).to(self.device)
        reduction_model_finetuned.load_state_dict(self.reduction_model.state_dict())
        reduction_model_finetuned.train()
        
        # 只更新 AE 的參數
        optimizer = torch.optim.AdamW(reduction_model_finetuned.parameters(), lr=lr, weight_decay=1e-2)

        for epoch in range(max_epochs):

            # 取得 Autoencoder 的輸出特徵
            _, reduced_embeddings = reduction_model_finetuned(rule_name_embeddings)
            _, reduced_cluster_centers = reduction_model_finetuned(cluster_center_embeddings)

            # 計算 soft cluster assignment
            q: torch.Tensor = self_training_layer(reduced_embeddings, reduced_cluster_centers)
            p = self_training_layer.target_distribution(q)

            # 計算 KL 散度損失 (Self-Training)
            loss = F.kl_div(q.log(), p, reduction='batchmean')

            optimizer.zero_grad()
            loss.backward()
            optimizer.step()

            if epoch % 10 == 0:
                print(f"Epoch [{epoch}/{max_epochs}], Total Loss: {loss.item():.6f}")

        new_reduced_embeddings = reduction_model_finetuned.encode(rule_name_embeddings)
        return new_reduced_embeddings
    
    @property
    def loaded(self) -> bool:
        return (self.embedding_model is not None) and (self.reduction_model is not None)