import matplotlib.pyplot as plt
from seaborn import heatmap
from numpy import ndarray
from typing import Optional
from more_itertools import unique_everseen

def contrast_similarity_heatmap(matrix1: ndarray, matrix2: ndarray, title1: Optional[str]="matrix1", title2: Optional[str]="matrix2") -> None:
    fig = plt.figure(figsize=(19, 9))
    ax1 = fig.add_subplot(121)
    heatmap(matrix1, annot=True, fmt=".2f", cmap='coolwarm', linewidth=0.5, vmin=-1, vmax=1, ax=ax1)
    ax1.title.set_text(title1)

    ax1 = fig.add_subplot(122)
    heatmap(matrix2, annot=True, fmt=".2f", cmap='coolwarm', linewidth=0.5, vmin=-1, vmax=1, ax=ax1)
    ax1.title.set_text(title2)

    plt.tight_layout()
    plt.show()


def plot_3d_embedding_scatter(reduced_embeddings, labels=None, point_labels=None, title="t-SNE 3D Visualization"):
        fig = plt.figure(figsize=(10, 10))
        ax = fig.add_subplot(111, projection='3d')
        
        # 使用 color_map，如果未指定，使用 tab20 顏色圖（適合20種顏色以下的分類）
        color_map = plt.cm.get_cmap('tab20', len(set(labels)) if labels is not None else 1)
        
        if labels is None:
            ax.scatter(reduced_embeddings[:, 0], reduced_embeddings[:, 1], reduced_embeddings[:, 2], c='blue')  # 默認藍色
            if point_labels is not None:
                for i, label in enumerate(point_labels):
                    ax.text(reduced_embeddings[i, 0], reduced_embeddings[i, 1], reduced_embeddings[i, 2], label, fontsize=9)
        else:
            unique_labels = list(unique_everseen(labels))
            for idx, label in enumerate(unique_labels):
                indices = [i for i in range(len(labels)) if labels[i] == label]
                color = color_map(idx)  # 根據標籤索引從顏色圖中獲取顏色
                ax.scatter(reduced_embeddings[indices, 0], reduced_embeddings[indices, 1], reduced_embeddings[indices, 2], 
                        label=label, color=color)
                if point_labels is not None:
                    for i in indices:
                        ax.text(reduced_embeddings[i, 0], reduced_embeddings[i, 1], reduced_embeddings[i, 2], point_labels[i], fontsize=9)
        
        ax.set_title(title)
        ax.legend()
        plt.show()

def plot_2d_embedding_scatter(reduced_embeddings, labels=None, point_labels=None, title="t-SNE Visualization"):
        plt.figure(figsize=(10, 10))
        
        # 如果沒有提供 color_map，使用預設的彩色圖
        color_map = plt.get_cmap('tab20', len(set(labels)) if labels is not None else 1)
        
        if labels is None:
            plt.scatter(reduced_embeddings[:, 0], reduced_embeddings[:, 1], c='blue')  # 默認顏色為藍色
            if point_labels is not None:
                for i, label in enumerate(point_labels):
                    plt.text(reduced_embeddings[i, 0], reduced_embeddings[i, 1], label, fontsize=9)
        else:
            unique_labels = list(unique_everseen(labels))
            for idx, label in enumerate(unique_labels):
                indices = [i for i in range(len(labels)) if labels[i] == label]
                plt.scatter(reduced_embeddings[indices, 0], reduced_embeddings[indices, 1], label=label, 
                            c=[color_map(idx)])  # 為每個標籤指定不同顏色
                if point_labels is not None:
                    for i in indices:
                        plt.text(reduced_embeddings[i, 0], reduced_embeddings[i, 1], point_labels[i], fontsize=9)

        plt.title(title)
        plt.legend()
        plt.show()