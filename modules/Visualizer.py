import matplotlib.colors as mcolors
import plotly.graph_objects as go
from more_itertools import unique_everseen
import matplotlib.pyplot as plt
class Visualizer(object):
    def __ini__():
        pass

    @staticmethod
    def scatter_2d(reduced_embeddings, labels=None, point_labels=None, title="t-SNE Visualization"):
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

    @staticmethod
    def scatter_3d(reduced_embeddings, labels=None, point_labels=None, title="t-SNE 3D Visualization"):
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

    @staticmethod
    def rotating_scatter_3d(reduced_embeddings, labels=None, point_labels=None, title="t-SNE 3D Visualization", azimuth=0, elevation=0):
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
        ax.view_init(elev=elevation, azim=azimuth)
        plt.show()

    @staticmethod
    def interactive_scatter_3d(reduced_embeddings, labels=None, point_labels=None, title="t-SNE 3D Visualization"):
        # 如果沒有標籤，創建一個空標籤列表
        if labels is None:
            labels = [''] * len(reduced_embeddings)

        # 創建一個顏色對應的色盤，顏色數量和標籤數量相同
        color_map = plt.get_cmap('tab20')
        colors = [color_map(i) for i in range(20)]
        colors = [mcolors.to_hex(c) for c in colors]

        # 創建一個圖表對象
        fig = go.Figure()
        unique_labels = list(unique_everseen(labels))
        for idx, label in enumerate(unique_labels):
            indices = [i for i in range(len(labels)) if labels[i] == label]
            fig.add_trace(go.Scatter3d(
                x=reduced_embeddings[indices, 0],
                y=reduced_embeddings[indices, 1],
                z=reduced_embeddings[indices, 2],
                mode='markers',
                marker=dict(size=5, color=colors[idx]),  # 為每個標籤分配不同的顏色
                name=str(label)
            ))
            
            # 添加點標籤（如果有）
            if point_labels is not None:
                for i in indices:
                    fig.add_trace(go.Scatter3d(
                        x=[reduced_embeddings[i, 0]],
                        y=[reduced_embeddings[i, 1]],
                        z=[reduced_embeddings[i, 2]],
                        mode='text',
                        text=[point_labels[i]],
                        textposition='top center'
                    ))

        # 設定圖表標題和佈局
        fig.update_layout(
            title=title,
            scene=dict(
                xaxis_title='X',
                yaxis_title='Y',
                zaxis_title='Z'
            ),
            margin=dict(l=0, r=0, b=0, t=40)
        )

        # 顯示互動式圖表
        fig.show()