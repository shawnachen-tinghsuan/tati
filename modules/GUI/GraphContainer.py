import plotly.graph_objects as go
import plotly.express as px
import numpy as np
import pandas as pd

from PySide6.QtWidgets import QFileDialog
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage, QWebEngineDownloadRequest
from typing import Self, TypedDict
from more_itertools import collapse
from collections import Counter

from modules.File import File

class BaseContainer(QWebEngineView):
    class AggregatedData(TypedDict):
        labels: list[str]
        values: list[int]
        parents: list[str]

    def __init__(self, ann_data: pd.DataFrame):
        super().__init__()
        self.ann_data = ann_data.copy()
        self.aggregated_data: dict | pd.DataFrame = None
        self.figure_layout_info: dict = None
        self.figure: go.Figure = None
        self.figure_config: dict = None

    def set_page(self) -> Self:
        self.profile = QWebEngineProfile()
        self._page = QWebEnginePage(self.profile)
        self.setPage(self._page)
        return self
    
    def set_download_event(self) -> Self:
        self._page.profile().downloadRequested.connect(self.handle_download)
        return self
    
    def aggregate(self) -> Self: raise NotImplementedError("Please implement this method in subclass.")

    def set_figure(self) -> Self: raise NotImplementedError("Please implement this method in subclass.")

    def config_figure_layout(self, **kwargs) -> Self:
        if self.figure_layout_info is not None: return self
        self.figure_layout_info = kwargs
        return self

    def set_figure_layout(self) -> Self:
        self.figure.update_layout(**self.figure_layout_info)
        return self

    def set_figure_config(self, filename: str) -> Self:
        if self.figure_config is not None: return self
        config = {
            'toImageButtonOptions': {
                'format': 'png',
                'filename': filename,
                'height': 600,
                'width': 800,
                'scale': 2
            },
            'displaylogo': False,
        }
        self.figure_config = config
        return self
    
    def show_graph(self):
        self.aggregate().set_figure().set_figure_layout()
        self.setHtml(self.figure.to_html(include_plotlyjs='cdn', config=self.figure_config))

    def update_graph(self, new_data: pd.DataFrame) -> Self:
        self.ann_data = new_data
        return self
    
    def handle_download(self, request: QWebEngineDownloadRequest):
        options = QFileDialog.Option.DontConfirmOverwrite
        target_file = File.QT_save_file(self, "Save Image As", "Images (*.png)", options)
        if target_file.empty: request.cancel()
        else:
            request.setDownloadDirectory(target_file.directory)
            request.setDownloadFileName(target_file.name)
            request.accept()

class Top10CWEContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame):
        super().__init__(ann_data)
    
    def aggregate(self) -> Self:
        weakness = self.ann_data.loc[self.ann_data['weakness']!="", 'weakness']
        CWEs = list(collapse(weakness.apply(lambda x: str(x).split('|')).to_list()))
        CWE_counts = Counter(CWEs)
        top_10_CWEs = CWE_counts.most_common(10)
        CWE_labels = [item[0] for item in top_10_CWEs]
        CWE_values = [item[1] for item in top_10_CWEs]
        self.aggregated_data = BaseContainer.AggregatedData(
            labels=CWE_labels,
            values=CWE_values,
            parents=None
        )
        return self

    def set_figure(self) -> Self:
        self.figure = go.Figure(go.Bar(
            x=self.aggregated_data['values'],
            y=self.aggregated_data['labels'],
            orientation='h',
            marker=dict(color='blue'),
        ))
        return self
    
class Top10TechniquesContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame):
        super().__init__(ann_data)
    
    def aggregate(self) -> Self:
        technique = self.ann_data.loc[self.ann_data['technique']!="", 'technique']
        techniques = list(collapse(technique.apply(lambda x: str(x).split('|')).to_list()))
        technique_counts = Counter(techniques)
        top_10_techniques = technique_counts.most_common(10)
        technique_labels = [item[0] for item in top_10_techniques]
        technique_values = [item[1] for item in top_10_techniques]
        self.aggregated_data = BaseContainer.AggregatedData(
            labels=technique_labels,
            values=technique_values,
            parents=None
        )
        return self

    def set_figure(self) -> Self:
        self.figure = go.Figure(go.Bar(
            x=self.aggregated_data['values'],
            y=self.aggregated_data['labels'],
            orientation='h',
            marker=dict(color='blue'),
        ))
        return self
    
class ClassificationSummaryContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame):
        super().__init__(ann_data)

    def aggregate(self) -> Self:
        value_counts = self.ann_data.groupby(['main_category', 'sub_category']).size().reset_index(name='count')

        labels = (
                    ["rules"] + 
                    list(value_counts['main_category'].unique()) + 
                    list(value_counts['sub_category'])
        )
        parents = (
                    [""] + 
                    ["rules"] * len(value_counts['main_category'].unique()) + 
                    list(value_counts['main_category'])
        )
        values = (
                    [len(self.ann_data)] + 
                    [value_counts.loc[value_counts['main_category'] == mc, 'count'].sum() for mc in value_counts['main_category'].unique()] + 
                    list(value_counts['count'])
        )
        self.aggregated_data = BaseContainer.AggregatedData(
            labels=labels,
            values=values,
            parents=parents
        )
        return self
    
    def set_figure(self) -> Self:
        self.figure = go.Figure(go.Sunburst(
            labels=self.aggregated_data['labels'],
            parents=self.aggregated_data['parents'],
            values=self.aggregated_data['values'],
            branchvalues='total'
        ))
        return self
    
class Top5MalwareTypesContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame):
        super().__init__(ann_data)

    def aggregate(self) -> Self:
        malware_type = self.ann_data.loc[self.ann_data['malware_type']!="", 'malware_type']
        malware_types = list(collapse(malware_type.apply(lambda x: str(x).split('|')).to_list()))
        malware_counts = Counter(malware_types)
        top_5_malware = malware_counts.most_common(5)
        malware_labels = [item[0] for item in top_5_malware]
        malware_values = [item[1] for item in top_5_malware]
        self.aggregated_data = BaseContainer.AggregatedData(
            labels=malware_labels,
            values=malware_values,
            parents=None
        )
        return self
    
    def set_figure(self) -> Self:
        self.figure = go.Figure(
                                 data=[go.Pie(
                                            labels=self.aggregated_data['labels'], 
                                            values=self.aggregated_data['values'], 
                                            hole=.4, 
                                            hoverinfo="label+percent"
                                        )]
        )
        return self
    
class Top5MalwareMediumsContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame):
        super().__init__(ann_data)

    def aggregate(self) -> Self:
        malware_medium = self.ann_data.loc[self.ann_data['malware_medium']!="", 'malware_medium']
        malware_mediums = list(collapse(malware_medium.apply(lambda x: str(x).split('|')).to_list()))
        medium_counts = Counter(malware_mediums)
        top_5_mediums = medium_counts.most_common(5)
        medium_labels = [item[0] for item in top_5_mediums]
        medium_values = [item[1] for item in top_5_mediums]
        self.aggregated_data = BaseContainer.AggregatedData(
            labels=medium_labels,
            values=medium_values,
            parents=None
        )
        return self
    
    def set_figure(self) -> Self:
        self.figure = go.Figure(
                                 data=[go.Pie(
                                            labels=self.aggregated_data['labels'], 
                                            values=self.aggregated_data['values'], 
                                            hole=.4, 
                                            hoverinfo="label+percent"
                                        )]
        )
        return self
    
class RiskAssessmentContainer(BaseContainer):
    def __init__(self, ann_data: pd.DataFrame, auxiliary_data: pd.DataFrame):
        super().__init__(ann_data)
        self.auxiliary_data = auxiliary_data.copy()

    def aggregate(self) -> Self:
        # compute the size of each cluster
        cluster_occurrence_df = self.ann_data.groupby(['main_category', 'label']).size().reset_index(name='cluster_occurrence')

        # calculate the number of clusters for each cluster
        duration_cluster_data = self.ann_data[['main_category', 'label']].copy()
        duration_cluster_data.drop_duplicates(inplace=True)
        duration_cluster_data = duration_cluster_data.merge(cluster_occurrence_df, on=['main_category', 'label'], how='left')
        
        # map each cluster to its related CVE data
        duration_cve_data = duration_cluster_data.merge(self.auxiliary_data, on=['main_category', 'label'], how='left')

        # explode the data to get the individual CVE data
        duration_cve_data['cve_id'] = duration_cve_data['cve_id'].str.split('|')
        duration_cve_data['vector_string'] = duration_cve_data['vector_string'].str.split('|')
        duration_cve_data['base_score'] = duration_cve_data['base_score'].str.split('|')
        duration_cve_data['epss'] = duration_cve_data['epss'].str.split('|')
        duration_cve_data['product'] = duration_cve_data['product'].str.split(';')
        duration_cve_data = duration_cve_data.explode(['cve_id', 'vector_string', 'base_score', 'epss', 'product'], ignore_index=True)

        # remove duplicates rows by ['main_category', 'label', 'cve_id']
        duration_cve_data.drop_duplicates(subset=['main_category', 'label', 'cve_id'], inplace=True)

        # group the data by CVE ID, vector string, base score, EPSS score, and product to get the sum of the cluster occurrence
        result = duration_cve_data.groupby(['cve_id', 'vector_string', 'base_score', 'epss', 'product'], as_index=False)['cluster_occurrence'].sum()
        # rename "cluster_occurrence" to "sum_of_cluster_occurrence"
        result: pd.DataFrame = result.rename(columns={'cluster_occurrence': 'sum_of_cluster_occurrence'})
        # convert the data types of the columns
        result['cve_id'] = result['cve_id'].astype(str)
        result['vector_string'] = result['vector_string'].astype(str)
        result['base_score'] = result['base_score'].astype(float)
        result['epss'] = result['epss'].astype(float)
        result['product'] = result['product'].astype(str)
        # fill the missing values with proper values
        result['vector_string'] = result['vector_string'].fillna('NO_VECTOR')
        result['product'] = result['product'].fillna('NO_PRODUCT')
        result['base_score'] = result['base_score'].fillna(0.0)
        result['epss'] = result['epss'].fillna(0.0)

        # extract the products from the exploded_data and add newline after every 3 product
        result['product'] = result['product'].apply(
            lambda x: "<br>".join(
                [" , ".join(str(x).split('|')[i:i+3]) for i in range(0, len(str(x).split('|')), 3)]
            )
        )

        # limit the length of the product string to 100 characters
        result['short_product'] = result['product'].apply(lambda x: x[:100] + '...' if len(x) > 100 else x)
        # set the risk score as the multiplication of the CVSS and EPSS scores
        result['risk_score'] = result['base_score'] * result['epss']
        # adjust the cluster size to make the bubbles larger
        result['adjusted_cluster_occurrence'] = np.log1p(result['sum_of_cluster_occurrence']) * 10000
        self.aggregated_data = result
        return self

    def set_figure(self) -> Self:
        self.figure = px.scatter(
            self.aggregated_data,
            x='base_score',
            y='epss',
            size='adjusted_cluster_occurrence',
            color='risk_score',
            hover_name='cve_id',
            labels={'base_score': 'CVSS Score', 'epss': 'EPSS Score'},
            title='Risk Assessment Bubble Chart',
            size_max=60
        )
        return self
    
    def set_traces_template(self) -> Self:
        self.figure.update_traces(
            hovertemplate=(
                "<b>%{hovertext}</b><br>" +
                "CVSS Score: %{x}<br>" +
                "EPSS Score: %{y}<br>" +
                "Vector: %{customdata[0]}<br>" +
                "Cluster Trigger Counts: %{customdata[1]}<br>" +
                "Assets:<br>%{customdata[2]}" +
                "<extra></extra>"
            ),
            hovertext=self.aggregated_data['cve_id'],
            customdata=self.aggregated_data[['vector_string', 'sum_of_cluster_occurrence', 'short_product']],
        )
        return self

    def update_graph(self, new_ann_data_without_cve: pd.DataFrame) -> Self:
        self.ann_data = new_ann_data_without_cve
        return self

    def show_graph(self):
        self.aggregate().set_figure().set_traces_template().set_figure_layout()
        self.setHtml(self.figure.to_html(include_plotlyjs='cdn', config=self.figure_config))        

class ProductCountContainer(BaseContainer):
    def __init__(self, aggregated_ann_data: pd.DataFrame):
        super().__init__(aggregated_ann_data)

    @staticmethod
    def _map_cve_to_products(cve_str: str, product_str: str):
        """
        規則：同一 CVE 的產品以 '|' 分隔；不同 CVE 之間以 ';' 分隔。
        """
        # 解析 CVE（以 | 分隔）
        cves = [c.strip() for c in str(cve_str or "").split("|") if c and c.strip()]
        # 解析產品（先 ; 分組，再把每組用 | 展開）
        groups_raw = [g.strip() for g in str(product_str or "").split(";")]
        groups = [[p.strip() for p in g.split("|") if p and p.strip()] for g in groups_raw]

        pairs = []
        if not cves or not groups:
            return pairs

        # 僅 zip 到最短，避免長度不一致造成錯配
        for cve, prods in zip(cves, groups):
            for p in sorted(set(prods)):
                if p and p != "NO_PRODUCT":
                    pairs.append((cve, p))
        return pairs
    
    @staticmethod
    def _join_unique(s: pd.Series, sep: str) -> str:
        """把 Series 去重、清理後串接成字串"""
        vals = [str(v).strip() for v in s.dropna() if str(v).strip()]
        return sep.join(sorted(set(vals)))
    
    def aggregate(self) -> Self:
        base = self.ann_data.copy()
        base = base[['id', 'rule_name', 'product', 'cve_id']].dropna(subset=['product'])
        total_tickets = base['id'].nunique()
        # 逐列建立「(CVE, product) 對應」；不會把列內所有 CVE 全灌到所有 product
        rows = []
        for rec in base.itertuples(index=False):
            pairs = self._map_cve_to_products(rec.cve_id, rec.product)
            for cve, prod in pairs:
                rows.append({
                    'id': rec.id,
                    'rule_name': rec.rule_name,
                    'cve_id': cve,
                    'product': prod
                })
        if not rows:
            self.aggregated_data = pd.DataFrame(columns=[
                'product', 'count', 'percentage', 'id', 'cve_id', 'rule_name'
            ])
            return self
        df = pd.DataFrame(rows)
        df = df.drop_duplicates(['id', 'product'])
        # 計數（每個 product 出現次數）
        counts = (
            df['product'].value_counts()
              .reset_index()
              .rename(columns={'index': 'product', 'product': 'count'})
        )
        
        # 加入百分比 (工單占比)
        counts['percentage'] = (counts['count'] / total_tickets * 100).round(2)

        # 聚合：把同一 product 對應的 (id / cve / rule_name) 去重後串起來
        def join_unique(s, sep):
            vals = [str(v).strip() for v in s.dropna() if str(v).strip()]
            return sep.join(sorted(set(vals)))

        grouped = (
            df.groupby('product', as_index=False)
              .agg({
                  'id':        lambda x: join_unique(x, '; '),
                  'cve_id':    lambda x: join_unique(x, '<br>'),
                  'rule_name': lambda x: join_unique(x, '<br>')
              })
        )

        self.aggregated_data = counts.merge(grouped, on='product', how='left')
        return self

    def set_figure(self) -> Self:
        # 只顯示 Top 20，視需求可調整
        top = self.aggregated_data.head(20)
        self.figure = px.bar(
            top,
            x='count',
            y='product',
            orientation='h',
            title='Top 20 Products Ranked by Trigger Count',
            custom_data=['id', 'cve_id', 'rule_name', 'percentage']
        )
        self.figure.update_traces(
            text=[f"{c} ({p:.1f}%)" for c, p in zip(top['count'], top['percentage'])],
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>Product:</b> %{y}<br>" +
                "<b>Trigger Count:</b> %{x}<br>" +
                "<b>ID:</b> %{customdata[0]}<br>" +
                "<b>CVE:</b> <br>%{customdata[1]}<br>" +
                "<b>Rule Name:</b><br>%{customdata[2]}<br>" +
                "<extra></extra>"
            )
        )
        self.figure.update_layout(
            title=dict(
                text="Top 20 Products Ranked by Trigger Count",
                font=dict(size=22)  # 標題字體大小
            ),
            xaxis=dict(
                title=dict(text="Trigger Count", font=dict(size=16)),  # X 軸標題
                tickfont=dict(size=16)  # X 軸刻度字體
            ),
            yaxis=dict(
                title=dict(text="Product", font=dict(size=16)),  # Y 軸標題
                tickfont=dict(size=16)  # Y 軸刻度字體
            )
        )
        return self
