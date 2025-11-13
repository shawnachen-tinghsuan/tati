from PySide6.QtWidgets import (
    QWidget, QHBoxLayout, QVBoxLayout, QHeaderView
)
from PySide6.QtCore import QSortFilterProxyModel
from typing import Self, Union

from modules.GUI.GraphContainer import (
    Top10CWEContainer, Top10TechniquesContainer, RiskAssessmentContainer, 
    ClassificationSummaryContainer, Top5MalwareMediumsContainer, Top5MalwareTypesContainer,ProductCountContainer
)
from modules.GUI.TableViewer import DataFrameView, DataFrameModel
from modules.GUI.DataSetter import TATIDataSetter


class BaseTab(QWidget):
    def __init__(self):
        super().__init__()
        self._layouts: dict[str, Union[QVBoxLayout, QHBoxLayout]] = {}

    def set_widget_spacing(self, layout_type: str,spacing: int, content_margins: list[int]) -> Self:
        self._layouts[layout_type].setSpacing(spacing)
        self._layouts[layout_type].setContentsMargins(*content_margins)
        return self
    
    def build(self) -> Self:
        self.setLayout(self._layouts['main'])
        return self
    
class Ploter(BaseTab):
    def __init__(self):
        super().__init__()
        self._layouts['main'] = QVBoxLayout()
        self._layouts['top'] = QHBoxLayout()
        self._layouts['bottom'] = QHBoxLayout()
        self.data_setter = TATIDataSetter.get_instance()
        self.cluster_cve_map = self.data_setter.cluster_cve_map
        self.ann_data_without_cve = self.data_setter.ann_data_without_cve

    def set_top_10_cwes(self, stretch: int) -> Self:
        top_10_cwes = Top10CWEContainer(self.ann_data_without_cve)
        top_10_cwes = (
             top_10_cwes.set_page()
                        .set_download_event()
                        .config_figure_layout(
                            title="Top 10 Rule's CWEs by Trigger Count",
                            xaxis_title='Count',
                            yaxis_title='CWE',
                            yaxis=dict(
                            showticklabels=False,  
                            autorange='reversed'
                            ),
                            template='plotly_white')
                        .set_figure_config("Top 10 Rule's CWEs")
)
        self.top_10_cwes = top_10_cwes
        self._layouts['top'].addWidget(self.top_10_cwes, stretch)
        return self
    
    def set_top_10_techniques(self, stretch: int) -> Self:
        top_10_techniques = Top10TechniquesContainer(self.ann_data_without_cve)
        top_10_techniques = (
           top_10_techniques.set_page()
                            .set_download_event()
                            .config_figure_layout(
                                title="Top 10 Rule's techniques by Trigger Count",
                                xaxis_title='Count',
                                yaxis_title='techniques',
                                yaxis=dict(
                                showticklabels=False,  
                                autorange='reversed'
                                ),
                                template='plotly_white')
                            .set_figure_config("Top 10 Rule's techniques")
        )
        self.top_10_techniques = top_10_techniques
        self._layouts['top'].addWidget(self.top_10_techniques, stretch)
        return self
    
    def set_risk_assessment(self, stretch: int) -> Self:
        risk_assessment = RiskAssessmentContainer(self.ann_data_without_cve, self.cluster_cve_map)
        risk_assessment = (
            risk_assessment.set_page()
                            .set_download_event()
                            .config_figure_layout(
                                xaxis=dict(range=[0, 10]),
                                yaxis=dict(range=[0, 1]),
                                margin=dict(l=0, r=0, t=40, b=0)
                            )
                            .set_figure_config("Top 5 Malware Mediums")
        )
        self.risk_assessment = risk_assessment
        self._layouts['top'].addWidget(self.risk_assessment, stretch)
        return self

    def set_classification_summary(self, stretch: int) -> Self:
        classification_summary = ClassificationSummaryContainer(self.ann_data_without_cve)
        classification_summary = (
            classification_summary.set_page()
                                    .set_download_event()
                                    .config_figure_layout(
                                        margin =dict(t=40, l=0, r=0, b=0),
                                        title ="Main and Sub Categories",
                                        template ='plotly_white'
                                    )
                                    .set_figure_config("Main and Sub Categories")
        )
        self.classification_summary = classification_summary
        self._layouts['bottom'].addWidget(self.classification_summary, stretch)
        return self
    
    def set_top_5_malware_types(self, stretch: int) -> Self:
        top_5_malware_types = Top5MalwareTypesContainer(self.ann_data_without_cve)
        top_5_malware_types = (
             top_5_malware_types.set_page()
                                .set_download_event()
                                .config_figure_layout(
                                    title_text="Top 5 Malware Types",
                                    annotations=[
                                        {
                                            'text': 'Types',
                                            'x': 0.5,
                                            'y': 0.5,
                                            'font_size': 18,
                                            'showarrow': False,
                                            'xanchor': "center"
                                        }
                                    ],
                                    template='plotly_white'
                                )
                                .set_figure_config("Top 5 Malware Types")
        )
        self.top_5_malware_types = top_5_malware_types
        self._layouts['bottom'].addWidget(self.top_5_malware_types, stretch)
        return self
    
    def set_top_5_malware_mediums(self, stretch: int) -> Self:
        top_5_malware_mediums = Top5MalwareMediumsContainer(self.ann_data_without_cve)
        top_5_malware_mediums = (
           top_5_malware_mediums.set_page()
                                .set_download_event()
                                .config_figure_layout(
                                    title_text="Top 5 Malware Mediums",
                                    annotations=[
                                        {
                                            'text': 'Mediums',
                                            'x': 0.5,
                                            'y': 0.5,
                                            'font_size': 18,
                                            'showarrow': False,
                                            'xanchor': "center"
                                        }
                                    ],
                                    template='plotly_white'
                                )
                                .set_figure_config("Top 5 Malware Mediums")
        )
        self.top_5_malware_mediums = top_5_malware_mediums
        self._layouts['bottom'].addWidget(self.top_5_malware_mediums, stretch)
        return self
    
    def add_top_layout_to_main_layout(self) -> Self:
        self._layouts['main'].addLayout(self._layouts['top'])
        return self
    
    def add_bottom_layout_to_main_layout(self) -> Self:
        self._layouts['main'].addLayout(self._layouts['bottom'])
        return self
    
    def update_graphs(self, filtered_data_without_cve):
        self.top_10_cwes.update_graph(filtered_data_without_cve)
        self.top_10_techniques.update_graph(filtered_data_without_cve)
        self.risk_assessment.update_graph(filtered_data_without_cve)
        self.classification_summary.update_graph(filtered_data_without_cve)
        self.top_5_malware_types.update_graph(filtered_data_without_cve)
        self.top_5_malware_mediums.update_graph(filtered_data_without_cve)
        self.show_graphs()
    
    def show_graphs(self):
        self.top_10_cwes.show_graph()
        self.top_10_techniques.show_graph()
        self.risk_assessment.show_graph()
        self.classification_summary.show_graph()
        self.top_5_malware_types.show_graph()
        self.top_5_malware_mediums.show_graph()
        return
#cve
class CVE(BaseTab):
    def __init__(self):
        super().__init__()
        self._layouts['main'] = QVBoxLayout()
        self.data_setter = TATIDataSetter.get_instance()
        self.aggregated_ann_data = self.data_setter.aggregated_ann_data

    def set_product_count(self, stretch: int) -> Self:
        self.product_count = ProductCountContainer(self.aggregated_ann_data)
        self.product_count = (
            self.product_count.set_page()
                              .set_download_event()
                              .config_figure_layout(
                                  title="Top 20 Products Ranked by Trigger Count",
                                  xaxis_title='Count',
                                  yaxis_title='Product',
                                  yaxis=dict(autorange='reversed'),
                                  template='plotly_white'
                              )
                              .set_figure_config("Product_Count")
        )
        self._layouts['main'].addWidget(self.product_count, stretch)
        return self

    def update_graphs(self, filtered_aggregated):
        self.product_count.update_graph(filtered_aggregated)
        self.show_graphs()

    def show_graphs(self):
        self.product_count.show_graph()
        return self

class Details(BaseTab):
    def __init__(self):
        super().__init__()
        self._layouts['main'] = QVBoxLayout()
        self.data_setter = TATIDataSetter.get_instance()
        self.aggregated_ann_data = self.data_setter.aggregated_ann_data

    def set_table_view(self) -> Self:
        self.source_model = DataFrameModel(self.aggregated_ann_data)
        self.proxy_model = QSortFilterProxyModel()
        self.proxy_model.setSourceModel(self.source_model)
        self.table_view = DataFrameView(self.proxy_model)
        self.table_view.setSortingEnabled(True)
        self.table_view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._layouts['main'].addWidget(self.table_view)
        return self