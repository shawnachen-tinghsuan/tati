from PySide6.QtWidgets import QTabWidget
from typing import Self
from modules.GUI.Tabs import Ploter, Details, CVE

class TATITab(QTabWidget):
    def __init__(self):
        super().__init__()
        # set tab bar position to the left
        self.setTabPosition(TATITab.TabPosition.West)
        # set tab to be non-movable
        self.setMovable(False)

    def set_ploter_tab(self, tab_name: str) -> Self:
        self.ploter_tab = Ploter()
        self.ploter_tab = (
             self.ploter_tab.set_top_10_cwes(stretch = 1)
                            .set_top_10_techniques(stretch = 1)
                            .set_risk_assessment(stretch = 2)
                            .set_widget_spacing('top', 0, [0, 0, 0, 0])
                            .set_classification_summary(stretch = 1)
                            .set_top_5_malware_types(stretch = 1)
                            .set_top_5_malware_mediums(stretch = 1)
                            .set_widget_spacing('bottom', 0, [0, 0, 0, 0])
                            .add_top_layout_to_main_layout()
                            .add_bottom_layout_to_main_layout()
                            .set_widget_spacing('main', 0, [0, 0, 0, 0])
                            .build()
        )
        self.addTab(self.ploter_tab, tab_name)
        self.ploter_tab.show_graphs()
        return self
    
    def set_cve_tab(self, tab_name: str) -> Self:
        self.cve_tab = CVE()
        self.cve_tab = (
            self.cve_tab.set_product_count(stretch=1)
                        .set_widget_spacing('main', 0, [0, 0, 0, 0])
                        .build()
        )
        self.addTab(self.cve_tab, tab_name)
        self.cve_tab.show_graphs()
        return self

    def set_details_tab(self, tab_name: str) -> Self:
        self.details = (Details().set_table_view()
                                 .set_widget_spacing('main', spacing = 0, content_margins = [0, 0, 0, 0])
                                 .build()
        )
        self.addTab(self.details, tab_name)
        return self