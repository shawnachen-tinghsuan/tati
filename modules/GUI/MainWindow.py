import pandas as pd

from PySide6.QtWidgets import QWidget, QVBoxLayout, QFileDialog, QMessageBox
from typing import Self

from modules.DatetimeRange import DatetimeRange
from modules.GUI.DateRangeSelector import DateRangeSelector
from modules.GUI.TabContainer import TATITab
from modules.GUI.DataSetter import TATIDataSetter

class BaseMainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self._layout = QVBoxLayout()

    def set_widget_spacing(self, spacing: int, content_margins: list[int]) -> Self:
        self._layout.setSpacing(spacing)
        self._layout.setContentsMargins(*content_margins)
        return self
    
    def build(self) -> Self:
        self.setLayout(self._layout)
        return self

class MainWindow(BaseMainWindow):
    def __init__(self):
        super().__init__()
        # 設置系統標題
        self.setWindowTitle("TACERT APP")
        # 設置視窗大小
        self.setGeometry(100, 100, 1800, 900)
        # 設定取資料的類別
        self.data_setter = TATIDataSetter.get_instance()
        # 取資料
        self.ann_data_without_cve = self.data_setter.ann_data_without_cve
        self.aggregated_ann_data = self.data_setter.aggregated_ann_data

    def set_functional_bar(self, stretch: int) -> Self:
        default_start_datetime: pd.Timestamp = self.ann_data_without_cve['date'].min()
        default_end_datetime: pd.Timestamp = self.ann_data_without_cve['date'].max()

        self.date_range_selector = DateRangeSelector()
        confirm_event = self.date_range_selector.on_confirm_button_clicked
        download_detail_event = self.date_range_selector.on_download_detail_button_clicked
        download_cve_table_event = self.date_range_selector.on_download_cve_table_button_clicked
        download_rule_table_event = self.on_download_rule_table_button_clicked
        download_risk_report_event = self.date_range_selector.on_download_risk_report_button_clicked
        upload_rule_table_event = self.on_upload_rule_table_button_clicked
        self.date_range_selector = (
            self.date_range_selector.add_space(1)
                                    .set_text_label("start_text", "Start Date", stretch = 1)
                                    .set_date_selector('start', stretch = 2)
                                    .add_space(1)
                                    .set_text_label("end_text", "End Date", stretch = 1)
                                    .set_date_selector('end', stretch = 2)
                                    .add_space(1)
                                    .set_text_label("eventtype_text", "Event_Type ", stretch = 1)
                                    .set_combo_box("category", ["all", "int", "ewa"], stretch=2)#修改
                                    .add_space(1)
                                    .set_button('confirm', 'Confirm', stretch = 1).bind_event('confirm', confirm_event)
                                    .add_space(1)
                                    .set_button('download details', 'Download Details', stretch = 1).bind_event('download details', download_detail_event)
                                    .set_button_visibility('download details', False)
                                    .add_space(1)
                                    .set_button('download cve table', 'Download CVE Table', stretch = 1).bind_event('download cve table', download_cve_table_event)
                                    .add_space(1)
                                    .set_button('download rule table', 'Download Rule Table', stretch = 1).bind_event('download rule table', download_rule_table_event)
                                    .add_space(1)
                                    .set_button('download risk report', 'Download Risk Report', stretch = 1).bind_event('download risk report', download_risk_report_event)
                                    .add_space(1)
                                    .set_button('upload rule table', 'Upload Rule Table', stretch = 1).bind_event('upload rule table', upload_rule_table_event)
                                    .add_space(1)
                                    .set_widget_spacing(spacing = 0, content_margins = [0, 0, 0, 0])
                                    .set_date_range(default_start_datetime.to_pydatetime(), default_end_datetime.to_pydatetime())
                                    .build()
        )
        self._layout.addWidget(self.date_range_selector, stretch)
        return self
    
    def bind_events(self) -> Self:
        # Connect the date_range_selected signal to the update_plots method
        self.date_range_selector.confirm.connect(self.update_plots)
        # Connect the date_range_selected signal to DetailsTable's update_details method
        self.date_range_selector.confirm.connect(self.tabs.details.table_view.update_view)
        # Connect the currentChanged signal to the on_tab_changed method
        self.tabs.currentChanged.connect(self.on_tab_changed)
        # Connect the download_excel_clicked signal to the details table download_details_to_excel method
        self.date_range_selector.download_detail.connect(self.tabs.details.table_view.download_detail_to_excel)
        # Connect the download_cve_table_clicked signal to the details table download_cve_table_to_excel method
        self.date_range_selector.download_cve_table.connect(self.tabs.details.table_view.download_cve_table_to_excel)
        # Connect the download_risk_report_clicked signal to the details table download_risk_report_to_word method
        self.date_range_selector.download_risk_report.connect(self.tabs.details.table_view.download_risk_report_to_word)
        return self

    def set_tab_container(self, stretch: int) -> Self:
        self.tabs = TATITab()
        self.tabs.set_ploter_tab('Overview')
        self.tabs.set_cve_tab('CVE')
        self.tabs.set_details_tab('Details')       
        self._layout.addWidget(self.tabs, stretch)
        return self
    
    def update_plots(self, date_range: DatetimeRange):
        # 取得目前 eventtype
        eventtype = self.date_range_selector.selected_eventtype
        # convert the start and end dates to pandas datetime
        start_date = pd.to_datetime(date_range.start_datetime)
        end_date = pd.to_datetime(date_range.end_datetime)
        # 決定篩選的事件類型
        if eventtype.lower() == "all":
            target_types = ["int", "ewa"]
        else:
            target_types = [eventtype.lower()]

        # 篩選資料
        filtered_data_without_cve = self.ann_data_without_cve[
            (self.ann_data_without_cve['date'] >= start_date) & 
            (self.ann_data_without_cve['date'] <= end_date) & 
            (self.ann_data_without_cve['eventtype'].str.lower().isin(target_types))
        ]

        # update the plots
        self.tabs.ploter_tab.update_graphs(filtered_data_without_cve)
        
        #供 CVE 分頁使用：已合併 CVE 的資料（有 product 欄位）
        filtered_aggregated = self.aggregated_ann_data[
            (self.aggregated_ann_data['date'] >= start_date) & 
            (self.aggregated_ann_data['date'] <= end_date) & 
            (self.aggregated_ann_data['eventtype'].str.lower().isin(target_types))
        ]
        self.tabs.cve_tab.update_graphs(filtered_aggregated)  # ← 這行要用 filtered_aggregated


    def on_tab_changed(self, index):
        if index == 2:  # if the details tab is selected
            self.date_range_selector.set_button_visibility('download details', True)
            self.date_range_selector.set_button_visibility('upload rule table', False)
        else:  # if other tabs are selected
            self.date_range_selector.set_button_visibility('download details', False)
            self.date_range_selector.set_button_visibility('upload rule table', True)

    def on_upload_rule_table_button_clicked(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "選擇檔案", "", "所有檔案 (*.*);;文本檔 (*.xlsx);;CSV 檔案 (*.csv)")

        if file_path:
            # convert the xlsx file to a pandas dataframe
            uploaded_data = pd.read_excel(file_path)
            # drop duplicates by 'rule_name' column
            uploaded_data.drop_duplicates(subset=['rule_name'], keep='first', inplace=True)
            # get the old cache data
            old_cache_data = self.data_setter.cache_data
            # update the cache data by 'rule_name' column
            update_columns = ['main_category', 'sub_category']
            uploaded_data.set_index('rule_name', inplace=True)
            old_cache_data.set_index('rule_name', inplace=True)
            old_cache_data.update(uploaded_data[update_columns])
            new_cache_data = old_cache_data.reset_index()
            # update the cache_data, cluster_cve_map, ann_data_without_cve, and aggregated_ann_data
            self.data_setter.renew(new_cache_data)

            ## update the dataframes
            # Main
            self.ann_data_without_cve = self.data_setter.ann_data_without_cve
            self.aggregated_ann_data = self.data_setter.aggregated_ann_data

            # Ploter
            self.tabs.ploter_tab.ann_data_without_cve = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.cluster_cve_map = self.data_setter.cluster_cve_map
            self.tabs.ploter_tab.top_10_cwes.ann_data = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.top_10_techniques.ann_data = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.risk_assessment.ann_data = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.risk_assessment.auxiliary_data = self.data_setter.cluster_cve_map
            self.tabs.ploter_tab.classification_summary.ann_data = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.top_5_malware_types.ann_data = self.data_setter.ann_data_without_cve
            self.tabs.ploter_tab.top_5_malware_mediums.ann_data = self.data_setter.ann_data_without_cve
            
            # Detail
            self.tabs.details.aggregated_ann_data = self.data_setter.aggregated_ann_data
            self.tabs.details.source_model.renew_data(self.data_setter.aggregated_ann_data)

            # update the plots
            self.update_plots(self.date_range_selector.date_range)

            # update details table
            self.tabs.details.table_view.update_view(self.date_range_selector.date_range)

    def on_download_rule_table_button_clicked(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "保存 Excel 檔案", "All_Rules_Table", "Excel Files (*.xlsx)")
        if file_path:
            rule_table = self.data_setter.cache_data
            rule_table = rule_table[['rule_name', 'main_category', 'sub_category']]
            rule_table.to_excel(file_path, index=False)
            QMessageBox.information(self, "保存完成", "Excel 檔案已成功保存！")