import pandas as pd

from openai import OpenAI
from docx import Document

from PySide6.QtWidgets import (
    QFileDialog, QTableView, QMessageBox,
)
from PySide6.QtCore import Qt, QAbstractTableModel, QAbstractItemModel

from modules.DatetimeRange import DatetimeRange
from modules.Configures import MiscConfigures, CoreConfigures



misc_config = MiscConfigures()
core_config = CoreConfigures()
logger = misc_config.get_logger(__name__)

class DataFrameModel(QAbstractTableModel):

    def __init__(self, ann_data: pd.DataFrame):
        super().__init__()
        self._data = ann_data

    def data(self, index, role):
        if role == Qt.ItemDataRole.DisplayRole or role == Qt.ItemDataRole.EditRole:
            value = self._data.iloc[index.row(), index.column()]
            return str(value)
        
    def setData(self, index, value, role):
        if role == Qt.ItemDataRole.EditRole:
            self._data.iloc[index.row(), index.column()] = value
            self.dataChanged.emit(index, index, [role])
            return True
        return False
    
    def flags(self, index=None):
        return Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsEditable

    def rowCount(self, index=None):
        return self._data.shape[0]

    def columnCount(self, index=None):
        return self._data.shape[1]

    def headerData(self, section, orientation, role):
        # section is the index of the column/row.
        if role == Qt.ItemDataRole.DisplayRole:
            if orientation == Qt.Orientation.Horizontal:
                return str(self._data.columns[section])

            if orientation == Qt.Orientation.Vertical:
                return str(self._data.index[section])
            
    def renew_data(self, new_data: pd.DataFrame):
        self._data = new_data

            
class DataFrameView(QTableView):
    def __init__(self, model: QAbstractItemModel):
        super().__init__()
        self.setModel(model)

    def update_view(self, datetime_range: DatetimeRange, eventtype: str):
        # 篩選 datetime 條件
        start_datetime = pd.to_datetime(datetime_range.start_datetime)
        end_datetime = pd.to_datetime(datetime_range.end_datetime)

        # 篩選 eventtype 條件
        if eventtype.lower() == "all":
            target_types = {"int", "ewa"}
        else:
            target_types = {eventtype.lower()}


        for row in range(self.model().rowCount()):
            # 篩選 datetime
            datetime_index = self.model().index(row, 0)
            datetime_value = pd.to_datetime(self.model().data(datetime_index))
            # 篩選 eventtype
            eventtype_index = self.model().index(row, 3)
            eventtype_value = self.model().data(eventtype_index)

            # 檢查條件是否符合
            is_time_match = start_datetime <= datetime_value <= end_datetime
            is_type_match = eventtype_value.lower() in target_types if eventtype_value else False

            self.setRowHidden(row, not (is_time_match and is_type_match))


    def download_detail_to_excel(self, datetime_range: DatetimeRange, eventtype: str):
        # Convert the start and end dates to pandas datetime
        start_datetime = pd.to_datetime(datetime_range.start_datetime)
        end_datetime = pd.to_datetime(datetime_range.end_datetime)

        # Extract data from the model
        rows = []
        for row in range(self.model().rowCount()):
            row_data = []
            for col in range(self.model().columnCount()):
                index = self.model().index(row, col)
                row_data.append(index.data())
            rows.append(row_data)

        # Convert the data to a DataFrame
        column_headers = [self.model().headerData(i, Qt.Orientation.Horizontal) for i in range(self.model().columnCount())]
        filtered_data = pd.DataFrame(rows, columns=column_headers)

        # Filter the data based on the date range
        if 'date' in filtered_data.columns:
            filtered_data['date'] = pd.to_datetime(filtered_data['date'])
            filtered_data = filtered_data[
                (filtered_data['date'] >= start_datetime) & (filtered_data['date'] <= end_datetime)
            ]
        # Filter based on eventtype
        if 'eventtype' in filtered_data.columns:
            if eventtype.lower() == 'all':
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower().isin(['int', 'ewa'])
                ]
            else:
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower() == eventtype.lower()
                ]
        # Open a file dialog for saving the Excel file
        safe_eventtype = "int_ewa" if eventtype.lower() == "all" else eventtype.lower()
        file_name = f'details_{safe_eventtype}_{start_datetime.strftime("%Y%m%d")}_{end_datetime.strftime("%Y%m%d")}'
        file_path, _ = QFileDialog.getSaveFileName(
            self, "保存 Excel 檔案", file_name, "Excel Files (*.xlsx)"
        )
        if file_path:
            # Save the filtered data to Excel
            filtered_data.to_excel(file_path, index=False)
            QMessageBox.information(self, "保存完成", "Excel 檔案已成功保存！")


    def download_cve_table_to_excel(self, datetime_range: DatetimeRange, eventtype: str):
        # Convert the start and end dates to pandas datetime
        start_datetime = pd.to_datetime(datetime_range.start_datetime)
        end_datetime = pd.to_datetime(datetime_range.end_datetime)

        # Extract data from the model
        rows = []
        for row in range(self.model().rowCount()):
            row_data = []
            for col in range(self.model().columnCount()):
                index = self.model().index(row, col)
                row_data.append(index.data())
            rows.append(row_data)

        # Convert the data to a DataFrame
        column_headers = [self.model().headerData(i, Qt.Orientation.Horizontal) for i in range(self.model().columnCount())]
        filtered_data = pd.DataFrame(rows, columns=column_headers)

        # Filter the data based on the date range
        if 'date' in filtered_data.columns:
            filtered_data['date'] = pd.to_datetime(filtered_data['date'])
            filtered_data = filtered_data[
                (filtered_data['date'] >= start_datetime) & (filtered_data['date'] <= end_datetime)
            ]
        # Filter based on eventtype
        if 'eventtype' in filtered_data.columns:
            if eventtype.lower() == 'all':
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower().isin(['int', 'ewa'])
                ]
            else:
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower() == eventtype.lower()
                ]
        cols = ['cve_id', 'vector_string', 'base_score', 'epss', 'product', 'main_category', 'label']

        filtered_data = filtered_data[cols]
        filtered_data = filtered_data[filtered_data['cve_id'] != '']
        filtered_data['cve_id'] = filtered_data['cve_id'].str.split('|')
        filtered_data['vector_string'] = filtered_data['vector_string'].str.split('|')
        filtered_data['base_score'] = filtered_data['base_score'].str.split('|')
        filtered_data['epss'] = filtered_data['epss'].str.split('|')
        filtered_data['product'] = filtered_data['product'].str.split(';')
        filtered_data = filtered_data.explode(['cve_id', 'vector_string', 'base_score', 'epss', 'product'], ignore_index=True)
        filtered_data = filtered_data.groupby(cols).size().reset_index(name='count')

        # Open a file dialog for saving the Excel file
        safe_eventtype = "int_ewa" if eventtype.lower() == "all" else eventtype.lower()
        file_name = f'cve_table_{safe_eventtype}_{start_datetime.strftime("%Y%m%d")}_{end_datetime.strftime("%Y%m%d")}'
        file_path, _ = QFileDialog.getSaveFileName(
            self, "保存 Excel 檔案", file_name, "Excel Files (*.xlsx)"
        )
        if file_path:
            # Save the filtered data to Excel
            filtered_data.to_excel(file_path, index=False)
            QMessageBox.information(self, "保存完成", "Excel 檔案已成功保存！")

    def download_risk_report_to_word(self, datetime_range: DatetimeRange, eventtype: str):
        # Convert the start and end dates to pandas datetime
        start_datetime = pd.to_datetime(datetime_range.start_datetime)
        end_datetime = pd.to_datetime(datetime_range.end_datetime)

        # Extract data from the model
        rows = []
        for row in range(self.model().rowCount()):
            row_data = []
            for col in range(self.model().columnCount()):
                index = self.model().index(row, col)
                row_data.append(index.data())
            rows.append(row_data)

        # Convert the data to a DataFrame
        column_headers = [self.model().headerData(i, Qt.Orientation.Horizontal) for i in range(self.model().columnCount())]
        filtered_data = pd.DataFrame(rows, columns=column_headers)

        # Filter the data based on the date range
        if 'date' in filtered_data.columns:
            filtered_data['date'] = pd.to_datetime(filtered_data['date'])
            filtered_data = filtered_data[
                (filtered_data['date'] >= start_datetime) & (filtered_data['date'] <= end_datetime)
            ]
        if 'eventtype' in filtered_data.columns:
            if eventtype.lower() == 'all':
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower().isin(['int', 'ewa'])
                ]
            else:
                filtered_data = filtered_data[
                    filtered_data['eventtype'].str.lower() == eventtype.lower()
                ]
        ## CVE analysis
        cols = ['cve_id', 'vector_string', 'base_score', 'epss', 'product']
        cve_analysis_prompt = 'CVE分析:'
        filtered_data = filtered_data[cols]
        filtered_data = filtered_data[filtered_data['cve_id'] != '']
        filtered_data['cve_id'] = filtered_data['cve_id'].str.split('|')
        filtered_data['vector_string'] = filtered_data['vector_string'].str.split('|')
        filtered_data['base_score'] = filtered_data['base_score'].str.split('|')
        filtered_data['epss'] = filtered_data['epss'].str.split('|')
        filtered_data['product'] = filtered_data['product'].str.split(';')
        filtered_data = filtered_data.explode(['cve_id', 'vector_string', 'base_score', 'epss', 'product'], ignore_index=True)
        filtered_data = filtered_data.groupby(cols).size().reset_index(name='count').sort_values(by='count', ascending=False)
        for _, row in filtered_data.iterrows():
            cve_analysis_prompt += f'\n{row["cve_id"]} 的'
            cve_analysis_prompt += f'受影響產品: {str(row["product"]).split("|")}\n'

        system_prompt = core_config.UI_system_prompt
        user_prompt = cve_analysis_prompt
        api_key = core_config.openai_api_key
        client = OpenAI(api_key=api_key)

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

        content = response.choices[0].message.content
        doc = Document()
        doc.add_heading('資安資訊彙整', level=1)
        doc.add_paragraph(content)
        

        # Open a file dialog for saving the Word file
        safe_eventtype = "int_ewa" if eventtype.lower() == "all" else eventtype.lower()
        file_name = f'cybersecurity_summary_{safe_eventtype}_{start_datetime.strftime("%Y%m%d")}_{end_datetime.strftime("%Y%m%d")}'
        file_path, _ = QFileDialog.getSaveFileName(
            self, "保存 Word 檔案", file_name, "Word Files (*.docx)"
        )
        if file_path:
            # Save the filtered data to Word
            doc.save(file_path)
            QMessageBox.information(self, "保存完成", "Word 檔案已成功保存！")