from PySide6.QtWidgets import (
    QWidget, QHBoxLayout, QDateEdit, QLabel, QPushButton, QComboBox
)

from PySide6.QtCore import Signal
from datetime import date, datetime
from typing import Self, TypedDict, TypeVar, Literal, Callable

from modules.DatetimeRange import DatetimeRange

Chain = TypeVar('Chain')

class BaseWidget(QWidget):
    def __init__(self):
        super().__init__()
        self._layout = QHBoxLayout()

    def set_widget_spacing(self, spacing: int, content_margins: list[int]) -> Self:
        self._layout.setSpacing(spacing)
        self._layout.setContentsMargins(*content_margins)
        return self
    
    def build(self) -> Self:
        self.setLayout(self._layout)
        return self

class DateRangeSelector(BaseWidget):
    # set signal
    confirm = Signal(DatetimeRange, str) #修改
    download_detail = Signal(DatetimeRange, str) #修改
    download_cve_table = Signal(DatetimeRange, str) #修改
    download_risk_report = Signal(DatetimeRange, str) #修改

    class DateSelector(TypedDict):
        start: QDateEdit
        end: QDateEdit

    def __init__(self):
        super().__init__()
        self._layout = QHBoxLayout()
        self.date_selectors = DateRangeSelector.DateSelector(start = None, end = None)
        self.text_labels: dict[str, QLabel] = {}
        self.buttons: dict[str, QPushButton] = {}
        self.combo_boxes: dict[str, QComboBox] = {} #修改

    def set_date_selector(self, selector_name: Literal['start', 'end'], stretch: int) -> Self: 
        start_date_selector = QDateEdit()
        start_date_selector.setCalendarPopup(True)
        self.date_selectors[selector_name] = start_date_selector
        self._layout.addWidget(start_date_selector, stretch = stretch)
        return self
    
    def set_text_label(self, label_name: str, text: str, stretch: int) -> Self:
        text_label = QLabel(text)
        self.text_labels[label_name] = text_label
        self._layout.addWidget(text_label, stretch = stretch)
        return self
    
    def set_button(self, 
                   button_name: str, 
                   text: str, 
                   stretch: int
                   ) -> Self:
        button = QPushButton(text)
        self.buttons[button_name] = button
        self._layout.addWidget(button, stretch = stretch)
        return self
    
    def set_button_visibility(self, button_name: str, visibility: bool) -> Self:
        self.buttons[button_name].setVisible(visibility)
        return self    
    
    def bind_event(self, button_name: str, event: Callable[[], None]) -> Self:
        self.buttons[button_name].clicked.connect(event)
        return self
    
    def set_date_range(self, start_datetime: datetime, end_datetime: datetime) -> Self:
        self.date_selectors['start'].setDate(start_datetime.date())
        self.date_selectors['end'].setDate(end_datetime.date())
        return self
    
    def add_space(self, stretch: int) -> Self:
        self._layout.addStretch(stretch)
        return self
    
    def _datetime_range(self) -> DatetimeRange:
        start_date: date = self.date_selectors['start'].date().toPython()
        start_datetime: datetime = datetime.combine(start_date, datetime.min.time())
        end_date: date = self.date_selectors['end'].date().toPython()
        end_datetime: datetime = datetime.combine(end_date, datetime.max.time())
        return DatetimeRange(start_datetime, end_datetime)
    
    def on_confirm_button_clicked(self):
        datetime_range = self._datetime_range()
        eventtype = self.selected_eventtype
        if not datetime_range.is_valid(allow_equal= True): ...
        else: self.confirm.emit(datetime_range, eventtype) 

    def on_download_detail_button_clicked(self):
        datetime_range = self._datetime_range()
        eventtype = self.selected_eventtype
        if not datetime_range.is_valid(allow_equal= True): ...
        else: self.download_detail.emit(datetime_range, eventtype)

    def on_download_cve_table_button_clicked(self):
        datetime_range = self._datetime_range()
        eventtype = self.selected_eventtype
        if not datetime_range.is_valid(allow_equal= True): ...
        else: self.download_cve_table.emit(datetime_range, eventtype)

    def on_download_risk_report_button_clicked(self):
        datetime_range = self._datetime_range()
        eventtype = self.selected_eventtype
        if not datetime_range.is_valid(allow_equal= True): ...
        else: self.download_risk_report.emit(datetime_range, eventtype)
    #修改
    def set_combo_box(self, combo_name: str, options: list[str], stretch: int) -> Self:
        
        combo_box = QComboBox()
        combo_box.setObjectName(combo_name)
        combo_box.addItems(options)
        self.combo_boxes[combo_name] = combo_box
        self._layout.addWidget(combo_box, stretch=stretch)
        return self

    @property
    def date_range(self) -> DatetimeRange:
        return self._datetime_range()
    
    @property
    def selected_eventtype(self) -> str:
        """取得目前選擇的 eventtype（combo box 名稱為 'category'）"""
        combo = self.combo_boxes.get("category")
        return combo.currentText() if combo else "all"