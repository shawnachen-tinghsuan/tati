from PySide6.QtWidgets import (
    QWidget, QMessageBox
)
from typing import Literal

class MessageBox:

    def __init__(self, widget: QWidget) -> None:
        self.widget = widget

    def invalid_file(self) -> None:
        QMessageBox.warning(self.widget, "無效檔案", "請選擇有效檔案。")

    def not_readable_file(self) -> None:
        QMessageBox.warning(self.widget, "無法讀取", "所選檔案無法讀取。")

    def invalid_date_range(self) -> None:
        QMessageBox.warning(self.widget, "無效區間", "請確保時間區間正確。")

    def no_such_directory(self) -> None:
        QMessageBox.warning(self.widget, "找不到資料夾", "請確保資料夾路徑正確。")

    def not_writable_dir(self) -> None:
        QMessageBox.warning(self.widget, "無法寫入資料夾", "所選資料夾無寫入權限。")

    def input_not_digit(self) -> None:
        QMessageBox.warning(self.widget, "無效輸入", "請輸入數字。")

    def input_not_matched(self) -> None:
        QMessageBox.warning(self.widget, "無效輸入", "請輸入正確格式。")

    def input_max_length_exceed(self) -> None:
        QMessageBox.warning(self.widget, "無效輸入", "輸入文字太長。")

    def successful_operation(self) -> None:
        QMessageBox.information(self.widget, "操作成功", "指定操作順利完成。")

    def failed_operation(self, error_msg: str) -> None:
        QMessageBox.critical(self.widget, "操作失敗", f"遇到錯誤，原因：{error_msg}")

    def cancelled_operation(self) -> None:
        QMessageBox.warning(self.widget, "操作取消", "使用者取消。")

    def prompt_line_amount_per_file(self, file_amount: int, lines: int) -> bool:
        title = "確認檔案數量與行數"
        prompt = f"分割成{file_amount}個檔案，每個檔案預計有{lines}行。"
        user_choice = self.build_binary_choice_box(title, prompt).exec()
        return True if user_choice == QMessageBox.StandardButton.Yes else False
    
    def prompt_file_amount_by_lines(self, file_amount: int, lines: int) -> bool:
        title = "確認檔案數量與行數"
        prompt = f"每{lines}行分割成一個檔案，預計產生{file_amount}個檔案。"
        user_choice = self.build_binary_choice_box(title, prompt).exec()
        return True if user_choice == QMessageBox.StandardButton.Yes else False

    def build_binary_choice_box(self, title: str, prompt: str, default_choice:Literal['Yes', 'No'] = 'No') -> QMessageBox:
        msgbox = QMessageBox(self.widget)
        msgbox.setWindowTitle(title)
        msgbox.setText(prompt)
        msgbox.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if default_choice == 'Yes':
            msgbox.setDefaultButton(QMessageBox.StandardButton.Yes)
        else:
            msgbox.setDefaultButton(QMessageBox.StandardButton.No)
        return msgbox