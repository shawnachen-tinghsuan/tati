import sys
import time

from PySide6.QtWidgets import QApplication

from modules.Database import TATIDatabase
from modules.GUI.DataSetter import TATIDataSetter
from modules.GUI.LoginDialog import LoginDialog
from modules.GUI.LoadingDialog import LoadingDialog
from modules.GUI.MainWindow import MainWindow

app = QApplication(sys.argv)

# 顯示登入視窗
login_dialog = LoginDialog()

if login_dialog.exec() == LoginDialog.Accepted and login_dialog.login_success:

    # 顯示等待視窗
    loading_dialog = LoadingDialog()
    loading_dialog.show()
    app.processEvents()
    time.sleep(1)
    app.processEvents() # 強制刷新畫面

    # init database
    database = TATIDatabase()
    # init data_setter
    data_setter = TATIDataSetter(database=database)

    window = MainWindow()
    window = (
        window.set_functional_bar(stretch = 1)
            .set_tab_container(stretch = 15)
            .set_widget_spacing(spacing = 0, content_margins = [0, 0, 0, 0])
            .bind_events()
            .build()
    )
    loading_dialog.close()
    window.show()
    app.exec()
else:
    print("Login failed or cancelled.")
    sys.exit()