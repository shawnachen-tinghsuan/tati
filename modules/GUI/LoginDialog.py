from PySide6.QtWidgets import (
    QDialog, QLineEdit, QPushButton, QVBoxLayout, QLabel, QMessageBox, QHBoxLayout, QFrame
)
from PySide6.QtCore import Qt
from modules.Configures import TATIAPPConfigures

tatiapp_configs = TATIAPPConfigures()

class LoginDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(" TATI APP Login")
        self.setFixedSize(350, 220)
        self.setStyleSheet("""
            QLabel {
                font-size: 14px;
            }
            QLineEdit {
                font-size: 14px;
                padding: 6px;
                border: 1px solid #ccc;
                border-radius: 5px;
            }
            QPushButton {
                font-size: 14px;
                padding: 6px;
                background-color: #4472C4;
                color: white;
                border: none;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #365F91;
            }
        """)

        title = QLabel("Welcome to TATI APP")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 16px; font-weight: bold;")

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Username")

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QLineEdit.Password)

        self.login_button = QPushButton("Login")
        self.login_button.clicked.connect(self.check_login)

        # layout
        layout = QVBoxLayout()
        layout.addWidget(title)
        layout.addSpacing(10)
        layout.addWidget(QLabel("Username:"))
        layout.addWidget(self.username_input)
        layout.addSpacing(5)
        layout.addWidget(QLabel("Password:"))
        layout.addWidget(self.password_input)
        layout.addSpacing(15)
        layout.addWidget(self.login_button)

        self.setLayout(layout)
        self.login_success = False

    def check_login(self):
        username = self.username_input.text()
        password = self.password_input.text()

        if username == tatiapp_configs.tatiapp_username and password == tatiapp_configs.tatiapp_password:
            self.login_success = True
            self.accept()
        else:
            QMessageBox.warning(self, "Login Failed", "Incorrect username or password.")
