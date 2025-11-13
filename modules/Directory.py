import os
from abc import ABC, abstractmethod
from PySide6.QtWidgets import QWidget, QFileDialog
from typing import Optional, overload

class Directory(ABC):
    dir_path: str

    @abstractmethod
    def __init__(self, dir_path: str) -> None: ...

    @abstractmethod
    def is_null(self) -> bool: ...

    @abstractmethod
    def get_dir_path(self) -> str: ...

    @abstractmethod
    def get_dir_name(self) -> str: ...

    @property
    @abstractmethod
    def readable(self) -> bool: ...

    @property
    @abstractmethod
    def writable(self) -> bool: ...

    @staticmethod
    def QT_select_directory(widget: QWidget) -> 'Directory':
        directory_path = QFileDialog.getExistingDirectory(widget, "請選擇輸出資料夾", options= QFileDialog.Option.ShowDirsOnly)
        instance = directory_factory(directory_path)
        return instance

class RegularDirectory(Directory):
    def __init__(self, dir_path: str) -> None:
        self.dir_path = dir_path

    def is_null(self) -> bool:
        return False
    
    def get_dir_path(self) -> str:
        return self.dir_path
    
    def get_dir_name(self) -> str:
        return os.path.basename(self.dir_path)
    
    @property
    def readable(self) -> bool:
        return os.access(self.dir_path, os.R_OK)
    
    @property
    def writable(self) -> bool:
        return os.access(self.dir_path, os.W_OK)

class NullDirectory(Directory):
    def __init__(self, dir_path: str = "") -> None:
        self.dir_path = dir_path

    def is_null(self) -> bool:
        return True
    
    def get_dir_path(self) -> str:
        return ""
    
    def get_dir_name(self) -> str:
        return ""
    
    @property
    def readable(self) -> bool:
        return False
    
    @property
    def writable(self) -> bool:
        return False

@overload
def directory_factory() -> NullDirectory: ...

@overload
def directory_factory(dir_path: str) -> Directory: ...

def directory_factory(dir_path: Optional[str] = None) -> Directory:
    if not dir_path or not isinstance(dir_path, str) or not os.path.isdir(dir_path):
        return NullDirectory()
    else:
        return RegularDirectory(dir_path)