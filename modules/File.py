import os
from abc import ABC, abstractmethod
from typing import Optional, overload, Literal, Union
from PySide6.QtWidgets import QWidget, QFileDialog
from charset_normalizer import detect

SupportedFileTypes = Literal['Text', 'Binary']

class FileInfo:
    full_path: str
    name: str
    directory: str
    selected_filter: str

    def __init__(self, full_path: str, selected_filter: str):
        self.full_path = full_path
        self.name = os.path.basename(full_path)
        self.directory = os.path.dirname(full_path)
        self.selected_filter = selected_filter

    @property
    def empty(self) -> bool:
        if hasattr(self, "_empty"): return self._empty 
        self._empty = not self.name or not self.directory
        return self._empty
    
    @property
    def readable(self) -> bool:
        return os.access(self.full_path, os.R_OK)
    
    @property
    def writable(self) -> bool:
        return os.access(self.full_path, os.W_OK)
    

class File(ABC):
    file_path : str
    selected_filter: str
    _file_info: FileInfo

    @abstractmethod
    def __init__(self, file_path: str, selected_filter: str): ...

    @abstractmethod
    def is_null(self) -> bool: ...

    @abstractmethod
    def get_file_name(self) -> str: ...
    
    @abstractmethod
    def get_file_dir(self) -> str: ...

    @property
    def readable(self) -> bool : self._file_info.readable

    @property
    def writable(self) -> bool : self._file_info.writable

    @staticmethod
    def QT_select_file(widget: QWidget, 
                       caption: str, 
                       filter: str, 
                       options: QFileDialog.Option) -> Union['TextualFile', 'BinaryFile', 'NullFile']:
        file_name, selected_filter = QFileDialog.getOpenFileName(widget, caption, filter, options = options)
        instance = file_factory(file_name, selected_filter)
        return instance
    
    @staticmethod
    def QT_save_file(widget: QWidget, 
                     caption: str, 
                     filter: str, 
                     options: QFileDialog.Option) -> FileInfo:
        file_name, selected_filter = QFileDialog.getSaveFileName(widget, caption, filter=filter, options = options)
        
        return FileInfo(full_path = file_name, 
                        selected_filter = selected_filter)


class TextualFile(File):
    _lines: int

    def __init__(self, file_path: str, selected_filter: str):
        self.file_path = file_path
        self.selected_filter = selected_filter
        self.file_info = FileInfo(file_path, selected_filter)
    
    def _count_lines(self) -> int:
        line_count = 0
        with open(self.file_path, 'rb') as file:
            for chunk in iter(lambda: file.read(8192), b''):
                line_count += chunk.count(b'\n')
        return line_count
    
    def is_null(self) -> bool:
        return False

    def get_file_name(self) -> str:
        return self.file_info.name
    
    def get_file_dir(self) -> str:
        return self.file_info.directory
    
    def get_selected_type(self) -> str:
        return self.selected_filter.split(" ")[0] if self.selected_filter else ""
    
    def get_file_info(self) -> FileInfo:
        return self.file_info
    
    @property
    def lines(self) -> int:
        if not hasattr(self, "_lines") or self._lines is None:
            self._lines = self._count_lines()
        return self._lines

class BinaryFile(File):
    def __init__(self, file_path: str, selected_filter: str):
        self.file_path = file_path
        self.selected_filter = selected_filter
        self.file_info = FileInfo(file_path, selected_filter)
    
    def is_null(self) -> bool:
        return False

    def get_file_name(self) -> str:
        return self.file_info.name
    
    def get_file_dir(self) -> str:
        return self.file_info.directory
    
    def get_selected_type(self) -> str:
        return self.selected_filter.split(" ")[0] if self.selected_filter else ""
    
    def get_file_info(self) -> FileInfo:
        return self.file_info
    
class NullFile(File):
    def __init__(self, file_path: str = "", selected_filter: str = ""):
        pass

    def is_null(self) -> bool:
        return True

    def get_file_name(self) -> str:
        return ""
    
    def get_file_dir(self) -> str:
        return ""
    
    def get_selected_type(self) -> str:
        return ""
    
    def get_file_info(self) -> FileInfo:
        return FileInfo("", "")
    
def is_textual(file_path: str):
    try:
        with open(file_path, 'rb') as file:
            raw = file.read(1024)
        result = detect(raw)
        return result['encoding'] is not None
    except:
        return False

@overload
def file_factory() -> NullFile: ...

@overload
def file_factory(file_path: str, selected_filter: Optional[str]) -> File: ...

def file_factory(file_path: Optional[str] = None, selected_filter: Optional[str] = None) -> File:
    if not file_path or not isinstance(file_path, str):
        return NullFile()
    
    if is_textual(file_path):
        return TextualFile(file_path, selected_filter)
    else:
        return BinaryFile(file_path, selected_filter)