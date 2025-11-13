from modules.File import File
from modules.Directory import Directory
from modules.MessageBox import MessageBox

from typing import overload, Optional, Any, Type, TypeVar
from re import fullmatch

T = TypeVar("T")



class Checker:

    def __init__(self, msgbox: MessageBox):
        Checker.ensure_type(msgbox, MessageBox)
        self.msgbox = msgbox

    def is_valid_file(self, file: File) -> bool:
        if file.is_null():
            self.msgbox.invalid_file()
            return False
        
        if file.readable:
            return True
        else:
            self.msgbox.not_readable_file()
            return False
        
    def is_valid_directory(self, directory: Directory):
        if directory.is_null():
            self.msgbox.no_such_directory()
            return False
        
        if directory.writable:
            return True
        else:
            self.msgbox.not_writable_dir()
            return False
        
    @overload
    def is_valid_input(self, input_value: str, is_digit: bool) -> bool: ...

    @overload
    def is_valid_input(self, input_value: str, pattern: str) -> bool: ...

    @overload
    def is_valid_input(self, input_value: str, length_limit: int) -> bool: ...

    def is_valid_input(self, input_value: str,
                       *,
                       is_digit: Optional[bool] = None,
                       pattern: Optional[str] = None,
                       length_limit: Optional[int] = None) -> bool:
        Checker.ensure_type(input_value, str, strict= True)
        if is_digit:
            return self._is_digit(input_value)
        if pattern:
            return self._check_pattern(input_value, pattern)
        if length_limit:
            return self._length_check(input_value, length_limit)
        
        # wrong_parameters()

    def _is_digit(self, value: str) -> bool:
        if value.isdigit():
            return True
        else:
            self.msgbox.input_not_digit()
            return False
        
    def _check_pattern(self, value: str, pattern: str) -> bool :
        Checker.ensure_type(pattern, str)
        if bool(fullmatch(pattern, value)):
            return True
        else:
            self.msgbox.input_not_matched()
            return False
        
    def _length_check(self, value: str, limit: int) -> bool:
        Checker.ensure_type(limit, int)
        if (len(value) <= limit):
            return True
        else:
            self.msgbox.input_max_length_exceed()
            return False

    @overload
    def ensure_type(value: Any, expected_type: Type, strict: Optional[bool]) -> None: ...

    @overload
    def ensure_type(value: Any, expected_type: Type, strict: Optional[bool], return_bool: bool) -> bool: ...

    @staticmethod
    def ensure_type(value: Any, expected_type: Type, strict: Optional[bool] = None, return_bool: bool = True) -> bool:
        is_correct = type(value) is expected_type if strict else isinstance(value, expected_type)
        if not is_correct:
            expected_desc = f"exact type {expected_type.__name__}" if strict else expected_type.__name__
            if not return_bool:
                raise TypeError(f"Expected {expected_desc}, got {type(value).__name__}")
            return False
        return True

    @staticmethod
    def ensure_instance(instance: Any, expected_type: Type[T], default_instance: T) -> T:
        if instance is not None and isinstance(instance, expected_type):
            return instance
        else:
            Checker.ensure_type(default_instance, expected_type)
            return default_instance