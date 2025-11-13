from datetime import date, datetime, timedelta
from typing import Optional, Union, overload
from modules.Checkers import Checker

class DatetimeRange:
    start_datetime : datetime
    end_datetime: datetime

    @overload
    def __init__(self, start_datetime: str, end_datetime: str, format_string: str): ...

    @overload
    def __init__(self, start_datetime: datetime, end_datetime: datetime): ...

    @overload
    def __init__(self, start_datetime: date, end_datetime: date): ...

    def __init__(self, start_datetime: Union[str, date, datetime],
                 end_datetime: Union[str, date, datetime],
                 format_string: Optional[str] = None) -> None:
        if isinstance(start_datetime, str) and isinstance(end_datetime, str):
            Checker.ensure_type(format_string, str, True)
            self.start_datetime = datetime.strptime(start_datetime, format_string)
            self.end_datetime = datetime.strptime(end_datetime, format_string)
        elif type(start_datetime) == datetime and type(end_datetime) == datetime:
            self.start_datetime = start_datetime
            self.end_datetime = end_datetime
        elif type(start_datetime) == date and type(end_datetime) == date:
            self.start_datetime = datetime.combine(start_datetime, datetime.min.time())
            self.end_datetime = datetime.combine(end_datetime, datetime.min.time())
        else:
            raise TypeError("Cannot mapping parameters, please check your parameters.")

    def is_valid(self, allow_equal: bool = True) -> bool:
        return (self.end_datetime >= self.start_datetime) if allow_equal else (self.end_datetime > self.start_datetime)
    
    @property
    def days(self) -> int:
        delta: timedelta = self.end_datetime - self.start_datetime
        return delta.days