@echo off
REM 移動到指定的檔案夾位置
cd /d "C:\Users\CC1018\Desktop\IDSLAB\TATI\code\application"

REM 執行 Python 檔案
python .\IDScrawler.py --all_rules --all_rules_action insert

REM 暫停視窗，讓你看到結果
pause