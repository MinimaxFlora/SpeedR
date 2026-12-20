@echo off
chcp 65001 >nul
cd /d %~dp0
:start
echo ====================================
echo 1. 开始测速
echo 2. 首次安装依赖 (pip)
echo 3. 退出
echo ====================================
choice /c 123
if %errorlevel%==3 exit
if %errorlevel%==2 goto pip
if %errorlevel%==1 goto test
:pip
python -m pip install --upgrade pip
pip install -r requirements.txt
pause
goto start
:test
set /p SUB=订阅链接: 
set /p GROUP=组名: 
python main.py -u "%SUB%" -g "%GROUP%" -y
pause
goto start
