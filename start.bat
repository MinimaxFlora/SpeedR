@echo off
cd /d %~dp0
:start
echo ====================================
echo 1. Start speed test
echo 2. Install dependencies (first time)
echo 3. Exit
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
python -c "import requests, PIL, yaml" 2>nul || goto needpip
set /p SUB=Subscription URL: 
set /p GROUP=Group name: 
python main.py -u "%SUB%" -g "%GROUP%" -y
pause
goto start
:needpip
echo Dependencies not installed. Choose 2 first.
pause
goto start
