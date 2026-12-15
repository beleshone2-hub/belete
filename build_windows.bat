@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo   Belete Antivirus - Windows installer builder
echo ============================================

echo.
echo [1/4] Python packages (PyInstaller, tray icon)...
python -m pip install --upgrade pyinstaller pystray pillow
if errorlevel 1 (
  echo ERROR: Python ወይም pip አልተገኘም። Python ን ከ python.org ይጫኑ፤ "Add to PATH" ን ምልክት ያድርጉ።
  pause
  exit /b 1
)

echo.
echo [2/4] License ቁልፍ እና የሰርቨር አድራሻ...
if not exist belete_private.key (
  echo ERROR: belete_private.key በዚህ folder ውስጥ የለም። ከ backup ፍላሽዎ ኮፒ ያድርጉት።
  pause
  exit /b 1
)
python belete_keygen.py patch belete_antivirus.py
if errorlevel 1 (
  pause
  exit /b 1
)
if exist server.txt (
  set /p BELETE_URL=<server.txt
)
if not defined BELETE_URL (
  echo ERROR: server.txt የለም! ከዚፑ ውስጥ server.txt ን ወደዚህ folder ኮፒ ያድርጉ።
  echo        ያለ እሱ ክፍያ፣ update እና የስሪት ማሳወቂያ አይሰሩም።
  pause
  exit /b 1
)
python belete_keygen.py setserver %BELETE_URL% belete_antivirus.py
if errorlevel 1 (
  pause
  exit /b 1
)

echo [3/4] BeleteAntivirus.exe በመስራት ላይ...
rem የሚሰራ Belete ካለ ይዘጋል (ፋይሎቹን እንዳይዝ)
taskkill /IM BeleteAntivirus.exe /F >nul 2>&1
timeout /t 2 /nobreak >nul
rem የቆዩ folders ን ለማጥፋት ይሞክራል፤ ካልተቻለ (ለምሳሌ Defender ከዘጋቸው) ችላ ብሎ በአዲስ folder ይሰራል
if exist build rmdir /s /q build >nul 2>&1
if exist dist rmdir /s /q dist >nul 2>&1
set "OUT=release\%RANDOM%%RANDOM%"
python -m PyInstaller --noconfirm --clean --onedir --windowed --noupx ^
  --distpath "%OUT%\dist" --workpath "%OUT%\build" ^
  --name BeleteAntivirus --icon belete.ico ^
  --add-data "belete.ico;." --add-data "belete.png;." ^
  --hidden-import pystray._win32 ^
  --exclude-module numpy --exclude-module pandas --exclude-module matplotlib ^
  belete_antivirus.py
if errorlevel 1 (
  echo ERROR: exe መስራት አልተቻለም።
  echo  - Windows Security ^> Virus ^& threat protection ^> Protection history ውስጥ
  echo    Belete ታግዶ ከሆነ "Allow on device" ይበሉ፣ ከዚያ እንደገና ይሞክሩ።
  pause
  exit /b 1
)

echo.
echo [4/4] Installer (Setup.exe) በመስራት ላይ...
set "ISCC="
for %%V in (7 6) do (
  if not defined ISCC if exist "%ProgramFiles%\Inno Setup %%V\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup %%V\ISCC.exe"
  if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup %%V\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup %%V\ISCC.exe"
  if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup %%V\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup %%V\ISCC.exe"
)
if not defined ISCC for /f "delims=" %%P in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%P"
if not defined ISCC (
  echo Inno Setup አልተገኘም። ከ https://jrsoftware.org/isdl.php በነፃ ይጫኑና ይህን ፋይል እንደገና ያሂዱ።
  echo ለአሁኑ ፕሮግራሙ እዚህ አለ: %OUT%\dist\BeleteAntivirus\BeleteAntivirus.exe
  pause
  exit /b 0
)
"%ISCC%" /DSrcDir="%OUT%\dist\BeleteAntivirus" installer.iss
if errorlevel 1 (
  echo ERROR: installer መስራት አልተቻለም።
  pause
  exit /b 1
)
echo.
echo ✓ ተጠናቋል!  Installer: Output\BeleteAntivirus-Setup-3.8.exe
explorer Output
pause
