@echo off
rem Opens SecHUD on made-up findings, for a look around or for screenshots.
rem Nothing is scanned, and nothing on this PC or the router is changed.
rem It can run while your normal SecHUD keeps watching.
cd /d "%~dp0"

echo Building SecHUD...
dotnet build SecHUD.csproj -c Release -nologo > build-log.txt 2>&1
if errorlevel 1 (
  if not exist "bin\Release\SecHUD.exe" (
    echo.
    echo BUILD FAILED. The full output is in build-log.txt
    echo.
    findstr /i /c:"error" build-log.txt
    echo.
    pause
    exit /b 1
  )
  echo Could not rebuild, most likely because the copy in this folder is running.
  echo Opening the demo with the build that is already here.
)
start "" "bin\Release\SecHUD.exe" --demo
