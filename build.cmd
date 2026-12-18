@echo off
setlocal
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
set TAGS=public_release
if exist payload\xray.zip if exist payload\proxifyre.zip set TAGS=
go build -tags "%TAGS%" -trimpath -ldflags "-H windowsgui -s -w" -o XProxy.exe .
if errorlevel 1 exit /b 1
endlocal
