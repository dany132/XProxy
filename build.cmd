@echo off
setlocal
set GOOS=windows
set GOARCH=amd64
set CGO_ENABLED=0
set TAGS=public_release
rem Consistent portable build even when test fixtures are available.
go build -tags "%TAGS%" -trimpath -buildvcs=false -ldflags "-H windowsgui -s -w -X main.appUpdateRepo=dany132/XProxy" -o XProxy.exe .
if errorlevel 1 exit /b 1
endlocal
