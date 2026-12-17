@echo off
rem Воробьев
setlocal DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
set "PATH=%PATH%;%ProgramFiles%\Docker\Docker\resources\bin;%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin"
docker desktop start --timeout 180 || goto error
docker compose -p stopobman -f compose.yaml up -d --build --wait client || goto error
docker compose -p stopobman -f compose.yaml up -d model-init || goto error
for /f "delims=" %%A in ('docker compose -p stopobman -f compose.yaml port client 80') do start "" "http://%%A"
popd
exit /b 0
:error
pause
exit /b 1
