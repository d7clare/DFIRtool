@echo off
TITLE Installing Portable Dependencies
CLS

echo [1/3] Installing PIP management tool...
.\Python_Portable\python.exe get-pip.py

echo.
echo [2/3] Installing Streamlit and Pandas (This will take a minute)...
.\Python_Portable\python.exe -m pip install streamlit pandas

echo.
echo [3/3] Cleaning up...
del get-pip.py

echo.
echo [V] SUCCESS! Your portable Python is ready.
pause