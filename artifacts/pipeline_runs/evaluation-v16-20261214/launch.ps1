$r='C:\Users\lwh4i\Documents\repository\F-VRA'
Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine="`"$r\.venv\Scripts\python.exe`" `"$r\artifacts\pipeline_runs\evaluation-v16-20261214\run_baselines.py`"";CurrentDirectory=$r} | select ProcessId,ReturnValue | fl
