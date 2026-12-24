param(
    [ValidateSet("all", "api", "frontend", "dashboard", "eval", "test")]
    [string]$Mode = "all"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# Prefer project-local virtual environment if present
$Python = if (Test-Path "$Root\.venv\Scripts\python.exe") { "$Root\.venv\Scripts\python.exe" } else { "python" }

switch ($Mode) {
    "api" {
        Write-Host "Starting AEGIS FastAPI backend on http://localhost:8000 ..." -ForegroundColor Cyan
        & $Python -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 --reload
    }
    "frontend" {
        Write-Host "Starting AEGIS React 3D Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
        Set-Location "$Root\frontend"
        npm run dev
    }
    "dashboard" {
        Write-Host "Starting Legacy Streamlit Dashboard on http://localhost:8501 ..." -ForegroundColor Cyan
        & $Python -m streamlit run dashboard/app.py --server.port 8501
    }
    "eval" {
        Write-Host "Running AEGIS Correlation Evaluation..." -ForegroundColor Cyan
        & $Python scripts/evaluate_correlation.py
    }
    "test" {
        Write-Host "Running AEGIS Correlation Tests..." -ForegroundColor Cyan
        & $Python -m unittest tests/test_correlation.py -v
    }
    "all" {
        Write-Host "Launching AEGIS FastAPI (:8000) and React Frontend (:5173)..." -ForegroundColor Green
        Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Root'; & '$Python' -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 --reload"
        Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Root\frontend'; npm run dev"
        Write-Host "Opened both servers in separate PowerShell windows." -ForegroundColor Green
    }
}
