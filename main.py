from fastapi import FastAPI, BackgroundTasks
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import json
import subprocess
import os

app = FastAPI()

# Path to results
RESULTS_FILE = 'scan_results.json'

@app.get("/api/results")
def get_results():
    if os.path.exists(RESULTS_FILE):
        with open(RESULTS_FILE, 'r') as f:
            return json.load(f)
    return []

@app.post("/api/scan")
def start_scan(background_tasks: BackgroundTasks):
    background_tasks.add_task(run_scan)
    return {"message": "Scan started in background"}

def run_scan():
    subprocess.run(["python3", "scanner.py"])

@app.get("/", response_class=HTMLResponse)
def index():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LAN Scan Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        .vulnerable { background-color: #fee2e2; border-left: 4px solid #ef4444; }
        .safe { background-color: #f0fdf4; border-left: 4px solid #22c55e; }
    </style>
</head>
<body class="bg-gray-100 min-h-screen p-8">
    <div class="max-w-6xl mx-auto">
        <header class="flex justify-between items-center mb-8">
            <h1 class="text-3xl font-bold text-gray-800">LAN Device Scanner</h1>
            <button onclick="startScan()" id="scan-btn" class="bg-blue-600 hover:bg-blue-700 text-white px-6 py-2 rounded-lg font-semibold transition">
                Start New Scan
            </button>
        </header>

        <div id="loading" class="hidden mb-4 p-4 bg-blue-100 text-blue-800 rounded-lg animate-pulse">
            Scanning network... this may take a minute.
        </div>

        <div id="devices-container" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            <!-- Devices will be injected here -->
        </div>
    </div>

    <script>
        async function fetchResults() {
            const res = await fetch('/api/results');
            const devices = await res.json();
            const container = document.getElementById('devices-container');
            container.innerHTML = '';

            if (devices.length === 0) {
                container.innerHTML = '<div class="col-span-full text-center text-gray-500 py-12">No scan results found. Click "Start New Scan" to begin.</div>';
                return;
            }

            devices.forEach(d => {
                const card = document.createElement('div');
                card.className = `p-6 rounded-xl shadow-md ${d.is_protected ? 'safe' : 'vulnerable'}`;
                
                card.innerHTML = `
                    <div class="flex justify-between items-start mb-4">
                        <div>
                            <h2 class="text-xl font-bold text-gray-900">${d.ip}</h2>
                            <p class="text-sm font-medium text-gray-600">${d.description}</p>
                        </div>
                        <span class="px-2 py-1 text-xs font-bold rounded ${d.is_protected ? 'bg-green-100 text-green-800' : 'bg-red-100 text-red-800'}">
                            ${d.is_protected ? 'PROTECTED' : 'VULNERABLE'}
                        </span>
                    </div>
                    <div class="mt-4">
                        <p class="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2">Open Ports</p>
                        <div class="flex flex-wrap gap-2">
                            ${d.open_ports.map(p => `<span class="bg-white px-2 py-1 rounded text-xs border border-gray-200">${p}</span>`).join('')}
                        </div>
                    </div>
                    ${!d.is_protected ? `
                        <div class="mt-4 p-3 bg-red-50 rounded text-xs text-red-700">
                            <strong>Warning:</strong> Risks detected on ports: ${d.risky_ports.join(', ')}
                        </div>
                    ` : ''}
                `;
                container.appendChild(card);
            });
        }

        async function startScan() {
            document.getElementById('loading').classList.remove('hidden');
            document.getElementById('scan-btn').disabled = true;
            document.getElementById('scan-btn').classList.add('opacity-50');
            
            await fetch('/api/scan', { method: 'POST' });
            
            // Poll for results
            let attempts = 0;
            const interval = setInterval(async () => {
                await fetchResults();
                attempts++;
                if (attempts > 30) { // stop polling after 30s
                    clearInterval(interval);
                    document.getElementById('loading').classList.add('hidden');
                    document.getElementById('scan-btn').disabled = false;
                    document.getElementById('scan-btn').classList.remove('opacity-50');
                }
            }, 5000);
        }

        // Initial fetch
        fetchResults();
    </script>
</body>
</html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
