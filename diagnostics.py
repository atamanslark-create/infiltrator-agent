import json
import os
import platform
import subprocess
import time

import psutil


def powershell_json(script, timeout=15):
    """Выполнить короткий диагностический запрос Windows без интерактивной оболочки."""
    if platform.system() != "Windows":
        return {"available": False, "reason": "Поддерживается только Windows"}
    executable = os.path.join(
        os.environ.get("SystemRoot", "C:/Windows"),
        "System32/WindowsPowerShell/v1.0/powershell.exe",
    )
    try:
        result = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script],
            capture_output=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            return {"available": False, "reason": "Запрос диагностики завершился с ошибкой"}
        text = result.stdout.decode("utf-8-sig", errors="replace").strip()
        if not text:
            return {"available": True, "items": []}
        value = json.loads(text)
        return {"available": True, "items": value if isinstance(value, list) else [value]}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"available": False, "reason": "Данные недоступны или превышен лимит времени"}


def storage_diagnostics():
    script = r"""
$ErrorActionPreference='Stop'
$items=@(Get-PhysicalDisk | ForEach-Object {
  $disk=$_
  $counter=$null
  try { $counter=$disk | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
  [pscustomobject]@{
    model=[string]$disk.FriendlyName
    serial=[string]$disk.SerialNumber
    bus=[string]$disk.BusType
    media=[string]$disk.MediaType
    health=[string]$disk.HealthStatus
    size_gb=[math]::Round([double]$disk.Size/1GB,1)
    temperature_c=if($counter -and $counter.Temperature -ne $null){[int]$counter.Temperature}else{$null}
    wear_percent=if($counter -and $counter.Wear -ne $null){[int]$counter.Wear}else{$null}
    power_on_hours=if($counter){[int]$counter.PowerOnHours}else{$null}
    read_errors=if($counter){[int64]$counter.ReadErrorsTotal}else{$null}
    write_errors=if($counter){[int64]$counter.WriteErrorsTotal}else{$null}
  }
})
$items | ConvertTo-Json -Compress -Depth 3
"""
    result = powershell_json(script)
    result["items"] = result.get("items", [])[:16]
    return result


def os_errors():
    script = r"""
$ErrorActionPreference='Stop'
$start=(Get-Date).AddHours(-24)
$items=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=$start} -MaxEvents 10 |
  Select-Object @{n='time';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},
    @{n='log';e={'System'}},Id,LevelDisplayName,ProviderName,
    @{n='message';e={if($_.Message){$_.Message.Substring(0,[Math]::Min(500,$_.Message.Length))}else{''}}})
$items | ConvertTo-Json -Compress -Depth 3
"""
    result = powershell_json(script)
    result["items"] = result.get("items", [])[:10]
    result["period_hours"] = 24
    return result


def network_counters():
    result = []
    try:
        counters = psutil.net_io_counters(pernic=True)
        for name, item in counters.items():
            errors = item.errin + item.errout
            drops = item.dropin + item.dropout
            if errors or drops:
                result.append({
                    "name": name,
                    "errors_in": item.errin,
                    "errors_out": item.errout,
                    "drops_in": item.dropin,
                    "drops_out": item.dropout,
                })
        return {"available": True, "scope": "cumulative_since_boot", "items": result[:32]}
    except (OSError, AttributeError):
        return {"available": False, "items": []}


def battery():
    try:
        item = psutil.sensors_battery()
    except (OSError, AttributeError):
        item = None
    if item is None:
        return {"available": False}
    return {
        "available": True,
        "percent": round(item.percent, 1),
        "plugged": bool(item.power_plugged),
        "seconds_left": item.secsleft if item.secsleft >= 0 else None,
    }


def temperatures():
    try:
        sensors = psutil.sensors_temperatures()
    except (AttributeError, OSError):
        sensors = {}
    items = []
    for name, entries in sensors.items():
        for entry in entries[:8]:
            items.append({"sensor": entry.label or name, "temperature_c": entry.current})
    return {"available": bool(items), "items": items[:32]}


def diagnostics():
    return {
        "collected": int(time.time()),
        "storage": storage_diagnostics(),
        "os_errors": os_errors(),
        "network_errors": network_counters(),
        "battery": battery(),
        "temperatures": temperatures(),
    }
