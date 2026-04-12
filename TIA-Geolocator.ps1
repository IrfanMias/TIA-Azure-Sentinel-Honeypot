# ==============================================================================
# PROJECT TIA (Threat Intelligence Alpha)
# Script: Automated RDP Brute-Force Geolocation Extractor
# ==============================================================================

# 🛑 IMPORTANT: Paste your ipgeolocation.io API Key inside the quotes below!
$API_KEY      = "YOUR_API_KEY_HERE"
$LOGFILE_PATH = "C:\ProgramData\failed_rdp.log"

# Create the log file if it doesn't exist
if ((Test-Path $LOGFILE_PATH) -eq $false) {
    New-Item -ItemType File -Path $LOGFILE_PATH | Out-Null
}

Write-Host "Project TIA: Monitoring Event Viewer for Failed RDP Logins (Event ID 4625)..." -ForegroundColor Cyan

# Infinite loop to continuously monitor logs
while ($true) {
    Start-Sleep -Seconds 2
    
    # Grab all Event ID 4625 from the Security log
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -ErrorAction SilentlyContinue

    foreach ($event in $events) {
        # Extract the IP address using a Regex pattern
        if ($event.Message -match "(?<=Source Network Address:\s+)([\d\.]+)") {
            $ip = $matches[1]

            # Ignore local IP addresses
            if ($ip -match "^127\." -or $ip -match "^10\." -or $ip -match "^192\.168\." -or $ip -match "^172\.(1[6-9]|2[0-9]|3[0-1])\." -or $ip -eq "-") {
                continue
            }

            # Check if we already logged this IP to avoid hammering the API
            $existing_logs = Get-Content $LOGFILE_PATH
            if ($existing_logs -match $ip) {
                continue
            }

            # Call the Geolocation API
            $api_url = "https://api.ipgeolocation.io/ipgeo?apiKey=$API_KEY&ip=$ip"
            try {
                $response = Invoke-RestMethod -Uri $api_url -Method Get
                
                # Format the output data
                $log_data = [PSCustomObject]@{
                    timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                    latitude = $response.latitude
                    longitude = $response.longitude
                    destinationhost = $env:COMPUTERNAME
                    username = $event.Properties[5].Value
                    sourcehost = $response.ip
                    state = $response.state_prov
                    country = $response.country_name
                    label = "$($response.country_name) - $($response.ip)"
                }
                $log_entry = $log_data | ConvertTo-Json -Compress
                
                # Write to the custom log file and display on screen
                Add-Content -Path $LOGFILE_PATH -Value $log_entry
                Write-Host "New Attacker Discovered: $($response.ip) from $($response.country_name)" -ForegroundColor Magenta
            }
            catch {
                Write-Host "Rate limit reached or API error. Waiting 10 seconds..." -ForegroundColor Red
                Start-Sleep -Seconds 10
            }
        }
    }
}
