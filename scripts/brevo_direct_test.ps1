$secure = Read-Host "Brevo API key (v3)" -AsSecureString
$key = [System.Net.NetworkCredential]::new("", $secure).Password
$from = Read-Host "Verified sender email"
$to = Read-Host "Recipient inbox"
$payload = @{
    sender = @{ name = "STEW Test"; email = $from }
    to = @(@{ email = $to })
    subject = "STEW Brevo test"
    htmlContent = "<p>If you can read this, the key and sender work.</p>"
} | ConvertTo-Json -Depth 5
$headers = @{ "api-key" = $key; "accept" = "application/json" }
try {
    Invoke-RestMethod -Uri "https://api.brevo.com/v3/smtp/email" -Method Post -Headers $headers -ContentType "application/json" -Body $payload
} catch {
    $_.ErrorDetails.Message
}
$key = $null
