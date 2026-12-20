# Guest-local static file server for lab pages. Logs each request; no outbound traffic.
param([int] $Port, [string] $Root, [string] $Log)
$server = [System.Net.HttpListener]::new()
$server.Prefixes.Add("http://+:$Port/")
$server.Start()
Set-Content -LiteralPath "$Log.ready" -Value ok
$types = @{ '.hta' = 'application/hta'; '.js' = 'text/javascript'; '.html' = 'text/html'; '.json' = 'application/json' }
while ($true) {
    $context = $server.GetContext()
    $name = [System.IO.Path]::GetFileName($context.Request.Url.LocalPath)
    $file = Join-Path $Root $name
    $found = $name -and (Test-Path -LiteralPath $file)
    Add-Content -LiteralPath $Log -Value "$($context.Request.HttpMethod) $name $found"
    if ($found) {
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $type = $types[[System.IO.Path]::GetExtension($name)]
        $context.Response.ContentType = if ($type) { $type } else { 'application/octet-stream' }
        $context.Response.ContentLength64 = $bytes.Length
        if ($context.Request.HttpMethod -ne 'HEAD') { $context.Response.OutputStream.Write($bytes, 0, $bytes.Length) }
    } else { $context.Response.StatusCode = 404 }
    $context.Response.Close()
}
