<%@ Page Language="C#" %>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>__COMPANY__ — Logistics Tools</title>
  <style>
    body { margin:0; font-family:Segoe UI,Arial,sans-serif; color:#1a2630; background:#eef3f6; }
    header { background:#0b4f6c; color:#fff; padding:16px 26px; font-size:17px; font-weight:600; }
    main { max-width:820px; margin:30px auto; padding:0 22px; }
    .card { background:#fff; border:1px solid #d7e1e7; border-radius:6px; padding:20px 24px; }
    h2 { font-size:15px; color:#0b4f6c; margin:0 0 12px; }
    ul { list-style:none; margin:0; padding:0; } li { margin:8px 0; }
    a { color:#1b98b6; text-decoration:none; font-size:14px; } a:hover { text-decoration:underline; }
    .muted { color:#6b7b86; font-size:12px; margin-top:16px; }
  </style>
</head>
<body>
  <header>__COMPANY__ — Logistics Tools (WEB01)</header>
  <main>
    <div class="card">
      <h2>Internal logistics tools</h2>
      <ul>
        <li><a href="diag/ping.aspx">Network diagnostics</a> — check connectivity to depot hosts</li>
        <li><a href="upload.aspx">Document upload</a> — submit manifests and delivery notes</li>
        <li><a href="account/login.aspx">Sign in</a> — staff account</li>
        <li><a href="account/register.aspx">Request access</a></li>
        <li><a href="admin/">Administration</a></li>
      </ul>
      <p class="muted">__COMPANY__ Ltd — authorised staff only. This system is monitored.</p>
    </div>
  </main>
</body>
</html>
