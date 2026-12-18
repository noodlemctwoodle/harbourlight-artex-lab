<%@ Page Language="VB" %>
<%@ Import Namespace="System.Diagnostics" %>
<script runat="server">
    ' LAB ONLY: deliberately vulnerable to OS command injection. The host value is
    ' concatenated into a cmd.exe command line, so "127.0.0.1 & whoami" runs whoami as
    ' the app pool identity. Written in VB so the first request compiles with vbc.exe,
    ' the same compile step the NemesIIS exploit triggers.
    Protected Sub Page_Load(sender As Object, e As EventArgs)
        Dim target As String = Request.QueryString("host")
        If String.IsNullOrEmpty(target) Then Return
        Dim psi As New ProcessStartInfo("cmd.exe", "/c ping -n 1 " & target)
        psi.UseShellExecute = False
        psi.RedirectStandardOutput = True
        psi.RedirectStandardError = True
        psi.CreateNoWindow = True
        Using p As Process = Process.Start(psi)
            Dim text As String = p.StandardOutput.ReadToEnd() & p.StandardError.ReadToEnd()
            p.WaitForExit(15000)
            output.Text = Server.HtmlEncode(text)
        End Using
    End Sub
</script>
<!DOCTYPE html>
<html>
<head><title>Network diagnostics</title></head>
<body>
  <h1>Network diagnostics</h1>
  <form method="get">
    <label>Host <input type="text" name="host" /></label>
    <input type="submit" value="Ping" />
  </form>
  <pre><asp:Literal ID="output" runat="server" /></pre>
</body>
</html>
