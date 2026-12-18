<%@ Page Language="C#" %>
<script runat="server">
    // LAB ONLY: accepts any registration and stores nothing. Gives sign-up burst
    // detections (pack section 22b) a POST endpoint to count.
    protected string Message = "";

    protected void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod == "POST")
        {
            Message = "Account created for " + Server.HtmlEncode(Request.Form["email"] ?? "unknown");
        }
    }
</script>
<!DOCTYPE html>
<html>
<head><title>Register</title></head>
<body>
  <h1>Register</h1>
  <form method="post">
    <label>Email <input type="text" name="email" /></label>
    <label>Password <input type="password" name="password" /></label>
    <input type="submit" value="Register" />
  </form>
  <p><%= Message %></p>
</body>
</html>
