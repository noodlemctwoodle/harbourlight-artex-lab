<%@ Page Language="C#" %>
<script runat="server">
    // LAB ONLY: there are no valid credentials. The page exists so Forms authentication
    // has a loginUrl, which gives anonymous requests to /admin/ the 302 baseline that
    // pack section 13b compares against.
    protected string Message = "";

    protected void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod == "POST") { Message = "Invalid user name or password."; }
    }
</script>
<!DOCTYPE html>
<html>
<head><title>Sign in</title></head>
<body>
  <h1>Sign in</h1>
  <form method="post">
    <label>User name <input type="text" name="username" /></label>
    <label>Password <input type="password" name="password" /></label>
    <input type="submit" value="Sign in" />
  </form>
  <p><%= Message %></p>
</body>
</html>
