<%@ Page Language="C#" %>
<script runat="server">
    // LAB ONLY: deliberately unrestricted upload. No type, size or name checks, and files
    // are saved inside the web root, so an uploaded .aspx executes when requested.
    protected string Message = "";

    protected void Page_Load(object sender, EventArgs e)
    {
        if (Request.HttpMethod != "POST" || Request.Files.Count == 0) return;
        var file = Request.Files[0];
        var name = System.IO.Path.GetFileName(file.FileName);
        file.SaveAs(Server.MapPath("~/uploads/" + name));
        Message = "Saved to /uploads/" + Server.HtmlEncode(name);
    }
</script>
<!DOCTYPE html>
<html>
<head><title>Upload</title></head>
<body>
  <h1>Upload a file</h1>
  <form method="post" enctype="multipart/form-data">
    <input type="file" name="file" />
    <input type="submit" value="Upload" />
  </form>
  <p><%= Message %></p>
</body>
</html>
