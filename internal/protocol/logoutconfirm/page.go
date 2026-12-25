package logoutconfirm

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"html/template"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"golang.org/x/text/language"

	"github.com/imkerbos/mxid/pkg/response"
)

var errNoTokenStore = errors.New("no confirmation token store wired")

const defaultProductName = "MXID"

const pageStyle = `
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f6f8;color:#1f2329;font:16px/1.5 system-ui,sans-serif}
main{box-sizing:border-box;width:100%;max-width:400px;margin:16px;padding:32px;border-radius:12px;background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.12)}
h1{margin:0 0 8px;font-size:20px;overflow-wrap:anywhere}
p{margin:0 0 24px;color:#646a73}
form{margin:0;display:flex;align-items:center;gap:24px}
button{padding:8px 20px;border:0;border-radius:8px;background:#2563eb;color:#fff;font:inherit;cursor:pointer}
a{color:#2563eb}
`

var pageTmpl = template.Must(template.New("logout").Parse(`<!DOCTYPE html>
<html lang="{{.Text.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Text.Before}}{{.Product}}{{.Text.After}}</title>
<style>` + pageStyle + `</style>
</head>
<body>
<main>
<h1>{{.Text.Before}}{{.Product}}{{.Text.After}}</h1>
<p>{{.Text.Why}}</p>
<form method="post" {{.Action}}>
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<button type="submit">{{.Text.Confirm}}</button>
{{with .Home}}<a href="{{.}}">{{$.Text.Cancel}}</a>
{{end}}</form>
</main>
</body>
</html>
`))

// pageCSP allows the page its own style block and nothing else. The style is
// named by hash, not 'unsafe-inline'. There is deliberately no form-action:
// browsers apply it to where the submitted form is redirected as well, and that
// is the app the user signs out of. An injected form is ruled out by the
// escaping, an injected <base> by base-uri.
var pageCSP = func() string {
	sum := sha256.Sum256([]byte(pageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; frame-ancestors 'none'"
}()

type pageText struct{ Lang, Before, After, Why, Confirm, Cancel string }

// The order follows pageLanguages. The first is the fallback.
var pageTexts = []pageText{
	{"en", "Sign out of ", "?", "Another site or an outside link asked to sign you out.", "Sign out", "Cancel"},
	{"zh-Hans", "退出 ", "？", "其他网站或外部链接请求退出您的登录。", "退出登录", "取消"},
}

var pageLanguages = language.NewMatcher([]language.Tag{language.English, language.SimplifiedChinese})

func textFor(acceptLanguage string) pageText {
	tags, _, err := language.ParseAcceptLanguage(acceptLanguage)
	if err != nil {
		return pageTexts[0]
	}
	_, i, _ := pageLanguages.Match(tags...)
	return pageTexts[i]
}

// formAction is the form's action attribute: this endpoint, with query as it
// is. The template would normalize the query's percent-encoding, and with it
// break the signature over it, so the attribute is escaped here instead.
func formAction(path, query string) template.HTMLAttr {
	action := (&url.URL{Path: path, RawQuery: query}).String()
	return template.HTMLAttr(`action="` + html.EscapeString(action) + `"`) //nolint:gosec // escaped, and path starts with a slash
}

// render writes the page. Without a token it can be shown but proves nothing.
func (g Gate) render(c *gin.Context, req Request, token string) {
	product := defaultProductName
	if g.ProductName != nil {
		if name := g.ProductName(c.Request.Context()); name != "" {
			product = name
		}
	}
	fields := make([]Field, 0, len(req.Fields)+1)
	for _, f := range req.Fields {
		if f.Value != "" {
			fields = append(fields, f)
		}
	}
	if token != "" {
		fields = append(fields, Field{tokenField, token})
	}

	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, struct {
		Text          pageText
		Product, Home string
		Action        template.HTMLAttr
		Fields        []Field
	}{
		textFor(c.GetHeader("Accept-Language")),
		product, req.Home, formAction(c.Request.URL.Path, req.Query), fields,
	}); err != nil {
		g.logger().Error("render logout confirmation", zap.Error(err))
		response.InternalError(c, "")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", pageCSP)
	c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
}
