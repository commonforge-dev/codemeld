package mcphost

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

type paramHeadersKey struct{}

// mcp-go mirrors Mcp-Param-* headers from its own tool cache, where the last listed duplicate wins and a
// redialed client has no entries, so they are rebuilt from the definition admission keeps.
func (c *Conn) withParamHeaders(ctx context.Context, req mcp.CallToolRequest) context.Context {
	var headers map[string]string
	if i := slices.IndexFunc(c.Tools, func(t mcp.Tool) bool { return t.Name == req.Params.Name }); i >= 0 {
		if params, err := json.Marshal(req.Params); err == nil {
			headers = mcp.GenerateParamHeaders(&c.Tools[i], params)
		}
	}
	return context.WithValue(ctx, paramHeadersKey{}, headers)
}

func replaceParamHeaders(req *http.Request) *http.Request {
	if req.Header.Get(mcp.HeaderMethod) != string(mcp.MethodToolsCall) {
		return req
	}
	req = req.Clone(req.Context())
	for name := range req.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), mcp.HeaderParamPrefix) {
			delete(req.Header, name)
		}
	}
	headers, _ := req.Context().Value(paramHeadersKey{}).(map[string]string)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return req
}
