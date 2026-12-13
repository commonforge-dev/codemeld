package mcphost

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

func (c *Conn) CallTool(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	defer c.calls.add(ctx)()
	cl, err := c.ready(ctx)
	if err != nil {
		return nil, err
	}
	ctx = c.withParamHeaders(withRejected(ctx), req)
	markSent(ctx)
	res, err := cl.CallTool(ctx, req)
	if err != nil && c.cfg.refreshAfter401(ctx, err) {
		res, err = cl.CallTool(ctx, req)
	}
	if oauthErr := (*transport.OAuthAuthorizationRequiredError)(nil); c.cfg.OAuth != nil && errors.As(err, &oauthErr) {
		err = signInError{err: err}
	}
	if authErr := (*transport.AuthorizationRequiredError)(nil); c.cfg.Header.Get("Authorization") != "" && errors.As(err, &authErr) {
		err = tokenRejectedError{err: authErr}
	}
	c.record(ctx, cl, err)
	return res, err
}

type callSet struct {
	mu    sync.Mutex
	calls map[*context.Context]struct{}
}

func (s *callSet) add(ctx context.Context) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		s.calls = map[*context.Context]struct{}{}
	}
	key := &ctx
	s.calls[key] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.calls, key)
	}
}

func (s *callSet) only() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) != 1 {
		return nil
	}
	for key := range s.calls {
		return *key
	}
	return nil
}

// A server request over stdio carries the transport's context, not the call's, so the call is found among those in flight.
func (s *callSet) Elicit(ctx context.Context, req mcp.ElicitationRequest) (*mcp.ElicitationResult, error) {
	if ctx.Value(callStateKey{}) == nil {
		call := s.only()
		if call == nil {
			res := declined()
			return &res, nil
		}
		merged, cancel := context.WithCancel(call)
		defer cancel()
		defer context.AfterFunc(ctx, cancel)()
		ctx = merged
	}
	res := answerElicitation(ctx, req.Params)
	return &res, nil
}

// mcp-go answers params failing ElicitationParams.Validate with a JSON-RPC error before its handler runs, so elicitation is answered here instead.
func (s *callSet) handleRequests(next transport.RequestHandler) transport.RequestHandler {
	return func(ctx context.Context, req transport.JSONRPCRequest) (*transport.JSONRPCResponse, error) {
		if req.Method != string(mcp.MethodElicitationCreate) {
			return next(ctx, req)
		}
		var params mcp.ElicitationParams
		if raw, err := json.Marshal(req.Params); err != nil || json.Unmarshal(raw, &params) != nil {
			params = mcp.ElicitationParams{}
		}
		res, _ := s.Elicit(ctx, mcp.ElicitationRequest{Params: params})
		raw, err := json.Marshal(res)
		if err != nil {
			return nil, err
		}
		return transport.NewJSONRPCResultResponse(req.ID, raw), nil
	}
}
