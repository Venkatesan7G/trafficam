package localapi

import (
	"context"
	"net/http"

	"github.com/Venkatesan7G/trafficam/internal/modelscore"
)

// model answers GET /v1/model: what the model is doing and what it learned.
func (s *Server) model(w http.ResponseWriter, _ *http.Request) {
	if s.Model == nil {
		http.Error(w, "the model is not available", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, s.Model())
}

// Model returns the state of the learning model.
func (c *Client) Model(ctx context.Context) (modelscore.State, error) {
	var m modelscore.State
	return m, c.do(ctx, http.MethodGet, "/v1/model", nil, &m)
}
