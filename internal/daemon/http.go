package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

type apiErr struct {
	status int
	msg    string
}

func (e *apiErr) Error() string { return e.msg }

func fail(status int, format string, a ...any) error {
	return &apiErr{status, fmt.Sprintf(format, a...)}
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		status := http.StatusBadGateway
		var ae *apiErr
		if errors.As(err, &ae) {
			status = ae.status
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func requireConfirmID(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in ipc.SignInDecision
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ConfirmID == "" {
		reply(w, nil, fail(400, "confirm_id is required"))
		return "", false
	}
	return in.ConfirmID, true
}

// Handler is the socket API; the listener has already vetted the peer.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/login", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.OS == "" {
			reply(w, nil, fail(400, "name and os are required"))
			return
		}
		out, err := d.loginStart(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/token", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.TokenLogin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Token == "" || in.Name == "" || in.OS == "" {
			reply(w, nil, fail(400, "token, name and os are required"))
			return
		}
		out, err := d.loginToken(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/authorize", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.AuthorizeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" || in.OS == "" || in.CodeChallenge == "" || in.State == "" || in.Nonce == "" {
			reply(w, nil, fail(400, "name, os, code_challenge, state and nonce are required"))
			return
		}
		out, err := d.loginAuthorize(in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/code", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.CodeLogin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Code == "" || in.CodeVerifier == "" || in.RedirectURI == "" || in.Nonce == "" {
			reply(w, nil, fail(400, "code, code_verifier, redirect_uri and nonce are required"))
			return
		}
		out, err := d.loginCode(r.Context(), in)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/cancel", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.CancelLogin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Nonce == "" {
			reply(w, nil, fail(400, "nonce is required"))
			return
		}
		d.loginCancel(in.Nonce)
		reply(w, struct{}{}, nil)
	})
	mux.HandleFunc("POST /v1/login/confirm", func(w http.ResponseWriter, r *http.Request) {
		id, ok := requireConfirmID(w, r)
		if !ok {
			return
		}
		out, err := d.loginConfirm(r.Context(), id)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/login/decline", func(w http.ResponseWriter, r *http.Request) {
		id, ok := requireConfirmID(w, r)
		if !ok {
			return
		}
		reply(w, struct{}{}, d.loginDecline(r.Context(), id))
	})
	mux.HandleFunc("POST /v1/login/{id}/approval", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.loginWait(r.Context(), r.PathValue("id"))
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.networks()
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		st, err := d.status()
		reply(w, st, err)
	})
	mux.HandleFunc("POST /v1/update-check", func(w http.ResponseWriter, r *http.Request) {
		st, err := d.checkUpdate(r.Context())
		reply(w, st, err)
	})
	mux.HandleFunc("PUT /v1/server", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.ServerRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, nil, fail(http.StatusBadRequest, "bad request body"))
			return
		}
		reply(w, struct{}{}, d.setServer(r.Context(), in.URL))
	})
	mux.HandleFunc("POST /v1/networks/{ref}/refresh", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.refresh(r.Context(), r.PathValue("ref"))
		reply(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/networks/{ref}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, d.logout(r.Context(), r.PathValue("ref")))
	})
	mux.HandleFunc("POST /v1/up", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Network string `json:"network"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		out, err := d.up(r.Context(), in.Network)
		reply(w, out, err)
	})
	mux.HandleFunc("POST /v1/down", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, d.disconnect(r.Context()))
	})
	mux.HandleFunc("PUT /v1/networks/{ref}/mode", func(w http.ResponseWriter, r *http.Request) {
		var in ipc.ModeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(w, nil, fail(400, "%v", err))
			return
		}
		out, err := d.setMode(r.Context(), r.PathValue("ref"), in.Mode, in.Routes, in.LocalIPv6)
		reply(w, out, err)
	})
	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, _ *http.Request) {
		lines := []ipc.LogLine{}
		if d.cfg.Logs != nil {
			lines = d.cfg.Logs.Lines()
		}
		reply(w, lines, nil)
	})
	mux.HandleFunc("GET /v1/diag", func(w http.ResponseWriter, r *http.Request) {
		out, err := d.diag()
		reply(w, out, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		mux.ServeHTTP(w, r)
	})
}
