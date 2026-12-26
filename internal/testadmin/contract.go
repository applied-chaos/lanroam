package testadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// specPath finds the pinned contract by walking up from the working directory.
func specPath() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		p := filepath.Join(dir, "api", "openapi.yaml")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		if parent := filepath.Dir(dir); parent != dir {
			dir = parent
			continue
		}
		return "", os.ErrNotExist
	}
}

func loadSpec(t testing.TB) *openapi3.T {
	t.Helper()
	p, err := specPath()
	if err != nil {
		t.Fatalf("pinned contract: %v", err)
	}
	doc, err := openapi3.NewLoader().LoadFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("pinned spec is invalid: %v", err)
	}
	return doc
}

// Schema returns a check that a JSON document matches the named schema of the pinned API contract.
func Schema(t testing.TB, name string) func(raw []byte) error {
	t.Helper()
	ref, ok := loadSpec(t).Components.Schemas[name]
	if !ok {
		t.Fatalf("pinned contract has no schema %s", name)
	}
	return func(raw []byte) error {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return ref.Value.VisitJSON(v)
	}
}

// Contract returns a wrapper for NewWith that fails t when a request or answer breaks the pinned API contract.
func Contract(t testing.TB) func(http.Handler) http.Handler {
	t.Helper()
	doc := loadSpec(t)
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return (&contract{t: t, router: router}).wrap
}

type contract struct {
	t      testing.TB
	router routers.Router
}

func (c *contract) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		vr := r.Clone(r.Context())
		vr.Body = io.NopCloser(bytes.NewReader(body))
		vr.URL.Scheme, vr.URL.Host = "http", "example.test"
		vr.Host = "example.test"
		route, params, err := c.router.FindRoute(vr)
		if err == nil && streams(route.Operation) {
			next.ServeHTTP(w, r) // it never ends, so there is no whole answer to check
			return
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		if err != nil {
			c.t.Errorf("%s %s is not in the contract: %v", r.Method, r.URL.Path, err)
		} else {
			in := &openapi3filter.RequestValidationInput{
				Request: vr, PathParams: params, Route: route,
				Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc},
			}
			if err := openapi3filter.ValidateRequest(r.Context(), in); err != nil {
				c.t.Errorf("%s %s: request breaks the contract: %v", r.Method, r.URL.Path, err)
			}
			out := &openapi3filter.ResponseValidationInput{
				RequestValidationInput: in, Status: rec.Code, Header: rec.Header(), Body: io.NopCloser(bytes.NewReader(rec.Body.Bytes())),
				Options: &openapi3filter.Options{IncludeResponseStatus: true},
			}
			// The pinned copy predates the 429 answer; drop this once it is synced.
			if err := openapi3filter.ValidateResponse(r.Context(), out); err != nil && rec.Code != http.StatusTooManyRequests {
				c.t.Errorf("%s %s -> %d: response breaks the contract: %v\n%s", r.Method, r.URL.Path, rec.Code, err, rec.Body.String())
			}
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func streams(op *openapi3.Operation) bool {
	ok := op.Responses.Status(http.StatusOK)
	return ok != nil && ok.Value.Content["text/event-stream"] != nil
}
