package meta

import (
	"net/http"
	"strings"
	"testing"

	"atoll/pkg/access"
)

func TestTransferProbeControlTicketBinding(t *testing.T) {
	valid := access.TicketRequest{Method: http.MethodPost, Path: "/transfer-probe", BodyHash: strings.Repeat("a", 64)}
	if !validateControlTicket(valid) {
		t.Fatal("body-bound transfer probe ticket rejected")
	}
	for _, mutate := range []func(*access.TicketRequest){
		func(r *access.TicketRequest) { r.Method = http.MethodGet },
		func(r *access.TicketRequest) { r.Query = "target_id=2" },
		func(r *access.TicketRequest) { r.BodyHash = "" },
		func(r *access.TicketRequest) { r.Path = "/healthz" },
	} {
		req := valid
		mutate(&req)
		if validateControlTicket(req) {
			t.Fatalf("invalid transfer probe ticket accepted: %+v", req)
		}
	}
}
