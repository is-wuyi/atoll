package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

type transferProbeLeg struct{ source, target uint64 }

func (s *Server) allowRecoveryProbe(source, target uint64, now time.Time) bool {
	leg := transferProbeLeg{source: source, target: target}
	s.transferLinks.mu.Lock()
	defer s.transferLinks.mu.Unlock()
	for candidate, at := range s.transferLinks.probes {
		if now.Sub(at) > 30*time.Second {
			delete(s.transferLinks.probes, candidate)
		}
	}
	if last, ok := s.transferLinks.probes[leg]; ok && now.Before(last.Add(3*time.Second)) {
		return false
	}
	if len(s.transferLinks.probes) >= 4096 {
		if _, exists := s.transferLinks.probes[leg]; !exists {
			return false
		}
	}
	if s.transferLinks.probes == nil {
		s.transferLinks.probes = map[transferProbeLeg]time.Time{}
	}
	s.transferLinks.probes[leg] = now
	return true
}

func (s *Server) probeRecoveryCircuit(ctx context.Context, plan types.WriteChunkPlan, completed []uint64) {
	if plan.Transfer == nil || s.writePlanner == nil {
		return
	}
	seen := map[transferProbeLeg]bool{}
	completedSet := map[uint64]bool{}
	for _, id := range completed {
		completedSet[id] = types.ContainsUint64(plan.Layout.Nodes, id)
	}
	var legs []transferProbeLeg
	add := func(source, target uint64) {
		candidate := transferProbeLeg{source: source, target: target}
		if source == 0 || target == 0 || source == target || seen[candidate] || len(legs) >= 32 {
			return
		}
		seen[candidate] = true
		legs = append(legs, candidate)
	}
	for _, source := range completed {
		if !completedSet[source] {
			continue
		}
		for _, target := range plan.Layout.Nodes {
			if !completedSet[target] {
				add(source, target)
			}
		}
	}
	for _, leg := range plan.Transfer.Legs {
		if leg.Path == string(peerhttp.PathDirect) {
			add(leg.FromNodeID, leg.ToNodeID)
		}
	}
	sort.Slice(legs, func(i, j int) bool {
		if legs[i].source != legs[j].source {
			return legs[i].source < legs[j].source
		}
		return legs[i].target < legs[j].target
	})
	if len(legs) == 0 {
		return
	}
	log.Printf("write path recovery circuit probe candidates=%d", len(legs))
	probeTimeout := min(s.writePlanner.config.ProbeTimeout, 3*time.Second)
	ctx, cancel := context.WithTimeout(ctx, probeTimeout+5*time.Second)
	defer cancel()
	client := s.nodeHTTPClient(probeTimeout + 5*time.Second)
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, leg := range legs {
		source, err := s.store.GetNode(leg.source)
		if err != nil {
			log.Printf("write path recovery circuit probe source=%d target=%d: node lookup failed", leg.source, leg.target)
			continue
		}
		if !transferNodeFresh(source, time.Now(), s.nodeMaxAge) {
			log.Printf("write path recovery circuit probe source=%d target=%d: stale source heartbeat", leg.source, leg.target)
			continue
		}
		if !s.allowRecoveryProbe(leg.source, leg.target, time.Now()) {
			continue
		}
		body, err := json.Marshal(struct {
			TargetID uint64 `json:"target_id"`
		}{TargetID: leg.target})
		if err != nil {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s://%s/transfer-probe", s.nodeScheme(), source.Addr), bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			log.Printf("write path recovery circuit probe source=%d target=%d: start", leg.source, leg.target)
			resp, err := client.Do(req)
			if err != nil {
				log.Printf("write path recovery circuit probe source=%d target=%d: %v", leg.source, leg.target, err)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				log.Printf("write path recovery circuit probe source=%d target=%d: status %d", leg.source, leg.target, resp.StatusCode)
			}
		}()
	}
	wg.Wait()
}
