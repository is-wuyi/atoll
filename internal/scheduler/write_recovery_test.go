package scheduler

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestWriteRecoveryPreservesAcceptedCountsAndCompletedNodes(t *testing.T) {
	s, o, now := writeWorld()
	s.Nodes[1].Online = false
	before, _ := json.Marshal(s)
	d, err := PlanWriteRecoveryAt(&s, o, 3, 2, []string{"a"}, now)
	if err != nil || d.Plan == nil || len(d.Plan.TargetLayout.Replicas) < 3 || d.RequiredConfirmations < 2 {
		t.Fatalf("accepted recovery floors lost: %+v %v", d, err)
	}
	if d.Plan.TargetLayout.LayoutEpoch != 1 || d.Plan.BaseLayoutEpoch != 0 || d.Plan.BaseContentVersion != 0 {
		t.Fatalf("recovery changed validator-shape contract: %+v", d.Plan)
	}
	var nodes []string
	for _, p := range d.Plan.TargetLayout.Replicas {
		nodes = append(nodes, p.NodeID)
	}
	if !stringMember(nodes, "a") || stringMember(nodes, "b") {
		t.Fatalf("completed/offline nodes: %v", nodes)
	}
	if !ValidateWriteRecoveryDecisionAt(&s, o, d, 3, 2, []string{"a"}, now).Passed {
		t.Fatal("recovery failed independent validation")
	}
	after, _ := json.Marshal(s)
	if string(before) != string(after) {
		t.Fatal("recovery mutated input")
	}
	second, err := PlanWriteRecoveryAt(&s, o, 3, 2, []string{"a"}, now)
	if err != nil || !reflect.DeepEqual(second, d) {
		t.Fatal("recovery was nondeterministic")
	}
	s.Nodes[0], s.Nodes[3] = s.Nodes[3], s.Nodes[0]
	third, err := PlanWriteRecoveryAt(&s, o, 3, 2, []string{"a"}, now)
	if err != nil || !reflect.DeepEqual(third, d) {
		t.Fatal("input node order changed recovery")
	}
}

func TestWriteRecoveryNeverWeakensDomainOrCapacityConstraints(t *testing.T) {
	for _, mode := range []string{"insufficient", "domain", "capacity", "retained-offline"} {
		t.Run(mode, func(t *testing.T) {
			s, o, now := writeWorld()
			s.Policy.MinFaultTolerance = 1
			s.Nodes[1].Online = false
			if mode == "insufficient" {
				s.Nodes = s.Nodes[:2]
			}
			if mode == "domain" {
				for i := range s.Nodes {
					s.Nodes[i].FailureDomains = map[string]string{"zone": "same"}
				}
			}
			if mode == "capacity" {
				for i := range s.Nodes {
					s.Nodes[i].ReservedBytes = 1024
				}
			}
			if mode == "retained-offline" {
				s.Nodes[0].Online = false
			}
			d, err := PlanWriteRecoveryAt(&s, o, 2, 2, []string{"a"}, now)
			if d.Plan != nil || err == nil && d.Status != StatusNoFeasible {
				t.Fatalf("recovery relaxed hard constraints: %+v %v", d, err)
			}
		})
	}
}

func TestWriteRecoveryExactConfirmationsConstrainCandidates(t *testing.T) {
	s, o, now := writeWorld()
	d, err := PlanWriteRecoveryExactAt(&s, o, 3, []string{"a", "c"}, []string{"a", "b", "c"}, nil, now)
	if err != nil || d.Plan == nil || d.RequiredConfirmations != 2 || !reflect.DeepEqual(d.ConfirmationNodes, []string{"a", "c"}) {
		t.Fatalf("exact confirmation set was not preserved: %+v %v", d, err)
	}
	if d.Validation == nil || !d.Validation.Passed {
		t.Fatalf("exact recovery failed independent validation: %+v", d.Validation)
	}
	s.Nodes[2].Online = false
	d, err = PlanWriteRecoveryExactAt(&s, o, 3, []string{"a", "c"}, []string{"a", "b", "c"}, nil, now)
	if err == nil && d.Plan != nil {
		t.Fatalf("unavailable exact confirmation was replaced: %+v", d)
	}
}

func TestWritePathRecoverySkipsCompletedSource(t *testing.T) {
	s, obj, now := transferWorld()
	s.Network.Links = []LinkObservation{
		{From: "client", To: "a", Path: TransferRelay, Available: true, RTTMs: 1, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(time.Minute)},
		{From: "client", To: "b", Path: TransferRelay, Available: true, RTTMs: 2, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(time.Minute)},
		{From: "a", To: "b", Path: TransferRelay, Available: true, RTTMs: 2, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(time.Minute)},
	}
	d, err := PlanWriteRecoveryExactAt(&s, obj, 2, []string{"a", "b"}, []string{"a", "b"}, []string{"a"}, now)
	if err != nil || d.Plan == nil || d.Transfer == nil {
		t.Fatalf("completed source blocked recovery: %+v %v", d, err)
	}
	if len(d.Plan.TargetLayout.Replicas) != 2 || d.RequiredConfirmations != 2 || !reflect.DeepEqual(d.ConfirmationNodes, []string{"a", "b"}) {
		t.Fatalf("recovery changed the accepted layout: %+v", d)
	}
	if !reflect.DeepEqual(d.Transfer.UploadTargets, []string{"b"}) || !reflect.DeepEqual(d.Transfer.Legs, []TransferLeg{{From: "client", To: "b", Path: TransferRelay, BPS: 250}}) {
		t.Fatalf("recovery required an unnecessary completed-source transfer: %+v", d.Transfer)
	}
	if d.Validation == nil || !d.Validation.Passed {
		t.Fatalf("completed-aware recovery failed independent validation: %+v", d.Validation)
	}
}

func TestWritePathRecoveryRetainsOfflineCompletedSource(t *testing.T) {
	s, obj, now := transferWorld()
	s.Nodes[0].Online = false
	s.Network.Links = []LinkObservation{
		{From: "client", To: "b", Path: TransferRelay, Available: true, RTTMs: 2, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(time.Minute)},
	}
	d, err := PlanWriteRecoveryExactAt(&s, obj, 2, []string{"a", "b"}, []string{"a", "b"}, []string{"a"}, now)
	if err != nil || d.Plan == nil || d.Transfer == nil {
		t.Fatalf("offline completed source blocked exact recovery: %+v %v", d, err)
	}
	if len(d.Plan.TargetLayout.Replicas) != 2 || !reflect.DeepEqual(d.ConfirmationNodes, []string{"a", "b"}) {
		t.Fatalf("offline completed source changed accepted layout: %+v", d)
	}
	if !reflect.DeepEqual(d.Transfer.UploadTargets, []string{"b"}) || d.Validation == nil || !d.Validation.Passed {
		t.Fatalf("offline completed source received a new write or failed validation: %+v %+v", d.Transfer, d.Validation)
	}
}

func TestWriteRecoveryValidatorRejectsDroppedCompletedCopy(t *testing.T) {
	s, o, now := writeWorld()
	d, err := PlanWriteRecoveryAt(&s, o, 2, 2, []string{"a"}, now)
	if err != nil || d.Plan == nil {
		t.Fatal(err)
	}
	if ValidateWriteRecoveryDecisionAt(&s, o, d, 2, 2, []string{"missing"}, now).Passed {
		t.Fatal("validator accepted lost completed copy")
	}
	if ValidateWriteRecoveryDecisionAt(&s, o, d, 5, 2, []string{"a"}, now).Passed {
		t.Fatal("validator accepted fewer than accepted replicas")
	}
}
