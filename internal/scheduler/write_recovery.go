package scheduler

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"time"
)

func pendingWriteRecoveryTargets(targets, completed []string) []string {
	var pending []string
	for _, id := range targets {
		if !stringMember(completed, id) {
			pending = append(pending, id)
		}
	}
	return pending
}

func buildWriteRecoveryCandidate(e *engine, obj ObjectRequirement, targets, confirms, pending, completed []string, now time.Time) (writeCandidate, bool) {
	withoutNetwork := *e.snap
	withoutNetwork.Network = nil
	withoutNetwork.Nodes = append([]Node(nil), e.snap.Nodes...)
	// Completed durability does not depend on current liveness. Only this layout
	// copy marks those IDs online; transfer selection uses the original snapshot.
	for i := range withoutNetwork.Nodes {
		if stringMember(completed, withoutNetwork.Nodes[i].ID) {
			withoutNetwork.Nodes[i].Online = true
		}
	}
	engineCopy := *e
	engineCopy.snap = &withoutNetwork
	candidate, ok := buildWriteCandidate(&engineCopy, obj, targets, confirms, now)
	if !ok || e.snap.Network == nil {
		return candidate, ok
	}
	transfer, err := planWriteTransfer(e.snap.Network, pending, pendingWriteRecoveryTargets(confirms, completed), obj.SizeBytes, now)
	if err != nil {
		return writeCandidate{}, false
	}
	candidate.decision.Transfer = transfer
	candidate.latency = math.Max(1, transfer.EstimatedSeconds*1000)
	return candidate, true
}

// Counts are the accepted write contract, not a new global replica policy.
func PlanWriteRecoveryAt(snap *Snapshot, obj ObjectRequirement, minReplicas, minConfirmations int, retained []string, now time.Time) (WriteDecision, error) {
	return planWriteRecoveryAt(snap, obj, minReplicas, minConfirmations, nil, retained, nil, now)
}

// PlanWriteRecoveryExactAt keeps an already accepted confirmation set unchanged.
// It is used for path-only recovery, where a faster route must not alter write safety.
func PlanWriteRecoveryExactAt(snap *Snapshot, obj ObjectRequirement, minReplicas int, confirmations, retained, completed []string, now time.Time) (WriteDecision, error) {
	return planWriteRecoveryAt(snap, obj, minReplicas, len(confirmations), confirmations, retained, completed, now)
}

func planWriteRecoveryAt(snap *Snapshot, obj ObjectRequirement, minReplicas, minConfirmations int, exactConfirmations, retained, completed []string, now time.Time) (WriteDecision, error) {
	out := WriteDecision{ObjectID: obj.ObjectID, Status: StatusNoFeasible}
	work, err := writeInput(snap, obj, now)
	if err != nil {
		return out, err
	}
	if minReplicas < 1 || minReplicas > 32 || minConfirmations < 1 || minConfirmations > minReplicas || len(retained) > minReplicas {
		return out, fmt.Errorf("scheduler: invalid accepted recovery requirements")
	}
	e := newEngine(work, work.Policy, now)
	eligible := e.eligibleForNew(obj.SizeBytes)
	// A completed replica remains durable evidence even while its node is offline.
	// Only completed IDs gain retention eligibility; no new payload targets them.
	for _, id := range completed {
		if !stringMember(eligible, id) {
			eligible = append(eligible, id)
		}
	}
	exact := append([]string(nil), exactConfirmations...)
	if exactConfirmations != nil {
		if len(exact) == 0 || len(exact) > minReplicas {
			return out, fmt.Errorf("scheduler: invalid exact recovery confirmations")
		}
		sort.Strings(exact)
		for i, id := range exact {
			if id == "" || i > 0 && id == exact[i-1] || !stringMember(eligible, id) {
				return out, fmt.Errorf("scheduler: invalid exact recovery confirmations")
			}
		}
		if len(exact) < work.Policy.MinFaultTolerance+1 {
			out.Reasons = []string{"exact recovery confirmations cannot maintain the current protection floor"}
			return out, nil
		}
	}
	keep := append([]string(nil), retained...)
	sort.Strings(keep)
	for i, id := range keep {
		if id == "" || i > 0 && id == keep[i-1] || !stringMember(eligible, id) {
			return out, fmt.Errorf("scheduler: invalid retained write replica")
		}
	}
	completed = append([]string(nil), completed...)
	sort.Strings(completed)
	for i, id := range completed {
		if id == "" || i > 0 && completed[i-1] == id || !stringMember(keep, id) || !stringMember(eligible, id) {
			return out, fmt.Errorf("scheduler: invalid completed recovery replica")
		}
	}
	var remaining []string
	for _, id := range eligible {
		if !stringMember(keep, id) {
			remaining = append(remaining, id)
		}
	}
	low := max(minReplicas, work.Policy.MinFaultTolerance+1)
	high := min(work.Policy.MaxReplicaCount, len(eligible))
	families := writeCountOrder(low, high)
	if len(families) == 0 {
		out.Reasons = []string{"accepted write protection cannot be maintained by available nodes"}
		return out, nil
	}
	var candidates []writeCandidate
	evaluated := 0
	for family, count := range families {
		budget := work.Policy.Search.MaxCandidates / len(families)
		if family < work.Policy.Search.MaxCandidates%len(families) {
			budget++
		}
		if budget == 0 {
			continue
		}
		var targetSets [][]string
		if count == len(keep) {
			targetSets = append(targetSets, append([]string(nil), keep...))
		} else {
			for _, extra := range writeNodeSets(e, remaining, count-len(keep), budget) {
				ids := append(append([]string(nil), keep...), extra...)
				sort.Strings(ids)
				targetSets = append(targetSets, ids)
			}
		}
		confirmCounts := writeCountOrder(max(minConfirmations, work.Policy.MinFaultTolerance+1), count)
		if exactConfirmations != nil {
			confirmCounts = []int{len(exact)}
		}
		used := 0
		for round := 0; used < budget; round++ {
			progress := false
			for _, targets := range targetSets {
				for _, confirms := range confirmCounts {
					sets := writeNodeSets(e, targets, confirms, min(budget, work.Policy.Search.BeamWidth))
					if exactConfirmations != nil {
						sets = nil
						exactInTargets := true
						for _, id := range exact {
							if !stringMember(targets, id) {
								exactInTargets = false
								break
							}
						}
						if exactInTargets {
							sets = [][]string{append([]string(nil), exact...)}
						}
					}
					if round >= len(sets) {
						continue
					}
					progress = true
					used++
					evaluated++
					var candidate writeCandidate
					var ok bool
					if exactConfirmations != nil && len(completed) > 0 {
						candidate, ok = buildWriteRecoveryCandidate(e, obj, targets, sets[round], pendingWriteRecoveryTargets(targets, completed), completed, now)
					} else {
						candidate, ok = buildWriteCandidate(e, obj, targets, sets[round], now)
					}
					if ok {
						candidates = append(candidates, candidate)
					}
					if used == budget {
						break
					}
				}
				if used == budget {
					break
				}
			}
			if !progress {
				break
			}
		}
	}
	out.EvaluatedCandidates = evaluated
	if len(candidates) == 0 {
		out.Reasons = []string{"no recovery layout preserves the accepted protection and retained replicas"}
		return out, nil
	}
	minCost, minLatency, maxBytes := math.MaxFloat64, math.MaxFloat64, uint64(0)
	for _, c := range candidates {
		minCost = math.Min(minCost, c.cost)
		minLatency = math.Min(minLatency, c.latency)
		if c.bytes > maxBytes {
			maxBytes = c.bytes
		}
	}
	weights := resolveWeights(obj.Intent, &work.Policy)
	for i := range candidates {
		c := &candidates[i]
		cost := 1.0
		if c.cost > 0 {
			cost = minCost / c.cost
		}
		score := ScoreBreakdown{Durability: c.durability, Readability: c.readability, Cost: cost,
			Performance: .75*minLatency/c.latency + .25/float64(c.decision.RequiredConfirmations),
			Stability:   1 - float64(c.bytes)/float64(maxBytes), Units: "recovery ranking preserves accepted replica and confirmation floors; same bounded write constraints and transfer validation"}
		score.Total = weights.Durability*score.Durability + weights.Readability*score.Readability + weights.Cost*score.Cost + weights.Performance*score.Performance + weights.Stability*score.Stability
		c.decision.Score = score
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.decision.Score.Total != b.decision.Score.Total {
			return a.decision.Score.Total > b.decision.Score.Total
		}
		if a.bytes != b.bytes {
			return a.bytes < b.bytes
		}
		if a.decision.RequiredConfirmations != b.decision.RequiredConfirmations {
			return a.decision.RequiredConfirmations < b.decision.RequiredConfirmations
		}
		return a.key < b.key
	})
	out = candidates[0].decision
	out.EvaluatedCandidates = evaluated
	out.Reasons = []string{"recovery preserved accepted protection requirements and completed replicas", "replacement selection is bounded and independently validated"}
	out.Validation = validateWriteRecoveryDecisionAt(work, obj, out, minReplicas, minConfirmations, exactConfirmations, keep, completed, now)
	if !out.Validation.Passed {
		out.Status, out.Plan, out.Transfer = StatusNoFeasible, nil, nil
		out.ConfirmationNodes, out.RequiredConfirmations = nil, 0
		out.Reasons = []string{"selected recovery plan failed independent validation"}
	}
	return out, nil
}

func ValidateWriteRecoveryDecisionAt(snap *Snapshot, obj ObjectRequirement, decision WriteDecision, minReplicas, minConfirmations int, retained []string, now time.Time) *ValidationReport {
	return validateWriteRecoveryDecisionAt(snap, obj, decision, minReplicas, minConfirmations, nil, retained, nil, now)
}

func validateWriteRecoveryDecisionAt(snap *Snapshot, obj ObjectRequirement, decision WriteDecision, minReplicas, minConfirmations int, exactConfirmations, retained, completed []string, now time.Time) *ValidationReport {
	layoutSnap := *snap
	layoutSnap.Network = nil
	layoutSnap.Nodes = append([]Node(nil), snap.Nodes...)
	for i := range layoutSnap.Nodes {
		if stringMember(completed, layoutSnap.Nodes[i].ID) {
			layoutSnap.Nodes[i].Online = true
		}
	}
	layoutDecision := decision
	layoutDecision.Transfer = nil
	report := ValidateWriteDecisionAt(&layoutSnap, obj, layoutDecision, now)
	if minReplicas < 1 || minConfirmations < 1 || minConfirmations > minReplicas || decision.Plan == nil || len(decision.Plan.TargetLayout.Replicas) < minReplicas || decision.RequiredConfirmations < minConfirmations {
		violate(report, VInsufficientShards, "recovery weakened accepted write requirements")
	}
	if decision.Plan != nil {
		var targets []string
		for _, placement := range decision.Plan.TargetLayout.Replicas {
			targets = append(targets, placement.NodeID)
		}
		if snap.Network != nil {
			if err := validateWriteTransfer(snap.Network, decision.Transfer, pendingWriteRecoveryTargets(targets, completed), pendingWriteRecoveryTargets(decision.ConfirmationNodes, completed), obj.SizeBytes, now); err != nil {
				violate(report, VBudgetExceeded, err.Error())
			}
		} else if decision.Transfer != nil {
			violate(report, VBudgetExceeded, "transfer plan has no directional network snapshot")
		}
		if exactConfirmations != nil {
			exact := append([]string(nil), exactConfirmations...)
			sort.Strings(exact)
			got := append([]string(nil), decision.ConfirmationNodes...)
			sort.Strings(got)
			if decision.RequiredConfirmations != len(exact) || !reflect.DeepEqual(got, exact) {
				violate(report, VLayoutMismatch, "recovery changed the exact confirmation set")
			}
		}
		seenCompleted := map[string]bool{}
		for _, id := range completed {
			if seenCompleted[id] || !stringMember(retained, id) {
				violate(report, VLayoutMismatch, "recovery completed set is duplicated or outside retained replicas")
			}
			seenCompleted[id] = true
		}
		seen := map[string]bool{}
		for _, id := range retained {
			if seen[id] || !stringMember(targets, id) {
				violate(report, VLayoutMismatch, "recovery lost or duplicated a retained replica")
			}
			seen[id] = true
		}
	}
	report.Passed = len(report.Violations) == 0
	return report
}
