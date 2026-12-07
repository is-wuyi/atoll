package scheduler

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"time"
)

const ShardSwarmVersion = 2

type ShardSwarmLeg struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Offset      uint64 `json:"offset"`
	Size        uint64 `json:"size"`
	Path        string `json:"path"`
	BPS         uint64 `json:"bps"`
	SourceEpoch uint64 `json:"source_epoch"`
}

type ShardSwarmPlan struct {
	Version          int             `json:"version"`
	ObjectID         string          `json:"object_id"`
	SourceEpoch      uint64          `json:"source_epoch"`
	Legs             []ShardSwarmLeg `json:"legs"`
	ExpiresAt        time.Time       `json:"expires_at"`
	EstimatedSeconds float64         `json:"estimated_seconds"`
}

// PlanShardSwarmAt assigns each range one ingress, then fills replicas only
// from that ingress. All of the concurrent connections share one allocation.
func PlanShardSwarmAt(network *ShardRecoveryNetwork, input ShardRecoveryInput, epoch uint64, now time.Time) (*ShardSwarmPlan, error) {
	if epoch == 0 || len(input.Targets) < 2 || len(input.Shards) < 2 || len(input.Sources) != 1 || input.Sources[0].ID != "client" || len(input.AvoidPaths) != 0 {
		return nil, errors.New("initial shard swarm needs a client source, at least two targets and two ranges")
	}
	if _, err := validateShardInput(input, now); err != nil {
		return nil, err
	}
	transfer, err := filteredShardNetwork(network, nil, now)
	if err != nil {
		return nil, err
	}
	if transfer.Origin != "client" {
		return nil, errors.New("initial shard swarm requires a client transfer network")
	}
	endpoints := endpointIndex(transfer)
	assigned := map[string]uint64{}
	ingresses := map[ByteRange]string{}
	var legs []ShardLeg
	for _, r := range input.Shards {
		var selected *LinkObservation
		var finish float64
		for _, target := range input.Targets {
			if assigned[target] == 0 && len(assigned) >= transfer.MaxUploadTargets {
				continue
			}
			link := usableLink(transfer, "client", target, "", now)
			if link == nil {
				continue
			}
			rate := pathRate(transfer, link, endpoints["client"], endpoints[target])
			if rate == 0 {
				continue
			}
			eta := float64(assigned[target]+r.Size) / float64(rate)
			if selected == nil || eta < finish || eta == finish && target < selected.To {
				selected, finish = link, eta
			}
		}
		if selected == nil {
			return nil, fmt.Errorf("no budgeted client ingress reaches offset %d", r.Offset)
		}
		legs = append(legs, ShardLeg{From: "client", To: selected.To, Offset: r.Offset, Size: r.Size, Path: selected.Path})
		ingresses[r] = selected.To
		assigned[selected.To] += r.Size
	}
	if len(assigned) < 2 {
		return nil, errors.New("initial shard swarm requires multiple client ingress nodes")
	}
	for _, target := range input.Targets {
		for _, r := range input.Shards {
			source := ingresses[r]
			if source == target {
				continue
			}
			link := usableLink(transfer, source, target, "", now)
			if link == nil {
				return nil, fmt.Errorf("no budgeted shard source reaches %s at offset %d", target, r.Offset)
			}
			legs = append(legs, ShardLeg{From: source, To: target, Offset: r.Offset, Size: r.Size, Path: link.Path})
		}
	}
	if !allocateShardRates(&ShardRecoveryNetwork{Transfer: transfer, Relay: network.Relay}, legs) {
		return nil, errors.New("initial swarm exceeds directional budgets")
	}
	plan := &ShardSwarmPlan{Version: ShardSwarmVersion, ObjectID: input.ObjectID, SourceEpoch: epoch, ExpiresAt: now.Add(time.Duration(transfer.PlanTTLSeconds) * time.Second)}
	for _, leg := range legs {
		out := ShardSwarmLeg{From: leg.From, To: leg.To, Offset: leg.Offset, Size: leg.Size, Path: leg.Path, BPS: leg.BPS}
		if leg.From != "client" {
			out.SourceEpoch = epoch
		}
		plan.Legs = append(plan.Legs, out)
	}
	plan.EstimatedSeconds = estimateSwarmDuration(transfer, legs, now)
	if err := ValidateShardSwarmPlan(network, input, plan, now); err != nil {
		return nil, err
	}
	return plan, nil
}

func estimateSwarmDuration(network *TransferNetwork, legs []ShardLeg, now time.Time) float64 {
	ordered := append([]ShardLeg(nil), legs...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })
	arrivals := make(map[uint64]float64)
	finish := make(map[[3]string]float64)
	seconds := func(leg ShardLeg) float64 {
		rate := leg.BPS
		if link := usableLink(network, leg.From, leg.To, leg.Path, now); link != nil && link.ThroughputBPS != 0 {
			rate = min(rate, link.ThroughputBPS)
		}
		return float64(leg.Size) / float64(rate)
	}
	var longest float64
	for _, leg := range ordered {
		if leg.From == "client" {
			key := [3]string{leg.From, leg.To, leg.Path}
			finish[key] += seconds(leg)
			arrivals[leg.Offset] = finish[key]
			longest = math.Max(longest, finish[key])
		}
	}
	for _, leg := range ordered {
		if leg.From != "client" {
			key := [3]string{leg.From, leg.To, leg.Path}
			finish[key] = math.Max(finish[key], arrivals[leg.Offset]) + seconds(leg)
			longest = math.Max(longest, finish[key])
		}
	}
	return longest
}

func ValidateShardSwarmPlan(network *ShardRecoveryNetwork, input ShardRecoveryInput, plan *ShardSwarmPlan, now time.Time) error {
	if plan == nil || plan.Version != ShardSwarmVersion || plan.ObjectID != input.ObjectID || plan.SourceEpoch == 0 || len(input.Targets) < 2 || len(input.Shards) < 2 || len(input.Sources) != 1 || input.Sources[0].ID != "client" || len(input.AvoidPaths) != 0 {
		return errors.New("invalid initial shard swarm plan geometry")
	}
	transfer, err := filteredShardNetwork(network, nil, now)
	if err != nil {
		return err
	}
	clientAssigned := map[string][]ByteRange{}
	assigned := map[ByteRange]bool{}
	legs := make([]ShardLeg, 0, len(plan.Legs))
	for _, leg := range plan.Legs {
		if leg.From == "client" {
			r := ByteRange{Offset: leg.Offset, Size: leg.Size}
			if leg.SourceEpoch != 0 || assigned[r] {
				return errors.New("initial range must have exactly one client ingress")
			}
			assigned[r] = true
			clientAssigned[leg.To] = append(clientAssigned[leg.To], r)
		} else if leg.SourceEpoch != plan.SourceEpoch {
			return errors.New("initial node shard leg has the wrong source epoch")
		}
		legs = append(legs, ShardLeg{From: leg.From, To: leg.To, Offset: leg.Offset, Size: leg.Size, Path: leg.Path, BPS: leg.BPS})
	}
	if len(clientAssigned) < 2 || len(clientAssigned) > transfer.MaxUploadTargets || len(assigned) != len(input.Shards) {
		return errors.New("initial shard swarm does not cover the object with budgeted client ingresses")
	}
	sources := append([]ShardSource(nil), input.Sources...)
	for _, id := range input.Targets {
		if len(clientAssigned[id]) > 0 {
			sources = append(sources, ShardSource{ID: id, Available: clientAssigned[id]})
		}
	}
	base := &ShardRecoveryPlan{Version: ShardRecoveryVersion, ObjectID: plan.ObjectID, Legs: legs, ExpiresAt: plan.ExpiresAt, EstimatedSeconds: estimateShardDuration(legs)}
	if err := ValidateShardRecoveryPlan(network, ShardRecoveryInput{ObjectID: input.ObjectID, Targets: input.Targets, Sources: sources, Shards: input.Shards}, base, now); err != nil {
		return err
	}
	eta := estimateSwarmDuration(transfer, legs, now)
	if eta != plan.EstimatedSeconds || eta <= 0 || eta > float64(transfer.PlanTTLSeconds) {
		return errors.New("initial swarm estimate exceeds the accepted deadline or differs from budgeted dependencies")
	}
	return nil
}
